use crate::config::ModelConfig;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type")]
pub enum Block {
    #[serde(rename = "text")]
    Text { text: String },
    #[serde(rename = "tool_use")]
    ToolUse { id: String, name: String, input: Value },
    #[serde(rename = "tool_result")]
    ToolResult {
        tool_use_id: String,
        content: String,
        #[serde(default)]
        is_error: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Message {
    pub role: String,
    pub content: Vec<Block>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone, Default)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Debug, Clone)]
pub struct ModelResponse {
    pub content: Vec<Block>,
    pub usage: Usage,
}

/// Extension point: any model backend implements this.
pub trait ModelProvider: Send + Sync {
    fn complete(&self, system: &str, messages: &[Message], tools: &[ToolSpec]) -> Result<ModelResponse>;

    /// Streaming variant: `on_text` receives assistant text as it arrives.
    /// The default falls back to `complete` and emits the whole text at
    /// once; the HTTP providers override it with real SSE streaming.
    fn complete_stream(
        &self,
        system: &str,
        messages: &[Message],
        tools: &[ToolSpec],
        on_text: &mut dyn FnMut(&str),
    ) -> Result<ModelResponse> {
        let resp = self.complete(system, messages, tools)?;
        for b in &resp.content {
            if let Block::Text { text } = b {
                on_text(text);
            }
        }
        Ok(resp)
    }
}

/// Deterministic provider for tests: replays a fixed script and records what
/// the model was shown on every call.
pub struct ScriptedProvider {
    queue: Mutex<VecDeque<ModelResponse>>,
    repeat: bool,
    counter: Mutex<u64>,
    pub seen: Mutex<Vec<Vec<Message>>>,
}

impl ScriptedProvider {
    pub fn new(script: Vec<ModelResponse>) -> Self {
        Self {
            queue: Mutex::new(script.into()),
            repeat: false,
            counter: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
        }
    }

    /// Loads a fixed script from the JSON file named by model.script_file.
    /// Each entry is {"text": ...}, {"tool": name, "input": {...}} (id
    /// optional), or {"content": [blocks]} in the Block wire format.
    pub fn from_file(cfg: &ModelConfig) -> Result<Self> {
        let path = cfg.script_file.as_deref()
            .ok_or_else(|| anyhow!("provider \"scripted\" needs model.script_file"))?;
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading script file {path}"))?;
        let entries: Vec<Value> = serde_json::from_str(&raw)
            .with_context(|| format!("parsing script file {path}"))?;
        let mut script = Vec::new();
        for (i, entry) in entries.iter().enumerate() {
            let content = if let Some(blocks) = entry.get("content") {
                serde_json::from_value(blocks.clone())
                    .with_context(|| format!("script entry {i}: bad content blocks"))?
            } else if let Some(text) = entry.get("text").and_then(Value::as_str) {
                vec![Block::Text { text: text.to_string() }]
            } else if let Some(tool) = entry.get("tool").and_then(Value::as_str) {
                vec![Block::ToolUse {
                    id: entry.get("id").and_then(Value::as_str)
                        .map(str::to_string).unwrap_or_else(|| format!("call-{}", i + 1)),
                    name: tool.to_string(),
                    input: entry.get("input").cloned().unwrap_or_else(|| json!({})),
                }]
            } else {
                bail!("script entry {i}: needs text, tool, or content");
            };
            script.push(ModelResponse {
                content,
                usage: Usage { input_tokens: 10, output_tokens: 5 },
            });
        }
        Ok(Self::new(script))
    }

    /// Repeats one response forever (with fresh tool-call ids). Used to test budgets.
    pub fn repeating(resp: ModelResponse) -> Self {
        Self {
            queue: Mutex::new(VecDeque::from(vec![resp])),
            repeat: true,
            counter: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
        }
    }
}

impl ModelProvider for ScriptedProvider {
    fn complete(&self, _system: &str, messages: &[Message], _tools: &[ToolSpec]) -> Result<ModelResponse> {
        self.seen.lock().unwrap().push(messages.to_vec());
        let mut q = self.queue.lock().unwrap();
        if self.repeat {
            let mut n = self.counter.lock().unwrap();
            *n += 1;
            let mut r = q.front().cloned().ok_or_else(|| anyhow!("script empty"))?;
            for b in r.content.iter_mut() {
                if let Block::ToolUse { id, .. } = b {
                    *id = format!("{id}-{n}");
                }
            }
            return Ok(r);
        }
        q.pop_front().ok_or_else(|| anyhow!("scripted provider ran out of responses"))
    }
}

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(0);

/// A request-body file name that no other call, in this process or another, will use.
/// (A single fixed name would let two sessions running at once overwrite each other's prompts.)
pub fn unique_request_path(dir: &Path) -> PathBuf {
    dir.join(format!("request-{}-{}.json", std::process::id(), REQUEST_SEQ.fetch_add(1, Ordering::SeqCst)))
}

/// Escapes a value for a curl config file, where a newline or quote would otherwise end the
/// line or the string and let the rest be read as further options.
fn curl_quote(v: &str) -> String {
    let mut out = String::from("\"");
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn is_loopback(url: &str) -> bool {
    let rest = url.trim_start_matches("http://");
    let host = rest.split(['/', ':']).next().unwrap_or("");
    let host = if rest.starts_with('[') { rest.trim_start_matches('[').split(']').next().unwrap_or("") } else { host };
    matches!(host, "localhost" | "127.0.0.1" | "::1") || host.ends_with(".localhost")
}

/// POSTs JSON with curl and returns the parsed reply. Headers (which may hold the API key) go to curl
/// on stdin, never on the command line where `ps` would show them. A key is never sent over plain
/// http to anything but this machine.
fn post_json(url: &str, headers: &[(String, String)], body: &Value, tmp_dir: &Path, secret: bool) -> Result<Value> {
    if secret && url.starts_with("http://") && !is_loopback(url) {
        bail!("refusing to send an API key over unencrypted http to {url}; use https, or a server on this machine");
    }
    let req_path = unique_request_path(tmp_dir);
    std::fs::write(&req_path, body.to_string())?;
    crate::store::restrict_permissions(&req_path);

    let mut config = format!("url = {}\nrequest = \"POST\"\n", curl_quote(url));
    for (k, v) in headers {
        config.push_str(&format!("header = {}\n", curl_quote(&format!("{k}: {v}"))));
    }
    config.push_str(&format!("header = {}\n", curl_quote("content-type: application/json")));
    config.push_str(&format!("data-binary = {}\n", curl_quote(&format!("@{}", req_path.display()))));

    let result = (|| -> Result<Value> {
        let mut child = Command::new("curl")
            .args(["-sS", "--max-time", "180", "-K", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("starting curl")?;
        child.stdin.take().unwrap().write_all(config.as_bytes())?;
        let out = child.wait_with_output()?;
        if !out.status.success() {
            bail!("curl failed: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        serde_json::from_slice(&out.stdout).map_err(|_| {
            let head: String = String::from_utf8_lossy(&out.stdout).chars().take(200).collect();
            anyhow!("model response was not JSON: {head}")
        })
    })();
    let _ = std::fs::remove_file(&req_path);
    result
}

/// Streaming POST: reads Server-Sent Events line by line via curl -N and
/// hands each `data:` payload (parsed JSON) to `on_event`. A `[DONE]`
/// sentinel ends the stream. Non-SSE error bodies surface as an error.
fn post_sse(
    url: &str,
    headers: &[(String, String)],
    body: &Value,
    tmp_dir: &Path,
    secret: bool,
    on_event: &mut dyn FnMut(&Value) -> Result<()>,
) -> Result<()> {
    use std::io::BufRead;
    if secret && url.starts_with("http://") && !is_loopback(url) {
        bail!("refusing to send an API key over unencrypted http to {url}; use https, or a server on this machine");
    }
    let req_path = unique_request_path(tmp_dir);
    std::fs::write(&req_path, body.to_string())?;
    crate::store::restrict_permissions(&req_path);
    let mut config = format!("url = {}\nrequest = \"POST\"\n", curl_quote(url));
    for (k, v) in headers {
        config.push_str(&format!("header = {}\n", curl_quote(&format!("{k}: {v}"))));
    }
    config.push_str(&format!("header = {}\n", curl_quote("content-type: application/json")));
    config.push_str(&format!("header = {}\n", curl_quote("accept: text/event-stream")));
    config.push_str(&format!("data-binary = {}\n", curl_quote(&format!("@{}", req_path.display()))));
    let result = (|| -> Result<()> {
        let mut child = Command::new("curl")
            .args(["-sS", "-N", "--max-time", "600", "-K", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("starting curl")?;
        child.stdin.take().unwrap().write_all(config.as_bytes())?;
        let stdout = child.stdout.take().unwrap();
        let mut saw_event = false;
        let mut raw_head = String::new();
        for line in std::io::BufReader::new(stdout).lines() {
            let line = line?;
            let Some(data) = line.strip_prefix("data:") else {
                if raw_head.len() < 200 && !line.trim().is_empty() {
                    raw_head.push_str(&line);
                }
                continue;
            };
            let data = data.trim();
            if data == "[DONE]" {
                break;
            }
            if data.is_empty() {
                continue;
            }
            saw_event = true;
            let v: Value = serde_json::from_str(data)
                .map_err(|_| anyhow!("stream event was not JSON: {}", &data[..data.len().min(200)]))?;
            on_event(&v)?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            bail!("curl failed: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        if !saw_event {
            bail!("model stream had no events: {}", raw_head.chars().take(200).collect::<String>());
        }
        Ok(())
    })();
    let _ = std::fs::remove_file(&req_path);
    result
}

/// Accumulates an Anthropic Messages SSE stream into a ModelResponse.
#[derive(Default)]
struct AnthropicStream {
    text: String,
    tool: Option<(String, String, String)>, // id, name, partial json
    content: Vec<Block>,
    usage: Usage,
}

impl AnthropicStream {
    fn apply(&mut self, v: &Value, on_text: &mut dyn FnMut(&str)) -> Result<()> {
        match v["type"].as_str() {
            Some("message_start") => {
                self.usage.input_tokens = v["message"]["usage"]["input_tokens"].as_u64().unwrap_or(0);
            }
            Some("content_block_start") => {
                if v["content_block"]["type"] == "tool_use" {
                    self.tool = Some((
                        v["content_block"]["id"].as_str().unwrap_or("").into(),
                        v["content_block"]["name"].as_str().unwrap_or("").into(),
                        String::new(),
                    ));
                }
            }
            Some("content_block_delta") => match v["delta"]["type"].as_str() {
                Some("text_delta") => {
                    let t = v["delta"]["text"].as_str().unwrap_or("");
                    self.text.push_str(t);
                    on_text(t);
                }
                Some("input_json_delta") => {
                    if let Some((_, _, json)) = &mut self.tool {
                        json.push_str(v["delta"]["partial_json"].as_str().unwrap_or(""));
                    }
                }
                _ => {}
            },
            Some("content_block_stop") => {
                if let Some((id, name, json)) = self.tool.take() {
                    let input = if json.trim().is_empty() {
                        json!({})
                    } else {
                        serde_json::from_str(&json).unwrap_or_else(|_| json!({ "_unparsed": json }))
                    };
                    self.content.push(Block::ToolUse { id, name, input });
                }
            }
            Some("message_delta") => {
                self.usage.output_tokens = v["usage"]["output_tokens"].as_u64().unwrap_or(self.usage.output_tokens);
            }
            Some("error") => {
                bail!("model API error: {}", v["error"]["message"].as_str().unwrap_or("unknown"));
            }
            _ => {}
        }
        Ok(())
    }

    fn finish(mut self) -> ModelResponse {
        if !self.text.is_empty() {
            self.content.insert(0, Block::Text { text: self.text });
        }
        ModelResponse { content: self.content, usage: self.usage }
    }
}

/// Accumulates an OpenAI chat-completions SSE stream into a ModelResponse.
#[derive(Default)]
struct OpenAiStream {
    text: String,
    tools: Vec<(String, String, String)>, // id, name, arguments, by index
    usage: Usage,
}

impl OpenAiStream {
    fn apply(&mut self, v: &Value, on_text: &mut dyn FnMut(&str)) -> Result<()> {
        if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
            bail!("model API error: {}", e["message"].as_str().unwrap_or("unknown"));
        }
        if !v["usage"].is_null() {
            self.usage.input_tokens = v["usage"]["prompt_tokens"].as_u64().unwrap_or(0);
            self.usage.output_tokens = v["usage"]["completion_tokens"].as_u64().unwrap_or(0);
        }
        let delta = &v["choices"][0]["delta"];
        if let Some(t) = delta["content"].as_str() {
            if !t.is_empty() {
                self.text.push_str(t);
                on_text(t);
            }
        }
        if let Some(calls) = delta["tool_calls"].as_array() {
            for c in calls {
                let idx = c["index"].as_u64().unwrap_or(0) as usize;
                while self.tools.len() <= idx {
                    self.tools.push((String::new(), String::new(), String::new()));
                }
                let slot = &mut self.tools[idx];
                if let Some(id) = c["id"].as_str() {
                    if !id.is_empty() {
                        slot.0 = id.into();
                    }
                }
                if let Some(name) = c["function"]["name"].as_str() {
                    slot.1.push_str(name);
                }
                if let Some(args) = c["function"]["arguments"].as_str() {
                    slot.2.push_str(args);
                }
            }
        }
        Ok(())
    }

    fn finish(self) -> ModelResponse {
        let mut content = Vec::new();
        if !self.text.is_empty() {
            content.push(Block::Text { text: self.text });
        }
        for (id, name, args) in self.tools {
            let id = if id.is_empty() {
                format!("call_{}", GENERATED_IDS.fetch_add(1, Ordering::SeqCst))
            } else {
                id
            };
            let input = if args.trim().is_empty() {
                json!({})
            } else {
                serde_json::from_str(&args).unwrap_or_else(|_| json!({ "_unparsed": args }))
            };
            content.push(Block::ToolUse { id, name, input });
        }
        ModelResponse { content, usage: self.usage }
    }
}

fn api_key(cfg: &ModelConfig, default_env: &str, required: bool) -> Result<Option<String>> {
    let name = cfg.api_key_env.clone().unwrap_or_else(|| default_env.to_string());
    if name.is_empty() {
        return Ok(None);
    }
    match std::env::var(&name) {
        Ok(k) if !k.trim().is_empty() => Ok(Some(k)),
        _ if required => bail!("{name} is not set"),
        _ => Ok(None),
    }
}

/// Builds the provider named in the config.
/// Expands ${ENV_VAR} references in a configured header value. An unset
/// variable is an error, never an empty string: a silently missing auth
/// header is worse than not starting.
fn expand_env(value: &str) -> Result<String> {
    let mut out = String::new();
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find('}').ok_or_else(|| anyhow!("unterminated ${{...}} in model.headers value"))?;
        let name = &after[..end];
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            bail!("bad environment variable name in model.headers: {name:?}");
        }
        let v = std::env::var(name)
            .map_err(|_| anyhow!("model.headers references ${{{name}}} but it is not set"))?;
        out.push_str(&v);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Validates and expands the owner's custom headers from the config.
fn custom_headers(cfg: &ModelConfig) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for (name, value) in &cfg.headers {
        if name.is_empty()
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
        {
            bail!("bad header name in model.headers: {name:?}");
        }
        let value = expand_env(value)?;
        if value.contains(['\r', '\n']) {
            bail!("header {name} value contains a newline");
        }
        out.push((name.clone(), value));
    }
    Ok(out)
}

/// Built-in headers plus the owner's custom ones; a custom header replaces
/// a built-in of the same name (case-insensitive) instead of duplicating it.
fn merge_headers(base: Vec<(String, String)>, custom: &[(String, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = base
        .into_iter()
        .filter(|(k, _)| !custom.iter().any(|(ck, _)| ck.eq_ignore_ascii_case(k)))
        .collect();
    out.extend(custom.iter().cloned());
    out
}

pub fn from_config(cfg: &ModelConfig, tmp_dir: &Path) -> Result<Box<dyn ModelProvider>> {
    match cfg.provider.as_str() {
        "anthropic" => Ok(Box::new(AnthropicProvider::from_env(cfg, tmp_dir)?)),
        "openai" | "openai-compatible" | "openai_compatible" => Ok(Box::new(OpenAiProvider::from_env(cfg, tmp_dir)?)),
        "scripted" => Ok(Box::new(ScriptedProvider::from_file(cfg)?)),
        other => bail!("unknown model provider '{other}' (use \"anthropic\", \"openai\" or \"scripted\")"),
    }
}

/// The Anthropic Messages API, through curl so there is no HTTP dependency.
pub struct AnthropicProvider {
    key: String,
    headers: Vec<(String, String)>,
    model: String,
    max_tokens: u32,
    url: String,
    tmp_dir: PathBuf,
}

impl AnthropicProvider {
    pub fn from_env(cfg: &ModelConfig, tmp_dir: &Path) -> Result<Self> {
        let key = api_key(cfg, "ANTHROPIC_API_KEY", true)?.expect("required");
        let base = cfg.base_url.clone().unwrap_or_else(|| "https://api.anthropic.com".into());
        Ok(Self {
            key,
            headers: custom_headers(cfg)?,
            model: cfg.model.clone(),
            max_tokens: cfg.max_tokens,
            url: format!("{}/v1/messages", base.trim_end_matches('/')),
            tmp_dir: tmp_dir.to_path_buf(),
        })
    }
}

impl ModelProvider for AnthropicProvider {
    fn complete(&self, system: &str, messages: &[Message], tools: &[ToolSpec]) -> Result<ModelResponse> {
        let mut body = json!({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "messages": messages,
        });
        if !tools.is_empty() {
            body["tools"] = serde_json::to_value(tools)?;
        }
        let headers = merge_headers(
            vec![
                ("x-api-key".to_string(), self.key.clone()),
                ("anthropic-version".to_string(), "2023-06-01".to_string()),
            ],
            &self.headers,
        );
        let v = post_json(&self.url, &headers, &body, &self.tmp_dir, true)?;
        if v["type"] == "error" {
            bail!("model API error: {}", v["error"]["message"].as_str().unwrap_or("unknown"));
        }
        let mut content = Vec::new();
        for b in v["content"].as_array().cloned().unwrap_or_default() {
            match b["type"].as_str() {
                Some("text") => content.push(Block::Text { text: b["text"].as_str().unwrap_or("").into() }),
                Some("tool_use") => content.push(Block::ToolUse {
                    id: b["id"].as_str().unwrap_or("").into(),
                    name: b["name"].as_str().unwrap_or("").into(),
                    input: b["input"].clone(),
                }),
                _ => {}
            }
        }
        Ok(ModelResponse {
            content,
            usage: Usage {
                input_tokens: v["usage"]["input_tokens"].as_u64().unwrap_or(0),
                output_tokens: v["usage"]["output_tokens"].as_u64().unwrap_or(0),
            },
        })
    }

    fn complete_stream(
        &self,
        system: &str,
        messages: &[Message],
        tools: &[ToolSpec],
        on_text: &mut dyn FnMut(&str),
    ) -> Result<ModelResponse> {
        self.complete_stream_inner(system, messages, tools, on_text)
    }
}

impl AnthropicProvider {
    fn complete_stream_inner(
        &self,
        system: &str,
        messages: &[Message],
        tools: &[ToolSpec],
        on_text: &mut dyn FnMut(&str),
    ) -> Result<ModelResponse> {
        let mut body = json!({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "messages": messages,
            "stream": true,
        });
        if !tools.is_empty() {
            body["tools"] = serde_json::to_value(tools)?;
        }
        let headers = merge_headers(
            vec![
                ("x-api-key".to_string(), self.key.clone()),
                ("anthropic-version".to_string(), "2023-06-01".to_string()),
            ],
            &self.headers,
        );
        let mut acc = AnthropicStream::default();
        post_sse(&self.url, &headers, &body, &self.tmp_dir, true, &mut |v| acc.apply(v, on_text))?;
        Ok(acc.finish())
    }
}

// ---- OpenAI-compatible chat completions ------------------------------------------------------

/// Turns the agent's messages into an OpenAI chat-completions request. The differences that matter:
/// the system prompt is a message, a tool result is its own `tool` message keyed by call id, tool
/// arguments travel as a JSON *string*, and there is no error flag on a tool result, so an error
/// is marked in the text.
pub fn openai_request(model: &str, max_tokens: u32, max_tokens_param: &str, system: &str, messages: &[Message], tools: &[ToolSpec]) -> Value {
    let mut out = vec![json!({ "role": "system", "content": system })];
    for m in messages {
        if m.role == "assistant" {
            let text: Vec<&str> = m.content.iter().filter_map(|b| if let Block::Text { text } = b { Some(text.as_str()) } else { None }).collect();
            let calls: Vec<Value> = m
                .content
                .iter()
                .filter_map(|b| match b {
                    Block::ToolUse { id, name, input } => {
                        Some(json!({ "id": id, "type": "function", "function": { "name": name, "arguments": input.to_string() } }))
                    }
                    _ => None,
                })
                .collect();
            let mut msg = json!({ "role": "assistant", "content": text.join("\n") });
            if !calls.is_empty() {
                msg["tool_calls"] = Value::Array(calls);
            }
            out.push(msg);
        } else {
            // Tool results first, in order: they must directly follow the assistant message that made the calls.
            for b in &m.content {
                if let Block::ToolResult { tool_use_id, content, is_error } = b {
                    let content = if *is_error { format!("ERROR: {content}") } else { content.clone() };
                    out.push(json!({ "role": "tool", "tool_call_id": tool_use_id, "content": content }));
                }
            }
            let text: Vec<&str> = m.content.iter().filter_map(|b| if let Block::Text { text } = b { Some(text.as_str()) } else { None }).collect();
            if !text.is_empty() {
                out.push(json!({ "role": "user", "content": text.join("\n") }));
            }
        }
    }
    let mut body = json!({ "model": model, "messages": out });
    body[max_tokens_param] = json!(max_tokens);
    if !tools.is_empty() {
        body["tools"] = Value::Array(
            tools
                .iter()
                .map(|t| json!({ "type": "function", "function": { "name": t.name, "description": t.description, "parameters": t.input_schema } }))
                .collect(),
        );
    }
    body
}

static GENERATED_IDS: AtomicU64 = AtomicU64::new(0);

/// Reads a chat-completions reply. Servers differ, so this is forgiving: content may be a string or
/// a list of parts, arguments may be a string or already an object, and a missing call id is made up
/// (uniquely) because the next request must name it.
pub fn openai_parse(v: &Value) -> Result<ModelResponse> {
    if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
        let msg = e["message"].as_str().map(String::from).unwrap_or_else(|| e.to_string());
        bail!("model API error: {msg}");
    }
    let msg = &v["choices"][0]["message"];
    if msg.is_null() {
        bail!("the reply has no choices");
    }
    let mut content = Vec::new();
    let text = match &msg["content"] {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts.iter().filter_map(|p| p["text"].as_str()).collect::<Vec<_>>().join(""),
        _ => String::new(),
    };
    if !text.trim().is_empty() {
        content.push(Block::Text { text });
    }
    for c in msg["tool_calls"].as_array().cloned().unwrap_or_default() {
        let id = match c["id"].as_str().filter(|i| !i.is_empty()) {
            Some(i) => i.to_string(),
            None => format!("call_gen_{}", GENERATED_IDS.fetch_add(1, Ordering::SeqCst)),
        };
        let input = match &c["function"]["arguments"] {
            Value::String(s) if s.trim().is_empty() => json!({}),
            Value::String(s) => match serde_json::from_str::<Value>(s) {
                Ok(v) if v.is_object() => v,
                _ => json!({ "_unparsed": s }),
            },
            v if v.is_object() => v.clone(),
            _ => json!({}),
        };
        content.push(Block::ToolUse { id, name: c["function"]["name"].as_str().unwrap_or("").into(), input });
    }
    Ok(ModelResponse {
        content,
        usage: Usage {
            input_tokens: v["usage"]["prompt_tokens"].as_u64().unwrap_or(0),
            output_tokens: v["usage"]["completion_tokens"].as_u64().unwrap_or(0),
        },
    })
}

/// Any server that speaks the OpenAI chat-completions API with function calling.
pub struct OpenAiProvider {
    key: Option<String>,
    headers: Vec<(String, String)>,
    model: String,
    max_tokens: u32,
    max_tokens_param: String,
    url: String,
    tmp_dir: PathBuf,
}

impl OpenAiProvider {
    pub fn from_env(cfg: &ModelConfig, tmp_dir: &Path) -> Result<Self> {
        // A key is required for OpenAI itself. A server you pointed `base_url` at may need none.
        let custom = cfg.base_url.is_some();
        let key = api_key(cfg, "OPENAI_API_KEY", !custom && cfg.api_key_env.as_deref() != Some(""))?;
        let base = cfg.base_url.clone().unwrap_or_else(|| "https://api.openai.com/v1".into());
        Ok(Self {
            key,
            headers: custom_headers(cfg)?,
            model: cfg.model.clone(),
            max_tokens: cfg.max_tokens,
            max_tokens_param: if cfg.max_tokens_param.is_empty() { "max_tokens".into() } else { cfg.max_tokens_param.clone() },
            url: format!("{}/chat/completions", base.trim_end_matches('/')),
            tmp_dir: tmp_dir.to_path_buf(),
        })
    }
}

impl ModelProvider for OpenAiProvider {
    fn complete(&self, system: &str, messages: &[Message], tools: &[ToolSpec]) -> Result<ModelResponse> {
        let body = openai_request(&self.model, self.max_tokens, &self.max_tokens_param, system, messages, tools);
        let base: Vec<(String, String)> =
            self.key.iter().map(|k| ("Authorization".to_string(), format!("Bearer {k}"))).collect();
        let headers = merge_headers(base, &self.headers);
        let v = post_json(&self.url, &headers, &body, &self.tmp_dir, self.key.is_some() || !self.headers.is_empty())?;
        openai_parse(&v)
    }

    fn complete_stream(
        &self,
        system: &str,
        messages: &[Message],
        tools: &[ToolSpec],
        on_text: &mut dyn FnMut(&str),
    ) -> Result<ModelResponse> {
        let mut body = openai_request(&self.model, self.max_tokens, &self.max_tokens_param, system, messages, tools);
        body["stream"] = json!(true);
        body["stream_options"] = json!({ "include_usage": true });
        let base: Vec<(String, String)> =
            self.key.iter().map(|k| ("Authorization".to_string(), format!("Bearer {k}"))).collect();
        let headers = merge_headers(base, &self.headers);
        let mut acc = OpenAiStream::default();
        post_sse(
            &self.url,
            &headers,
            &body,
            &self.tmp_dir,
            self.key.is_some() || !self.headers.is_empty(),
            &mut |v| acc.apply(v, on_text),
        )?;
        Ok(acc.finish())
    }
}

#[cfg(test)]
mod header_tests {
    use super::*;

    #[test]
    fn custom_header_replaces_builtin_case_insensitively() {
        let base = vec![
            ("Authorization".to_string(), "Bearer old".to_string()),
            ("x-keep".to_string(), "1".to_string()),
        ];
        let custom = vec![
            ("authorization".to_string(), "Basic new".to_string()),
            ("x-tenant".to_string(), "acme".to_string()),
        ];
        let merged = merge_headers(base, &custom);
        assert_eq!(
            merged,
            vec![
                ("x-keep".to_string(), "1".to_string()),
                ("authorization".to_string(), "Basic new".to_string()),
                ("x-tenant".to_string(), "acme".to_string()),
            ]
        );
    }

    #[test]
    fn env_reference_expands_and_unset_is_an_error() {
        std::env::set_var("AGENT_TEST_HEADER_KEY", "s3cret");
        assert_eq!(expand_env("Bearer ${AGENT_TEST_HEADER_KEY}").unwrap(), "Bearer s3cret");
        assert!(expand_env("${AGENT_TEST_HEADER_UNSET_XYZ}").is_err());
        assert!(expand_env("${UNTERMINATED").is_err());
    }

    #[test]
    fn anthropic_stream_accumulates_text_tool_and_usage() {
        let mut acc = AnthropicStream::default();
        let mut seen = String::new();
        let events = [
            json!({"type":"message_start","message":{"usage":{"input_tokens":10}}}),
            json!({"type":"content_block_delta","delta":{"type":"text_delta","text":"hel"}}),
            json!({"type":"content_block_delta","delta":{"type":"text_delta","text":"lo"}}),
            json!({"type":"content_block_start","content_block":{"type":"tool_use","id":"t1","name":"read"}}),
            json!({"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"{\"path\":"}}),
            json!({"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"\"a\"}"}}),
            json!({"type":"content_block_stop"}),
            json!({"type":"message_delta","usage":{"output_tokens":7}}),
        ];
        for e in &events {
            acc.apply(e, &mut |t| seen.push_str(t)).unwrap();
        }
        assert_eq!(seen, "hello");
        let resp = acc.finish();
        assert_eq!(resp.usage.input_tokens, 10);
        assert_eq!(resp.usage.output_tokens, 7);
        assert!(matches!(&resp.content[0], Block::Text { text } if text == "hello"));
        assert!(matches!(&resp.content[1], Block::ToolUse { name, input, .. } if name == "read" && input["path"] == "a"));
    }

    #[test]
    fn openai_stream_accumulates_text_tool_and_usage() {
        let mut acc = OpenAiStream::default();
        let mut seen = String::new();
        let events = [
            json!({"choices":[{"delta":{"content":"hi "}}]}),
            json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"rea","arguments":"{\"p\":"}}]}}]}),
            json!({"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"d","arguments":"1}"}}]}}]}),
            json!({"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":4}}),
        ];
        for e in &events {
            acc.apply(e, &mut |t| seen.push_str(t)).unwrap();
        }
        assert_eq!(seen, "hi ");
        let resp = acc.finish();
        assert_eq!(resp.usage.output_tokens, 4);
        assert!(matches!(&resp.content[1], Block::ToolUse { id, name, input } if id == "c1" && name == "read" && input["p"] == 1));
    }

    #[test]
    fn bad_header_name_and_newline_value_are_refused() {
        let mut cfg = ModelConfig::default();
        cfg.headers.insert("bad name".into(), "v".into());
        assert!(custom_headers(&cfg).is_err());
        cfg.headers.clear();
        cfg.headers.insert("x-ok".into(), "a\r\nb".into());
        assert!(custom_headers(&cfg).is_err());
    }
}
