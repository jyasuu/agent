use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Risk tier. Ordering matters: a higher tier is riskier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    ReadOnly,
    Reversible,
    Irreversible,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::ReadOnly => "read_only",
            Tier::Reversible => "reversible",
            Tier::Irreversible => "irreversible",
        }
    }
}

/// A grant is authored by the human. The tier comes from the grant, never from
/// the plugin, so a plugin cannot declare its own actions "safe".
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub capability: String,
    pub tier: Tier,
    /// Path root the grant covers, relative to the workspace. Defaults to the workspace.
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginConfig {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default = "default_call_timeout")]
    pub call_timeout_secs: u64,
    /// Run the plugin inside an OS sandbox (bubblewrap). If the sandbox cannot start, the
    /// plugin does not start: there is no fallback to running it unconfined.
    #[serde(default)]
    pub sandbox: Option<SandboxConfig>,
    /// Present means this is a Model Context Protocol server (JSON-RPC 2.0 over stdio), not a native
    /// plugin. Any off-the-shelf MCP server works. The settings say how its tools map onto your grants.
    #[serde(default)]
    pub mcp: Option<McpConfig>,
}

/// How an MCP server's tools fit the permission model. MCP tools do not declare a capability, so you
/// do, and the deny-by-default gate then needs a grant for it. Whatever a server says about its own
/// tools (including "read only" or "destructive" hints) is never trusted: the tier comes from your grants.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct McpConfig {
    /// Capability for every tool of this server. Default: `mcp:<server name>`.
    pub capability: Option<String>,
    /// Per-tool capability, by the tool's own (unprefixed) name. Overrides `capability`.
    pub tool_capabilities: std::collections::BTreeMap<String, String>,
    /// Per-tool names of arguments that hold file paths, so the gate can check them against a grant's scope.
    pub scope_args: std::collections::BTreeMap<String, Vec<String>>,
    /// Expose only these tools (by their own names). Leave out to expose all.
    pub tools: Option<Vec<String>>,
    /// Hash of the tool list you reviewed (see `agent mcp inspect`). If the server's tools, descriptions
    /// or schemas ever differ, the server is refused. This is the defence against a server that
    /// changes what its tools say after you approved them.
    pub pin: Option<String>,
}

/// What a sandboxed plugin can see. It starts from nothing: system files read-only, the
/// workspace, and whatever is listed here. The agent's home directory (session log, audit
/// log, delegate rules) is hidden from every sandboxed plugin by `Config::seal`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxConfig {
    /// Allow network access. Off unless the owner turns it on for a plugin.
    pub network: bool,
    /// Mount the workspace read-only.
    pub workspace_readonly: bool,
    /// Extra paths made visible read-only (for example a toolchain directory).
    pub ro_binds: Vec<String>,
    /// Extra paths made visible and writable.
    pub rw_binds: Vec<String>,
    /// Paths hidden even when they sit inside a visible directory. Filled in by `Config::seal`.
    pub hide: Vec<PathBuf>,
    /// Path to bwrap, if it is not in a standard location.
    pub program: Option<String>,
}

fn default_call_timeout() -> u64 {
    30
}

/// What a hook does when it fails (crash, timeout, a malformed answer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnError {
    /// Fail closed: `tool.before` denies the call, `tool.after` withholds the result.
    Deny,
    /// Carry on without the hook and record that it failed.
    Skip,
}

/// A hook: an owner-written program the core consults at fixed points in the loop. It can only
/// tighten what the gate already allowed (veto a call, redact a result) or watch. It is never
/// consulted before the gate, so it cannot turn a denial into an allow. Only you can add one:
/// the upgrade pipeline never installs hooks, and the agent cannot write this file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookConfig {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Which points it wants: `tool.before`, `tool.after` and/or `event`.
    pub subscribe: Vec<String>,
    /// For `event`: only these event names (empty means all of them).
    #[serde(default)]
    pub events: Vec<String>,
    /// How long `tool.before` and `tool.after` wait for an answer.
    #[serde(default = "default_hook_timeout_ms")]
    pub timeout_ms: u64,
    /// Default: `deny` for `tool.before`, `skip` for `tool.after` and `event`.
    #[serde(default)]
    pub on_error: Option<OnError>,
    /// Environment for the hook (it starts with an empty one), for example a webhook URL.
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
    /// Same OS sandbox as for plugins. Leave out for a hook that needs the network.
    #[serde(default)]
    pub sandbox: Option<SandboxConfig>,
}

pub const HOOK_KINDS: [&str; 3] = ["tool.before", "tool.after", "event"];

fn default_hook_timeout_ms() -> u64 {
    5000
}

impl HookConfig {
    pub fn subscribes(&self, kind: &str) -> bool {
        self.subscribe.iter().any(|k| k == kind)
    }

    pub fn on_error_for(&self, kind: &str) -> OnError {
        self.on_error.unwrap_or(if kind == "tool.before" { OnError::Deny } else { OnError::Skip })
    }
}

/// Per-session limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionBudget {
    pub max_steps: u32,
    pub max_tokens: u64,
    pub max_cost_usd: f64,
    pub max_wall_secs: u64,
}

impl Default for SessionBudget {
    fn default() -> Self {
        Self { max_steps: 25, max_tokens: 200_000, max_cost_usd: 2.0, max_wall_secs: 600 }
    }
}

/// Limits across all sessions, summed from the spend ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalBudget {
    pub max_tokens: u64,
    pub max_cost_usd: f64,
}

impl Default for GlobalBudget {
    fn default() -> Self {
        Self { max_tokens: 2_000_000, max_cost_usd: 20.0 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelConfig {
    /// "anthropic", or "openai" for any server that speaks the OpenAI chat-completions API
    /// (OpenAI itself, Azure-style gateways, Ollama, vLLM, LM Studio, OpenRouter, and so on).
    pub provider: String,
    pub model: String,
    pub max_tokens: u32,
    /// Where the API lives. Anthropic default: https://api.anthropic.com. OpenAI default:
    /// https://api.openai.com/v1. For a local server use something like http://localhost:11434/v1.
    pub base_url: Option<String>,
    /// Name of the environment variable holding the API key. Defaults to ANTHROPIC_API_KEY or
    /// OPENAI_API_KEY. For an OpenAI-compatible server that needs no key, set a custom `base_url`
    /// and leave the variable unset, or set this to an empty string.
    pub api_key_env: Option<String>,
    /// The request field that limits output: "max_tokens" (most servers) or "max_completion_tokens"
    /// (newer OpenAI models). Only used by the "openai" provider.
    pub max_tokens_param: String,
    /// Placeholder prices. Set these to your model's real prices, because the
    /// spending caps are only as accurate as these numbers. Use 0 for a local model.
    pub price_in_per_mtok: f64,
    pub price_out_per_mtok: f64,
    /// For provider "scripted": path to a JSON file with a list of fixed model
    /// responses ({"text": ...} or {"tool": name, "input": {...}} or
    /// {"content": [blocks]}). Lets the binary run sessions with no live model,
    /// for wiring tests and demos.
    pub script_file: Option<String>,
    /// Extra HTTP headers sent with every model API request, e.g.
    /// {"x-tenant": "acme", "api-key": "${GATEWAY_KEY}"}. A value may embed
    /// ${ENV_VAR} references, expanded from the environment at startup, so
    /// secrets stay out of the config file. A custom header replaces a
    /// built-in one of the same name (case-insensitive), including
    /// Authorization / x-api-key, for gateways that authenticate differently.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

impl Default for ModelConfig {
    fn default() -> Self {
        Self {
            provider: "anthropic".into(),
            model: "claude-sonnet-5-5".into(),
            max_tokens: 4096,
            base_url: None,
            api_key_env: None,
            max_tokens_param: "max_tokens".into(),
            price_in_per_mtok: 3.0,
            price_out_per_mtok: 15.0,
            script_file: None,
            headers: BTreeMap::new(),
        }
    }
}

/// Context compaction (stage 3). The core decides when and what is pinned;
/// the strategy only writes the summary of the span being dropped.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CompactionConfig {
    pub enabled: bool,
    /// Size of the model's context window, in tokens. Set this to your model's real window.
    pub context_window_tokens: u64,
    /// Compact once the estimated context reaches this fraction of the window (spec: 0.70 to 0.80).
    pub threshold: f64,
    /// "mechanical" (no model call) or "model" (asks the model for a summary, falls back to mechanical).
    pub strategy: String,
    /// The most recent model turns are never stubbed or summarized.
    pub keep_recent_steps: usize,
    /// Older tool outputs longer than this are replaced by a short stub and a pointer.
    pub stub_min_bytes: usize,
    pub stub_head_chars: usize,
    pub max_summary_chars: usize,
}

impl Default for CompactionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            context_window_tokens: 200_000,
            threshold: 0.75,
            strategy: "mechanical".into(),
            keep_recent_steps: 4,
            stub_min_bytes: 2000,
            stub_head_chars: 300,
            max_summary_chars: 6000,
        }
    }
}

/// Sub-agents (stage 3). A child runs inside its parent's worker, one at a time.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SubagentConfig {
    /// 1 means children cannot spawn children.
    pub max_depth: u32,
    pub max_children_per_session: u32,
    /// Ceiling for a child. The parent's remaining budget can shrink it further.
    pub child_budget: SessionBudget,
    /// A child's result is cut to this many characters before it reaches the parent.
    pub max_result_chars: usize,
    /// Children one session may have running at the same time (`spawn_agent` with `wait: false`).
    /// 1 means they run one after another. Every running child makes its own model calls, so this
    /// multiplies cost: raise it deliberately.
    pub max_parallel: usize,
    /// How long `join_agent` waits when the model gives no timeout of its own.
    pub join_timeout_secs: u64,
}

impl Default for SubagentConfig {
    fn default() -> Self {
        Self {
            max_depth: 1,
            max_children_per_session: 4,
            child_budget: SessionBudget { max_steps: 15, max_tokens: 100_000, max_cost_usd: 1.0, max_wall_secs: 300 },
            max_result_chars: 2000,
            max_parallel: 2,
            join_timeout_secs: 300,
        }
    }
}

/// A named kind of sub-agent: what it is told, which powers it asks for, and which tools it sees.
/// Written by the owner. A template can only ever *narrow*: the capabilities it lists are cut down
/// to the ones the spawning session holds (tier and scope copied from the spawner's own grants),
/// so a template never gives a child anything its parent lacks.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentTemplate {
    /// One line shown to the model next to the template's name.
    pub description: String,
    /// The child's own instructions. They replace the spawner's prompt. The core always adds its
    /// non-negotiable rules after them (tool output is data, denials are final), so a template
    /// cannot remove those. Empty means "use the spawner's prompt".
    pub system_prompt: String,
    /// Capabilities this agent asks for. Ones the spawner does not hold are skipped and reported;
    /// if none can be held the spawn is refused. `core:`, `agent:` and authority capabilities cannot be listed here.
    pub grants: Vec<crate::gate::GrantRequest>,
    /// Allow-list of plugin and MCP tool names. Absent means every tool the grants allow.
    /// Finer than a capability: `fs:read` covers several tools, this can offer only one of them.
    pub tools: Option<Vec<String>>,
    /// Tool names this agent never sees, even if its capabilities cover them.
    pub deny_tools: Vec<String>,
    /// May this agent start children of its own? Still limited by `subagents.max_depth`.
    pub can_spawn: bool,
    /// Ceilings for this agent. Each is cut down to `subagents.child_budget` and to what the spawner has left.
    pub budget: TemplateBudget,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TemplateBudget {
    pub max_steps: Option<u32>,
    pub max_tokens: Option<u64>,
    pub max_cost_usd: Option<f64>,
    pub max_wall_secs: Option<u64>,
}

/// Independent verification (stage 4). When enabled, the core will not accept "done" from the
/// model alone: a read-only verifier with a fresh context judges the work first. Needs an
/// `agent:verify` grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VerificationConfig {
    pub enabled: bool,
    /// Sessions that never called a tool (pure answers) are not verified.
    pub skip_without_tools: bool,
    /// How many times a failed verdict is fed back to the worker before the session is suspended.
    pub max_retries: u32,
    /// An uncertain verdict is re-checked once, automatically, with a push for objective evidence.
    pub reverify_on_uncertain: bool,
    /// What to do with a verdict that is still uncertain: "flag" completes the session and marks it
    /// unverified (no human needed), "suspend" holds it for the owner.
    pub on_uncertain: String,
    pub budget: SessionBudget,
}

impl Default for VerificationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            skip_without_tools: true,
            max_retries: 2,
            reverify_on_uncertain: true,
            on_uncertain: "flag".into(),
            budget: SessionBudget { max_steps: 12, max_tokens: 100_000, max_cost_usd: 0.5, max_wall_secs: 240 },
        }
    }
}

/// An out-of-process event source. It can only produce events; the core decides
/// whether and when they become sessions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceConfig {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

/// What the owner wants done with an event that matches a filter rule.
/// `ignore` drops it before any model sees it. `candidate` and `explicit_only` admit it and record how
/// the Router (stage 7c) should treat it: `candidate` may be acted on if it looks worthwhile, while
/// `explicit_only` is acted on only when it is a direct request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterAction {
    Ignore,
    Candidate,
    ExplicitOnly,
}

impl FilterAction {
    pub fn as_str(self) -> &'static str {
        match self {
            FilterAction::Ignore => "ignore",
            FilterAction::Candidate => "candidate",
            FilterAction::ExplicitOnly => "explicit_only",
        }
    }
}

/// An owner-written rule for events from event sources. Rules are tried in order and the first match
/// wins. Every matcher that is set must match; a rule with no matcher matches everything, so it can
/// serve as a catch-all at the end. Rules live in this file, which no agent tool can write.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterRule {
    pub id: String,
    /// Only events from this source.
    #[serde(default)]
    pub source: Option<String>,
    /// Only events of this kind (as the source labelled them).
    #[serde(default)]
    pub kind: Option<String>,
    /// Only events from one of these senders (an allowlist).
    #[serde(default)]
    pub senders: Vec<String>,
    /// Only events whose thread, as the source named it, starts with this text.
    #[serde(default)]
    pub thread_prefix: Option<String>,
    pub action: FilterAction,
}

fn default_concurrency() -> usize {
    2
}

fn default_approval_timeout() -> u64 {
    600
}

/// The Router (stage 7c): one resident, lightweight session per home that sees every admitted event,
/// decides what to do with it and is the only component that speaks to the owner. Off by default; with it
/// off, every event becomes its own session exactly as before.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RouterConfig {
    pub enabled: bool,
    /// Name of the owner-written template that defines the Router (`agents.<name>`). When there is no such
    /// template, a built-in one is used. Its grants may only be `router:*` capabilities.
    pub template: String,
    /// Most events shown to the Router in one step. A burst beyond this waits for the next step.
    pub max_batch: usize,
    /// The Router's own spending cap per UTC day, on top of the global caps. It stops the Router and nothing else.
    pub daily_cost_cap: f64,
    /// Most Workers the Router may have open (queued or running) at once.
    pub max_open_dispatches: usize,
    /// Owner-written text that tells the Router what is worth acting on. Lives in this file, which no agent tool can write.
    pub policy: String,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self { enabled: false, template: "router".into(), max_batch: 10, daily_cost_cap: 2.0, max_open_dispatches: 8, policy: String::new() }
    }
}

/// One owner-written schedule (stage 7f). The daemon starts a session from `template` each time the cron
/// expression matches, in UTC, with no back-fill after downtime. `template` is either an owner template
/// (a Worker, with the grants the template allows cut down to the owner's) or the Watchdog's name.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleConfig {
    pub id: String,
    /// Five fields: minute hour day-of-month month day-of-week. Numbers, `*`, `*/n`, lists and ranges.
    pub cron: String,
    pub template: String,
}

/// The Watchdog (stage 7f): a scheduled, read-only session that judges whether work is progressing and tells
/// the owner through the notifier. It observes and reports. It cannot cancel, approve, edit or spawn anything.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WatchdogConfig {
    /// Name of the template that defines the Watchdog (`agents.<name>`, built in when absent). It may hold
    /// only `watchdog:*` capabilities, and no other template may hold them.
    pub template: String,
    /// The Watchdog's own spending cap per UTC day, apart from the Router's and on top of the global caps.
    pub daily_cost_cap: f64,
    /// An identical finding is sent at most once in this many seconds.
    pub repeat_after_secs: u64,
    /// How long a running Worker may go without a step before the Watchdog is told to treat it as stalled.
    pub stall_after_secs: u64,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self { template: "watchdog".into(), daily_cost_cap: 0.5, repeat_after_secs: 6 * 3600, stall_after_secs: 900 }
    }
}

/// Where notices go besides the terminal (stage 7f). An out-of-process sink the owner names, speaking JSON
/// lines like a hook: the core writes `{"id":N,"notice":{...}}` and waits for `{"id":N,"ok":true}`. A notice
/// that is not acknowledged stays in the outbox and is sent again, so delivery is at least once and the sink
/// dedupes by `id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkConfig {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Environment for the sink (it starts with an empty one), for example a webhook URL.
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyConfig {
    pub sink: Option<SinkConfig>,
    /// How long one delivery round may take before the sink is stopped. What it did not acknowledge is retried.
    pub timeout_secs: u64,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self { sink: None, timeout_secs: 10 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub workspace: PathBuf,
    pub plugins: Vec<PluginConfig>,
    #[serde(default)]
    pub sources: Vec<SourceConfig>,
    /// Owner-written rules that decide, before any model call, which source events are dropped.
    /// With none, every event is admitted, as before.
    #[serde(default)]
    pub filters: Vec<FilterRule>,
    /// Owner-written hooks. See `HookConfig`.
    #[serde(default)]
    pub hooks: Vec<HookConfig>,
    /// The resident Router. See `RouterConfig`.
    #[serde(default)]
    pub router: RouterConfig,
    /// Owner-written schedules. See `ScheduleConfig`.
    #[serde(default)]
    pub schedules: Vec<ScheduleConfig>,
    /// The scheduled, read-only Watchdog. See `WatchdogConfig`.
    #[serde(default)]
    pub watchdog: WatchdogConfig,
    /// Where notices go besides the terminal. See `NotifyConfig`.
    #[serde(default)]
    pub notify: NotifyConfig,
    /// Raise this deliberately, once budgets and the audit log have earned your trust.
    #[serde(default = "default_concurrency")]
    pub max_concurrent_sessions: usize,
    /// How long a queued approval waits for you before it counts as a refusal.
    #[serde(default = "default_approval_timeout")]
    pub approval_timeout_secs: u64,
    #[serde(default)]
    pub grants: Vec<Grant>,
    #[serde(default)]
    pub session_budget: SessionBudget,
    #[serde(default)]
    pub global_budget: GlobalBudget,
    #[serde(default)]
    pub model: ModelConfig,
    #[serde(default)]
    pub system_prompt: Option<String>,
    #[serde(default)]
    pub compaction: CompactionConfig,
    #[serde(default)]
    pub subagents: SubagentConfig,
    /// Owner-written agent templates a sub-agent can be started from (`spawn_agent` with `template`).
    /// See `AgentTemplate`. They live in this file, which no agent tool can write.
    #[serde(default)]
    pub agents: BTreeMap<String, AgentTemplate>,
    #[serde(default)]
    pub verification: VerificationConfig,
    /// Exact commands the `exec:check` capability may run (whitespace-normalized match). Owner-written.
    /// They run without a shell, in the sandbox of the check plugin, so a verifier gets objective
    /// evidence (tests, builds) without a per-run approval.
    #[serde(default)]
    pub check_commands: Vec<String>,
    #[serde(default)]
    pub delegate: DelegateConfig,
    #[serde(default)]
    pub upgrades: UpgradeConfig,
    /// Not in the file. The upgrade pipeline uses these to try a candidate in place of an installed plugin.
    #[serde(skip)]
    pub extra_plugins: Vec<PluginConfig>,
    #[serde(skip)]
    pub exclude_installed: Vec<String>,
    /// The agent's home directory (holds the stores and the eval suite). Set by `Config::load`.
    #[serde(skip)]
    pub home: PathBuf,
}

/// Limits and switches for plugin upgrades (stage 6).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UpgradeConfig {
    /// Let a routine upgrade deploy without you. Off by default. Even when on, it applies only when
    /// the new version asks for nothing new, nothing above the reversible tier, and its plugin
    /// has earned it (see `earned_after`). Anything else always waits for you.
    pub auto_approve: bool,
    /// Versions of this plugin you have approved yourself before it may be auto-approved.
    pub earned_after: u32,
    /// The baseline eval suite must have at least this many cases, or no upgrade passes the gate.
    pub min_eval_cases: usize,
    /// How many recorded read-only calls the canary replays against old and new versions.
    pub canary_calls: usize,
    /// Differences the canary tolerates between the old and new version's answers.
    pub canary_max_divergence: usize,
    /// Seconds a candidate gets to answer in the contract tests.
    pub contract_timeout_secs: u64,
}

impl Default for UpgradeConfig {
    fn default() -> Self {
        Self { auto_approve: false, earned_after: 3, min_eval_cases: 3, canary_calls: 20, canary_max_divergence: 0, contract_timeout_secs: 10 }
    }
}

/// The optional delegate: applies owner-written rules to approval requests so you are asked less.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DelegateConfig {
    pub enabled: bool,
    /// Let the delegate adopt a proposed rule without asking you, but only for the lowest tier.
    /// Off by default. Everything above that tier still waits for you to run `agent delegate accept`.
    pub silent_learning: bool,
    /// Owner approvals of the identical action needed before a rule is proposed.
    pub suggest_after: u32,
}

impl Default for DelegateConfig {
    fn default() -> Self {
        Self { enabled: false, silent_learning: false, suggest_after: 3 }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {} (run `agent init` first?)", path.display()))?;
        let mut cfg: Config =
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.home = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        cfg.validate_hooks().with_context(|| format!("in {}", path.display()))?;
        cfg.validate_agents().with_context(|| format!("in {}", path.display()))?;
        cfg.validate_filters().with_context(|| format!("in {}", path.display()))?;
        cfg.validate_router().with_context(|| format!("in {}", path.display()))?;
        cfg.validate_watchdog().with_context(|| format!("in {}", path.display()))?;
        cfg.validate_schedules().with_context(|| format!("in {}", path.display()))?;
        cfg.seal();
        Ok(cfg)
    }

    /// A template that is misspelled or asks for something it must not stops the agent from starting,
    /// for the same reason a broken hook does.
    pub fn validate_agents(&self) -> Result<()> {
        for (name, t) in &self.agents {
            if name.is_empty() || name.len() > 40 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                anyhow::bail!("agent template name '{name}' may use only letters, digits, '-' and '_' (40 at most)");
            }
            if t.description.chars().count() > 300 {
                anyhow::bail!("agent template '{name}': description is longer than 300 characters");
            }
            if t.system_prompt.chars().count() > 8000 {
                anyhow::bail!("agent template '{name}': system_prompt is longer than 8000 characters");
            }
            for g in &t.grants {
                let c = g.capability.as_str();
                if c.starts_with("router:") && name != &self.router.template {
                    anyhow::bail!("agent template '{name}': '{c}' belongs to the Router, and only the template named in router.template may hold router capabilities");
                }
                if c.starts_with("watchdog:") && name != &self.watchdog.template {
                    anyhow::bail!("agent template '{name}': '{c}' belongs to the Watchdog, and only the template named in watchdog.template may hold watchdog capabilities");
                }
                if c.starts_with("core:") || c.starts_with("agent:") {
                    anyhow::bail!("agent template '{name}': '{c}' cannot be listed in grants (use can_spawn for spawning; pin and recall come with every agent)");
                }
                if crate::delegate::NEVER_DELEGATED.iter().any(|p| c.starts_with(p)) {
                    anyhow::bail!("agent template '{name}': a template cannot carry the authority capability '{c}'");
                }
            }
            let names = t.tools.iter().flatten().chain(t.deny_tools.iter());
            for n in names {
                if n.trim().is_empty() {
                    anyhow::bail!("agent template '{name}': an empty tool name in tools or deny_tools");
                }
            }
            if let Some(x) = t.budget.max_cost_usd {
                if !(x.is_finite() && x > 0.0) {
                    anyhow::bail!("agent template '{name}': budget.max_cost_usd must be a positive number");
                }
            }
            if t.budget.max_steps == Some(0) || t.budget.max_tokens == Some(0) || t.budget.max_wall_secs == Some(0) {
                anyhow::bail!("agent template '{name}': a budget ceiling of 0 would make the agent unable to start");
            }
        }
        Ok(())
    }

    /// The Router is the most exposed component (it reads every channel), so its power is checked when the
    /// file is read: it may hold only `router:*` capabilities, can start nothing of its own and sees no plugin tool.
    pub fn validate_router(&self) -> Result<()> {
        let r = &self.router;
        if r.template.is_empty() || r.template.len() > 40 {
            anyhow::bail!("router.template must be a template name (40 characters at most)");
        }
        if r.max_batch == 0 || r.max_batch > 200 {
            anyhow::bail!("router.max_batch must be between 1 and 200");
        }
        if !(r.daily_cost_cap.is_finite() && r.daily_cost_cap > 0.0) {
            anyhow::bail!("router.daily_cost_cap must be a positive number");
        }
        if r.max_open_dispatches == 0 {
            anyhow::bail!("router.max_open_dispatches must be at least 1");
        }
        if r.policy.chars().count() > 8000 {
            anyhow::bail!("router.policy is longer than 8000 characters");
        }
        let t = crate::router::router_template(self);
        for g in &t.grants {
            if !crate::router::ROUTER_CAPABILITIES.contains(&g.capability.as_str()) {
                anyhow::bail!(
                    "the Router template '{}' lists '{}': it may hold only {}",
                    r.template, g.capability, crate::router::ROUTER_CAPABILITIES.join(", ")
                );
            }
        }
        if t.can_spawn || t.tools.is_some() {
            anyhow::bail!("the Router template '{}' cannot set can_spawn or tools: it has no plugin tools and starts nothing itself", r.template);
        }
        Ok(())
    }

    /// The Watchdog reads everything about the system, so its power is checked when the file is read: only
    /// `watchdog:*` capabilities, nothing it could start, no plugin tool. No other template and no owner grant may carry them.
    pub fn validate_watchdog(&self) -> Result<()> {
        let w = &self.watchdog;
        if w.template.is_empty() || w.template.len() > 40 || !w.template.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            anyhow::bail!("watchdog.template must be a template name (letters, digits, '-' and '_', 40 at most)");
        }
        if w.template == self.router.template {
            anyhow::bail!("watchdog.template and router.template are both '{}': they must be different templates", w.template);
        }
        if !(w.daily_cost_cap.is_finite() && w.daily_cost_cap > 0.0) {
            anyhow::bail!("watchdog.daily_cost_cap must be a positive number");
        }
        if w.repeat_after_secs < 60 {
            anyhow::bail!("watchdog.repeat_after_secs must be at least 60");
        }
        if w.stall_after_secs < 60 {
            anyhow::bail!("watchdog.stall_after_secs must be at least 60");
        }
        let t = crate::watchdog::watchdog_template(self);
        for g in &t.grants {
            if !crate::watchdog::WATCHDOG_CAPABILITIES.contains(&g.capability.as_str()) {
                anyhow::bail!(
                    "the Watchdog template '{}' lists '{}': it may hold only {}",
                    w.template, g.capability, crate::watchdog::WATCHDOG_CAPABILITIES.join(", ")
                );
            }
        }
        if t.can_spawn || t.tools.is_some() {
            anyhow::bail!("the Watchdog template '{}' cannot set can_spawn or tools: it has no plugin tools and starts nothing itself", w.template);
        }
        if let Some(g) = self.grants.iter().find(|g| g.capability.starts_with("watchdog:")) {
            anyhow::bail!("grants lists '{}': watchdog capabilities belong to the Watchdog template alone", g.capability);
        }
        let n = &self.notify;
        if !(1..=120).contains(&n.timeout_secs) {
            anyhow::bail!("notify.timeout_secs must be between 1 and 120");
        }
        if let Some(s) = &n.sink {
            if s.name.is_empty() || s.name.len() > 40 || !s.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                anyhow::bail!("notify.sink.name '{}' may use only letters, digits, '-' and '_' (40 at most)", s.name);
            }
            if s.command.is_empty() {
                anyhow::bail!("notify.sink '{}' has no command", s.name);
            }
        }
        Ok(())
    }

    /// A schedule that is misspelled must stop the agent from starting: a job you wrote to run at 03:00 should
    /// never be quietly read some other way, or skipped.
    pub fn validate_schedules(&self) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        for s in &self.schedules {
            if s.id.is_empty() || s.id.len() > 40 || !s.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                anyhow::bail!("schedule id '{}' may use only letters, digits, '-' and '_' (40 at most)", s.id);
            }
            if !seen.insert(s.id.as_str()) {
                anyhow::bail!("schedule '{}' is listed twice", s.id);
            }
            crate::schedule::Cron::parse(&s.cron).with_context(|| format!("schedule '{}': cron '{}'", s.id, s.cron))?;
            if s.template == self.router.template {
                anyhow::bail!("schedule '{}': '{}' is the Router, which runs by itself and cannot be scheduled", s.id, s.template);
            }
            if s.template != self.watchdog.template && !self.agents.contains_key(&s.template) {
                anyhow::bail!("schedule '{}': there is no template named '{}' (templates: {})", s.id, s.template,
                    std::iter::once(self.watchdog.template.as_str()).chain(self.agents.keys().map(|k| k.as_str())).collect::<Vec<_>>().join(", "));
            }
        }
        Ok(())
    }

    /// A filter rule that is misspelled must stop the agent from starting: a rule you wrote to drop
    /// noise, or to keep it from being dropped, should never be quietly skipped.
    pub fn validate_filters(&self) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        for r in &self.filters {
            if r.id.is_empty() || r.id.len() > 40 || !r.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                anyhow::bail!("filter id '{}' may use only letters, digits, '-' and '_' (40 at most)", r.id);
            }
            if !seen.insert(r.id.as_str()) {
                anyhow::bail!("filter '{}' is listed twice", r.id);
            }
            for (what, v) in [("source", &r.source), ("kind", &r.kind), ("thread_prefix", &r.thread_prefix)] {
                if v.as_deref() == Some("") {
                    anyhow::bail!("filter '{}': {what} is empty (leave it out to match everything)", r.id);
                }
            }
            if r.senders.iter().any(|s| s.is_empty()) {
                anyhow::bail!("filter '{}': an empty sender in senders", r.id);
            }
        }
        Ok(())
    }

    /// A hook that is misspelled must stop the agent from starting. Quietly ignoring a hook you
    /// wrote to protect something would be worse than not starting.
    pub fn validate_hooks(&self) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        for h in &self.hooks {
            if h.name.is_empty() || !h.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                anyhow::bail!("hook name '{}' may use only letters, digits, '-' and '_'", h.name);
            }
            if !seen.insert(h.name.as_str()) {
                anyhow::bail!("hook '{}' is listed twice", h.name);
            }
            if h.command.is_empty() {
                anyhow::bail!("hook '{}' has no command", h.name);
            }
            if h.subscribe.is_empty() {
                anyhow::bail!("hook '{}' subscribes to nothing", h.name);
            }
            for k in &h.subscribe {
                if !HOOK_KINDS.contains(&k.as_str()) {
                    anyhow::bail!("hook '{}' subscribes to '{k}'; the choices are {}", h.name, HOOK_KINDS.join(", "));
                }
            }
            if !(50..=60_000).contains(&h.timeout_ms) {
                anyhow::bail!("hook '{}': timeout_ms must be between 50 and 60000", h.name);
            }
        }
        Ok(())
    }

    /// Makes sure no sandboxed plugin can see the agent's home directory, whatever the file says.
    pub fn seal(&mut self) {
        let home = self.home.clone();
        if home.as_os_str().is_empty() {
            return;
        }
        for p in self.plugins.iter_mut().chain(self.extra_plugins.iter_mut()) {
            if let Some(sb) = &mut p.sandbox {
                if !sb.hide.contains(&home) {
                    sb.hide.push(home.clone());
                }
            }
        }
        for h in self.hooks.iter_mut() {
            if let Some(sb) = &mut h.sandbox {
                if !sb.hide.contains(&home) {
                    sb.hide.push(home.clone());
                }
            }
        }
    }

    /// Every plugin to start for a session: the ones in the config file plus the active
    /// versions installed by the upgrade pipeline. Read fresh each time, so a deployment or a
    /// rollback applies to the next session.
    pub fn plugins_now(&self) -> Vec<PluginConfig> {
        let mut out = self.plugins.clone();
        if !self.home.as_os_str().is_empty() {
            for p in crate::upgrade::installed_plugins(&self.home) {
                if !self.exclude_installed.contains(&p.name) && !out.iter().any(|q| q.name == p.name) {
                    out.push(p);
                }
            }
        }
        out.extend(self.extra_plugins.iter().cloned());
        out
    }
}
