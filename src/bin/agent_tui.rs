//! agent-tui: a Codex-style terminal UI for the agent core.
//!
//! Layout follows the Codex TUI shape: a session sidebar (with sub-agents
//! nested under their parent), a transcript of history cells (user,
//! assistant, tool calls, tool results, spawns, final), a composer at the
//! bottom, and a status line. Approvals appear as a modal, like Codex's
//! approval overlay. Rendering is ratatui + crossterm, the same stack
//! Codex uses; the core underneath is unchanged: sessions run through the
//! same Runner, gate, audit log and budgets as `agent run`.
//!
//! Keys: type + Enter submits a task as a new session. Tab switches focus
//! between composer and session list (j/k or arrows move, Enter selects).
//! PgUp/PgDn scroll the transcript. Composer editing: Left/Right/Home/End
//! move the cursor, Delete/Backspace edit, Ctrl-A/E/U/K/W, Up/Down recall
//! submitted tasks, bracketed paste inserts (newlines become spaces).
//! y/n answers an approval modal. Ctrl-C or Esc (in list focus) quits.
//! Typing `/` in the composer opens a command palette: it filters as you
//! type, Up/Down pick, Tab completes, Enter runs the highlighted command,
//! Esc dismisses it.
//!
//! Usage: agent-tui [--home DIR]

use agent_core::audit::AuditLog;
use agent_core::config::Config;
use agent_core::delegate::{Delegate, DelegatingApprover, Learning};
use agent_core::gate::Gate;
use agent_core::plugin::PluginHost;
use agent_core::provider;
use agent_core::runner::{clip, ApprovalRequest, Approver, Outcome, Runner};
use agent_core::store::{LogEntry, SessionRow, Store};
use anyhow::{bail, Result};
use crossterm::event::{self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers, KeyboardEnhancementFlags, MouseButton, MouseEventKind, PopKeyboardEnhancementFlags, PushKeyboardEnhancementFlags};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::ExecutableCommand;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use std::io::{self, Stdout};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---------------------------------------------------------------- approvals

struct ApprovalAsk {
    req: ApprovalRequest,
    /// (approved, always allow this tool+capability for this session)
    answer: Sender<(bool, bool)>,
}

/// Approver that asks in the TUI modal instead of the terminal. Parallel
/// sub-agents queue up: one modal at a time, in arrival order.
struct TuiApprover {
    tx: Sender<ApprovalAsk>,
    gate: Mutex<()>,
    always: Mutex<HashSet<String>>,
}

fn always_key(req: &ApprovalRequest) -> String {
    format!("{}:{}:{}", req.session_id, req.tool, req.capability)
}

impl Approver for TuiApprover {
    fn approve(&self, req: &ApprovalRequest) -> bool {
        if self.always.lock().unwrap_or_else(|e| e.into_inner()).contains(&always_key(req)) {
            return true;
        }
        let _one = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        // Another modal may have granted always-allow while we queued.
        if self.always.lock().unwrap_or_else(|e| e.into_inner()).contains(&always_key(req)) {
            return true;
        }
        let (answer_tx, answer_rx) = channel();
        if self.tx.send(ApprovalAsk { req: req.clone(), answer: answer_tx }).is_err() {
            return false;
        }
        let (approved, always) = answer_rx.recv().unwrap_or((false, false));
        if approved && always {
            self.always.lock().unwrap_or_else(|e| e.into_inner()).insert(always_key(req));
        }
        approved
    }
}

// ------------------------------------------------------------------- worker

enum WorkerMsg {
    Stream(i64, String),
    Started(i64),
    Finished(i64, String),
    Failed(String),
}

struct SharedApprover(Arc<TuiApprover>);
impl Approver for SharedApprover {
    fn approve(&self, req: &ApprovalRequest) -> bool {
        self.0.approve(req)
    }
}

fn run_task(
    home: PathBuf,
    cfg: Config,
    store: Arc<Store>,
    audit: Arc<AuditLog>,
    task: String,
    approval_tx: Sender<ApprovalAsk>,
    msg_tx: Sender<WorkerMsg>,
) {
    let sid = match store.enqueue_event("tui", &task, "owner") {
        Ok((_, sid)) => sid,
        Err(e) => {
            let _ = msg_tx.send(WorkerMsg::Failed(format!("enqueue: {e:#}")));
            return;
        }
    };
    match store.claim_session(sid) {
        Ok(true) => {}
        Ok(false) => {
            let _ = msg_tx.send(WorkerMsg::Failed(format!(
                "session {sid} was taken by a running daemon"
            )));
            return;
        }
        Err(e) => {
            let _ = msg_tx.send(WorkerMsg::Failed(format!("claim: {e:#}")));
            return;
        }
    }
    let _ = msg_tx.send(WorkerMsg::Started(sid));
    let outcome = (|| -> Result<Outcome> {
        let provider = provider::from_config(&cfg.model, &home)?;
        let mut host = PluginHost::start_for(&cfg)?;
        let gate = Gate::new(&cfg.workspace, &cfg.grants, &[home.clone()]);
        // One shared approver either way: separate instances would each
        // have their own modal gate and always-allow set.
        let tui_approver = Arc::new(TuiApprover {
            tx: approval_tx,
            gate: Mutex::new(()),
            always: Mutex::new(HashSet::new()),
        });
        let approver: Box<dyn Approver> = if cfg.delegate.enabled {
            Box::new(
                DelegatingApprover::new(Delegate::new(&home, &cfg.workspace), tui_approver)
                    .with_learning(Learning {
                        store: Arc::clone(&store),
                        audit: Arc::clone(&audit),
                        cfg: cfg.delegate.clone(),
                    }),
            )
        } else {
            Box::new(SharedApprover(tui_approver))
        };
        let stream_tx = msg_tx.clone();
        let sink = move |sid: i64, text: &str| {
            let _ = stream_tx.send(WorkerMsg::Stream(sid, text.to_string()));
        };
        let mut runner = Runner {
            cfg: &cfg,
            store: &store,
            audit: &audit,
            provider: provider.as_ref(),
            approver: approver.as_ref(),
            host: &mut host,
            gate: &gate,
            shutdown: None,
            stream_sink: Some(&sink),
        };
        runner.run_session(sid)
    })();
    match outcome {
        Ok(Outcome::Completed { .. }) => {
            let _ = msg_tx.send(WorkerMsg::Finished(sid, "completed".into()));
        }
        Ok(Outcome::Suspended { reason, .. }) => {
            let _ = msg_tx.send(WorkerMsg::Finished(sid, format!("suspended: {reason}")));
        }
        Ok(Outcome::Interrupted) => {
            let _ = msg_tx.send(WorkerMsg::Finished(sid, "interrupted".into()));
        }
        Ok(_) => {
            let _ = msg_tx.send(WorkerMsg::Finished(sid, "ended".into()));
        }
        Err(e) => {
            let _ = msg_tx.send(WorkerMsg::Failed(format!("session {sid}: {e:#}")));
        }
    }
}

// ---------------------------------------------------------------------- app

#[derive(PartialEq)]
enum Focus {
    Composer,
    Sessions,
}

struct App {
    home: PathBuf,
    cfg: Config,
    store: Arc<Store>,
    audit: Arc<AuditLog>,
    sessions: Vec<SessionRow>,
    list_state: ListState,
    selected: Option<i64>,
    transcript: Vec<Line<'static>>,
    transcript_key: (Option<i64>, usize),
    scroll: u16,
    follow: bool,
    input: String,
    cursor: usize,
    history: Vec<String>,
    history_idx: Option<usize>,
    history_draft: String,
    palette_sel: usize,
    file_sel: usize,
    sessions_rect: Rect,
    composer_rect: Rect,
    palette_dismissed: bool,
    show_help: bool,
    /// Session whose transcript view /clear blanked; refresh must not
    /// immediately reload it (auto-select + poll made /clear a no-op).
    cleared_sid: Option<i64>,
    focus: Focus,
    status: String,
    running: bool,
    running_sid: Option<i64>,
    streaming: String,
    running_since: Option<std::time::Instant>,
    quit_armed: bool,
    approval: Option<ApprovalAsk>,
    approval_scroll: u16,
    approval_rx: Receiver<ApprovalAsk>,
    approval_tx: Sender<ApprovalAsk>,
    msg_rx: Receiver<WorkerMsg>,
    msg_tx: Sender<WorkerMsg>,
}

impl App {
    fn refresh_sessions(&mut self) {
        if let Ok(rows) = self.store.list_sessions(60) {
            // Oldest first within the window, children right after parents
            // is overkill; id order already groups a swarm together.
            let mut rows = rows;
            rows.sort_by_key(|r| r.id);
            self.sessions = rows;
        }
        if self.selected.is_none() {
            self.selected = self.sessions.last().map(|r| r.id);
        }
        let idx = self
            .selected
            .and_then(|sid| self.sessions.iter().position(|r| r.id == sid));
        self.list_state.select(idx);
    }

    fn refresh_transcript(&mut self) {
        let Some(sid) = self.selected else { return };
        if self.cleared_sid == Some(sid) {
            self.transcript.clear();
            return;
        }
        let Ok(log) = self.store.load_log(sid) else { return };
        let key = (Some(sid), log.len());
        if key == self.transcript_key {
            return;
        }
        self.transcript_key = key;
        // Do not clear streaming here: the first log change after a task
        // starts (the user entry) lands after early tokens and would wipe
        // them. Streaming clears on submit and on finish instead.
        self.transcript = log.iter().flat_map(cell_lines).collect();
        if self.follow {
            self.scroll = self.transcript.len().min(u16::MAX as usize) as u16;
        }
    }

    fn submit(&mut self) {
        let task = self.input.trim().to_string();
        if task.is_empty() {
            return;
        }
        if self.running {
            self.status = "a session is already running; wait for it to finish".into();
            return;
        }
        if self.history.last() != Some(&task) {
            self.history.push(task.clone());
        }
        self.history_idx = None;
        self.input.clear();
        self.cursor = 0;
        self.running = true;
        self.streaming.clear();
        self.running_since = Some(std::time::Instant::now());
        self.quit_armed = false;
        self.follow = true;
        self.status = "running…".into();
        let (home, cfg, store, audit) = (
            self.home.clone(),
            self.cfg.clone(),
            Arc::clone(&self.store),
            Arc::clone(&self.audit),
        );
        let (atx, mtx) = (self.approval_tx.clone(), self.msg_tx.clone());
        std::thread::spawn(move || run_task(home, cfg, store, audit, task, atx, mtx));
    }

    fn drain(&mut self) {
        while let Ok(msg) = self.msg_rx.try_recv() {
            match msg {
                WorkerMsg::Stream(sid, text) => {
                    if Some(sid) == self.running_sid || self.running_sid.is_none() {
                        self.streaming.push_str(&text);
                    }
                }
                WorkerMsg::Started(sid) => {
                    self.cleared_sid = None;
                    self.running_sid = Some(sid);
                    self.selected = Some(sid);
                    self.status = format!("session {sid} running…");
                }
                WorkerMsg::Finished(sid, how) => {
                    self.streaming.clear();
                    self.running = false;
                    self.running_sid = None;
                    self.running_since = None;
                    self.status = format!("session {sid} {how}");
                }
                WorkerMsg::Failed(e) => {
                    self.running = false;
                    self.running_sid = None;
                    self.running_since = None;
                    self.status = e;
                }
            }
        }
        if self.approval.is_none() {
            if let Ok(ask) = self.approval_rx.try_recv() {
                self.approval = Some(ask);
                self.approval_scroll = 0;
            }
        }
    }
}

/// Byte index of the char boundary before/after `cursor`.
fn prev_boundary(s: &str, cursor: usize) -> usize {
    s[..cursor].char_indices().last().map(|(i, _)| i).unwrap_or(0)
}
fn next_boundary(s: &str, cursor: usize) -> usize {
    s[cursor..].chars().next().map(|c| cursor + c.len_utf8()).unwrap_or(s.len())
}

/// Ctrl-W: delete whitespace then the word before the cursor.
fn delete_word_before(input: &mut String, cursor: &mut usize) {
    let mut start = *cursor;
    while start > 0 {
        let p = prev_boundary(input, start);
        if !input[p..start].chars().all(char::is_whitespace) { break; }
        start = p;
    }
    while start > 0 {
        let p = prev_boundary(input, start);
        if input[p..start].chars().all(char::is_whitespace) { break; }
        start = p;
    }
    input.drain(start..*cursor);
    *cursor = start;
}

/// The `@token` being typed at the cursor, if any: (start byte, token).
fn at_token(input: &str, cursor: usize) -> Option<(usize, &str)> {
    let before = &input[..cursor.min(input.len())];
    let start = before.rfind('@')?;
    let token = &before[start + 1..];
    if token.contains(char::is_whitespace) {
        return None;
    }
    // '@' must start a word, not sit inside one (email-like text).
    if start > 0 && !before[..start].ends_with(char::is_whitespace) {
        return None;
    }
    Some((start, token))
}

/// Workspace files (depth <= 2, skipping hidden/target) whose relative
/// path contains the token, for @-mention completion.
fn file_matches(workspace: &std::path::Path, token: &str) -> Vec<String> {
    fn walk(dir: &std::path::Path, base: &std::path::Path, depth: usize, token: &str, out: &mut Vec<String>) {
        if depth > 2 || out.len() >= 8 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            let name = path.file_name().unwrap_or_default().to_string_lossy().to_string();
            if name.starts_with('.') || name == "target" || name == "node_modules" || name.ends_with(".db") {
                continue;
            }
            if path.is_dir() {
                walk(&path, base, depth + 1, token, out);
            } else if let Ok(rel) = path.strip_prefix(base) {
                let rel = rel.to_string_lossy().to_string();
                if rel.to_lowercase().contains(&token.to_lowercase()) {
                    out.push(rel);
                    if out.len() >= 8 {
                        return;
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(workspace, workspace, 0, token, &mut out);
    out
}

/// Slash commands offered by the composer palette: (name, description).
const COMMANDS: &[(&str, &str)] = &[
    ("help", "show commands and keys"),
    ("model", "show model, or /model <name> to switch"),
    ("sessions", "focus the session list (j/k to move)"),
    ("tail", "jump transcript to live tail"),
    ("clear", "clear composer and transcript view"),
    ("quit", "exit the TUI"),
];

/// Commands matching the composer input, when it is a bare `/prefix`
/// (no space yet). Empty when the palette should not show.
fn palette_matches(input: &str) -> Vec<&'static (&'static str, &'static str)> {
    let Some(prefix) = input.strip_prefix('/') else { return Vec::new() };
    if prefix.contains(char::is_whitespace) {
        return Vec::new();
    }
    let prefix = prefix.to_ascii_lowercase();
    COMMANDS.iter().filter(|(name, _)| name.starts_with(&prefix)).collect()
}

/// What Enter in the composer should do with the current input.
/// A known `/name` (args ignored) runs the command; an unknown bare
/// `/token` is reported but kept for editing; anything else -- including
/// slash-leading tasks like `/etc/hosts 裡有什麼` -- submits as a task.
#[derive(Debug, PartialEq)]
enum EnterAction {
    Run(&'static str, String),
    Unknown(String),
    Submit,
}

fn enter_action(input: &str) -> EnterAction {
    let Some(rest) = input.trim().strip_prefix('/') else { return EnterAction::Submit };
    let mut parts = rest.split_whitespace();
    let name = parts.next().unwrap_or("").to_ascii_lowercase();
    if let Some((known, _)) = COMMANDS.iter().find(|(n, _)| *n == name) {
        let arg = parts.collect::<Vec<_>>().join(" ");
        return EnterAction::Run(known, arg);
    }
    if parts.next().is_some() {
        return EnterAction::Submit;
    }
    EnterAction::Unknown(name)
}

impl App {
    fn palette_open(&self) -> bool {
        self.focus == Focus::Composer && !self.palette_dismissed && !palette_matches(&self.input).is_empty()
    }

    /// Runs a slash command by name. Returns true when the TUI should exit.
    fn run_command(&mut self, name: &str) -> bool {
        self.run_command_arg(name, "")
    }

    fn run_command_arg(&mut self, name: &str, arg: &str) -> bool {
        if !COMMANDS.iter().any(|(n, _)| *n == name) {
            self.status = format!("unknown command /{name} (try /help)");
            return false;
        }
        self.input.clear();
        self.cursor = 0;
        self.history_idx = None;
        self.palette_sel = 0;
        self.palette_dismissed = false;
        match name {
            "help" => self.show_help = true,
            "model" => {
                if arg.is_empty() {
                    self.status = format!("{} · {} (use /model <name> to switch)", self.cfg.model.provider, self.cfg.model.model);
                } else {
                    self.cfg.model.model = arg.to_string();
                    self.status = format!("model for next task: {} · {}", self.cfg.model.provider, self.cfg.model.model);
                }
            }
            "sessions" => self.focus = Focus::Sessions,
            "tail" => {
                self.cleared_sid = None;
                self.follow = true;
                self.scroll = self.transcript.len().min(u16::MAX as usize) as u16;
            }
            "clear" => {
                self.cleared_sid = self.selected;
                self.transcript.clear();
                self.scroll = 0;
                self.follow = false;
                self.status = "view cleared".into();
            }
            "quit" => return true,
            _ => unreachable!("known command checked above"),
        }
        false
    }
}

/// One session-log entry as transcript cell lines, Codex-style: a colored
/// marker per kind, tool calls compact, results dimmed.
fn cell_lines(e: &LogEntry) -> Vec<Line<'static>> {
    let dim = Style::default().fg(Color::DarkGray);
    let mut out: Vec<Line> = Vec::new();
    let push_text = |out: &mut Vec<Line>, marker: &str, style: Style, text: &str| {
        for (i, l) in text.lines().enumerate() {
            let m = if i == 0 { marker } else { "  " };
            out.push(Line::from(vec![
                Span::styled(m.to_string(), style.add_modifier(Modifier::BOLD)),
                Span::raw(l.to_string()),
            ]));
        }
        if text.is_empty() {
            out.push(Line::from(Span::styled(marker.to_string(), style)));
        }
    };
    match e.kind.as_str() {
        "user" => {
            let text = e.payload["text"].as_str().unwrap_or_default();
            push_text(&mut out, "› ", Style::default().fg(Color::Cyan), text);
        }
        "assistant" => {
            if let Some(blocks) = e.payload["content"].as_array() {
                for b in blocks {
                    match b["type"].as_str() {
                        Some("text") => {
                            let text = b["text"].as_str().unwrap_or_default();
                            if !text.trim().is_empty() {
                                push_text(&mut out, "• ", Style::default().fg(Color::Green), text);
                            }
                        }
                        Some("tool_use") => {
                            let name = b["name"].as_str().unwrap_or("?");
                            let input = clip(&b["input"].to_string(), 140);
                            out.push(Line::from(vec![
                                Span::styled("◆ ", Style::default().fg(Color::Yellow)),
                                Span::styled(name.to_string(), Style::default().add_modifier(Modifier::BOLD)),
                                Span::styled(format!(" {input}"), dim),
                            ]));
                        }
                        _ => {}
                    }
                }
            }
        }
        "tool_result" => {
            let content = e.payload["content"].as_str().unwrap_or_default();
            let is_err = e.payload["is_error"].as_bool().unwrap_or(false);
            let style = if is_err {
                Style::default().fg(Color::Red)
            } else {
                dim
            };
            let shown = clip(content, 600);
            for l in shown.lines() {
                out.push(Line::from(vec![
                    Span::styled("  └ ", dim),
                    Span::styled(l.to_string(), style),
                ]));
            }
        }
        "spawn" => {
            let child = e.payload["child"].as_i64().unwrap_or(-1);
            let async_ = e.payload["async"].as_bool().unwrap_or(false);
            out.push(Line::from(vec![
                Span::styled("▸ ", Style::default().fg(Color::Magenta)),
                Span::raw(format!(
                    "sub-agent session {child}{}",
                    if async_ { " (background)" } else { "" }
                )),
            ]));
        }
        "final" => {
            let text = e.payload["text"].as_str().unwrap_or_default();
            push_text(&mut out, "» ", Style::default().fg(Color::Green), text);
        }
        "note" | "handoff" | "compaction" => {
            let text = e.payload["text"].as_str().unwrap_or(&e.kind);
            push_text(&mut out, "○ ", dim, &clip(text, 300));
        }
        other => {
            out.push(Line::from(Span::styled(format!("· {other}"), dim)));
        }
    }
    out.push(Line::from(""));
    out
}

/// Rows a line occupies after wrapping at `inner_w` cells. `width` is in
/// terminal cells (CJK chars count 2), not chars; a blank line still
/// occupies one row. Counting chars instead undercounts both, which caps
/// max_scroll short of the real bottom and makes the tail unreachable.
fn wrapped_rows(width: usize, inner_w: usize) -> usize {
    let inner_w = inner_w.max(1);
    ((width + inner_w - 1) / inner_w).max(1)
}

fn status_color(status: &str) -> Color {
    match status {
        "completed" => Color::Green,
        "running" => Color::Yellow,
        "failed" | "interrupted" => Color::Red,
        "suspended" => Color::Magenta,
        _ => Color::Gray,
    }
}

fn draw(f: &mut Frame, app: &mut App) {
    let composer_h = (app.input.matches('\n').count() as u16 + 3).clamp(3, 8);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(composer_h),
            Constraint::Length(1),
        ])
        .split(f.area());
    app.composer_rect = rows[2];

    let title = format!(
        " agent  ·  {}  ·  {}",
        app.cfg.model.provider,
        app.cfg.workspace.display()
    );
    f.render_widget(
        Paragraph::new(Line::from(Span::styled(
            title,
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ))),
        rows[0],
    );

    // Narrow terminal: drop the sidebar so the transcript stays readable
    // instead of squeezing both panes into uselessness.
    let cols = if rows[1].width < 70 && app.focus == Focus::Sessions {
        // Narrow + list focus: the list gets the full width, otherwise
        // j/k would move a selection the user cannot see.
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(1), Constraint::Length(0)])
            .split(rows[1])
    } else if rows[1].width < 70 {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(0), Constraint::Min(1)])
            .split(rows[1])
    } else {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(34), Constraint::Min(20)])
            .split(rows[1])
    };

    let items: Vec<ListItem> = app
        .sessions
        .iter()
        .map(|r| {
            let indent = if r.parent_id.is_some() { "  ▸ " } else { "" };
            ListItem::new(Line::from(vec![
                Span::styled("● ", Style::default().fg(status_color(&r.status))),
                Span::raw(format!("{indent}#{} ", r.id)),
                Span::styled(clip(&r.goal.replace('\n', " "), 26), Style::default().fg(Color::Gray)),
            ]))
        })
        .collect();
    let list_block = Block::default()
        .borders(Borders::ALL)
        .title(" sessions ")
        .border_style(if app.focus == Focus::Sessions {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default().fg(Color::DarkGray)
        });
    let list = List::new(items)
        .block(list_block)
        .highlight_style(Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD));
    app.sessions_rect = cols[0];
    if cols[0].width > 0 {
        f.render_stateful_widget(list, cols[0], &mut app.list_state);
    }

    let head = match app.selected {
        Some(sid) => {
            let st = app
                .sessions
                .iter()
                .find(|r| r.id == sid)
                .map(|r| r.status.as_str())
                .unwrap_or("?");
            format!(" session {sid} · {st} ")
        }
        None => " transcript ".to_string(),
    };
    // Paragraph scroll counts wrapped rows; clamp to the last full page so
    // follow-tail lands on the content instead of past it.
    let inner_w = cols[1].width.saturating_sub(2).max(1) as usize;
    let inner_h = cols[1].height.saturating_sub(2) as usize;
    let wrapped: usize = app
        .transcript
        .iter()
        .map(|l| wrapped_rows(l.width(), inner_w))
        .sum::<usize>()
        .max(1);
    let max_scroll = wrapped.saturating_sub(inner_h).min(u16::MAX as usize) as u16;
    if app.follow || app.scroll > max_scroll {
        app.scroll = max_scroll;
    }
    let mut shown = app.transcript.clone();
    if app.running && !app.streaming.is_empty() && app.selected == app.running_sid {
        for (i, l) in app.streaming.lines().enumerate() {
            let marker = if i == 0 { "• " } else { "  " };
            shown.push(Line::from(vec![
                Span::styled(marker, Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
                Span::raw(l.to_string()),
            ]));
        }
        shown.push(Line::from(""));
    }
    let transcript = Paragraph::new(shown)
        .block(Block::default().borders(Borders::ALL).title(head))
        .wrap(Wrap { trim: false })
        .scroll((app.scroll, 0));
    if cols[1].width > 0 {
        f.render_widget(transcript, cols[1]);
    }

    let composer_block = Block::default()
        .borders(Borders::ALL)
        .title(if app.running { " working… " } else { " task (Enter run · Alt+Enter newline) " })
        .border_style(if app.focus == Focus::Composer {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default().fg(Color::DarkGray)
        });
    let cursor = app.cursor.min(app.input.len());
    let (before, after) = app.input.split_at(cursor);
    let mut composer_lines: Vec<Line> = Vec::new();
    for (i, part) in before.split('\n').enumerate() {
        let marker = if i == 0 { "› " } else { "  " };
        composer_lines.push(Line::from(vec![
            Span::styled(marker, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(part.to_string()),
        ]));
    }
    if let Some(last) = composer_lines.last_mut() {
        last.spans.push(Span::styled("▌", Style::default().fg(Color::Cyan)));
        let mut after_parts = after.split('\n');
        if let Some(first) = after_parts.next() {
            last.spans.push(Span::raw(first.to_string()));
        }
        for part in after_parts {
            composer_lines.push(Line::from(vec![
                Span::raw("  "),
                Span::raw(part.to_string()),
            ]));
        }
    }
    // Scroll so the cursor row stays visible inside the composer box.
    let composer_w = rows[2].width.saturating_sub(2).max(1) as usize;
    let inner_h = rows[2].height.saturating_sub(2).max(1) as usize;
    let cursor_row: usize = composer_lines
        .iter()
        .take(before.matches('\n').count() + 1)
        .map(|l| wrapped_rows(l.width(), composer_w))
        .sum::<usize>()
        .saturating_sub(1);
    let composer_scroll = cursor_row.saturating_sub(inner_h - 1);
    let composer = Paragraph::new(composer_lines)
        .block(composer_block)
        .wrap(Wrap { trim: false })
        .scroll((composer_scroll.min(u16::MAX as usize) as u16, 0));
    f.render_widget(composer, rows[2]);

    let help = "/ commands · Tab focus · up/down history · PgUp/PgDn scroll · Ctrl-C quit";
    let status = if let Some(since) = app.running_since {
        let secs = since.elapsed().as_secs();
        let frame = ["|", "/", "-", "\\"][(secs % 4) as usize];
        format!("{} {frame} {secs}s (Esc interrupt)", app.status)
    } else {
        app.status.clone()
    };
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(format!(" {status}  "), Style::default().fg(Color::Yellow)),
            Span::styled(help, Style::default().fg(Color::DarkGray)),
        ])),
        rows[3],
    );

    if app.palette_open() {
        let matches = palette_matches(&app.input);
        let sel = app.palette_sel.min(matches.len() - 1);
        let height = (matches.len() as u16 + 2).min(rows[2].y);
        if height >= 3 {
            let area = Rect {
                x: rows[2].x,
                y: rows[2].y - height,
                width: 52.min(rows[2].width),
                height,
            };
            let items: Vec<ListItem> = matches
                .iter()
                .map(|(name, desc)| {
                    ListItem::new(Line::from(vec![
                        Span::styled(format!("/{name}"), Style::default().add_modifier(Modifier::BOLD)),
                        Span::styled(format!("  {desc}"), Style::default().fg(Color::Gray)),
                    ]))
                })
                .collect();
            let mut state = ListState::default();
            state.select(Some(sel));
            f.render_widget(Clear, area);
            f.render_stateful_widget(
                List::new(items)
                    .block(
                        Block::default()
                            .borders(Borders::ALL)
                            .title(" commands · up/down pick · Tab complete · Enter run ")
                            .border_style(Style::default().fg(Color::Cyan)),
                    )
                    .highlight_style(Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)),
                area,
                &mut state,
            );
        }
    }

    if app.focus == Focus::Composer && !app.palette_open() {
        if let Some((_, token)) = at_token(&app.input, app.cursor) {
            let matches = file_matches(&app.cfg.workspace, token);
            if !matches.is_empty() {
                let sel = app.file_sel.min(matches.len() - 1);
                let height = (matches.len() as u16 + 2).min(rows[2].y);
                if height >= 3 {
                    let area = Rect { x: rows[2].x, y: rows[2].y - height, width: 52.min(rows[2].width), height };
                    let items: Vec<ListItem> = matches.iter().map(|m| ListItem::new(format!("@{m}"))).collect();
                    let mut state = ListState::default();
                    state.select(Some(sel));
                    f.render_widget(Clear, area);
                    f.render_stateful_widget(
                        List::new(items)
                            .block(Block::default().borders(Borders::ALL)
                                .title(" files · up/down pick · Tab complete ")
                                .border_style(Style::default().fg(Color::Cyan)))
                            .highlight_style(Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)),
                        area, &mut state);
                }
            }
        }
    }

    if app.show_help {
        let area = centered(f.area(), 60, 50);
        let mut body = vec![Line::from(Span::styled(
            "commands",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ))];
        for (name, desc) in COMMANDS {
            body.push(Line::from(vec![
                Span::styled(format!("/{name}"), Style::default().add_modifier(Modifier::BOLD)),
                Span::styled(format!("  {desc}"), Style::default().fg(Color::Gray)),
            ]));
        }
        body.push(Line::from(""));
        body.push(Line::from("Tab focus · j/k sessions · PgUp/PgDn scroll · /tail live tail"));
        body.push(Line::from("y/n approval · Ctrl-C quit · any key closes this help"));
        f.render_widget(Clear, area);
        f.render_widget(
            Paragraph::new(body)
                .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::Cyan)))
                .wrap(Wrap { trim: false }),
            area,
        );
    }

    if let Some(ask) = &app.approval {
        let area = centered(f.area(), 80, 70);
        let req = &ask.req;
        // Full args, pretty-printed and scrollable (j/k or PgUp/PgDn):
        // approving a truncated command is approving blind.
        let args = serde_json::to_string_pretty(&req.args).unwrap_or_else(|_| req.args.to_string());
        let mut body = vec![
            Line::from(Span::styled(
                "approval needed",
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )),
            Line::from(format!("session {} · {} ({})", req.session_id, req.tool, req.plugin)),
            Line::from(format!("capability {} · tier {}", req.capability, req.tier.as_str())),
            Line::from(""),
        ];
        body.extend(args.lines().map(|l| Line::from(l.to_string())));
        body.push(Line::from(""));
        body.push(Line::from(vec![
            Span::styled("[y] approve   ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            Span::styled("[a] always for this session   ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::styled("[n] deny   ", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
            Span::styled("[j/k] scroll args", Style::default().fg(Color::Gray)),
        ]));
        let inner_w = area.width.saturating_sub(2).max(1) as usize;
        let inner_h = area.height.saturating_sub(2) as usize;
        let wrapped: usize = body.iter().map(|l| wrapped_rows(l.width(), inner_w)).sum();
        let max_scroll = wrapped.saturating_sub(inner_h).min(u16::MAX as usize) as u16;
        if app.approval_scroll > max_scroll {
            app.approval_scroll = max_scroll;
        }
        f.render_widget(Clear, area);
        f.render_widget(
            Paragraph::new(body)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(Color::Yellow)),
                )
                .wrap(Wrap { trim: false })
                .scroll((app.approval_scroll, 0)),
            area,
        );
    }
}

fn centered(area: Rect, pct_x: u16, pct_y: u16) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - pct_y) / 2),
            Constraint::Percentage(pct_y),
            Constraint::Percentage((100 - pct_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - pct_x) / 2),
            Constraint::Percentage(pct_x),
            Constraint::Percentage((100 - pct_x) / 2),
        ])
        .split(v[1])[1]
}

fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut home = std::env::var("AGENT_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(".agent"));
    if args.first().map(|a| a == "--home").unwrap_or(false) {
        if args.len() < 2 {
            bail!("--home needs a directory");
        }
        home = PathBuf::from(args[1].clone());
        args.drain(0..2);
    }
    std::fs::create_dir_all(&home)?;
    let home = home.canonicalize()?;
    let cfg = Config::load(&home.join("config.json"))?;
    let store = Arc::new(Store::open(&home.join("sessions.db"))?);
    let audit = Arc::new(AuditLog::open(&home.join("audit.db"))?);
    let (approval_tx, approval_rx) = channel();
    let (msg_tx, msg_rx) = channel();
    let mut app = App {
        home,
        cfg,
        store,
        audit,
        sessions: Vec::new(),
        list_state: ListState::default(),
        selected: None,
        transcript: Vec::new(),
        transcript_key: (None, 0),
        scroll: 0,
        follow: true,
        input: String::new(),
        cursor: 0,
        history: Vec::new(),
        history_idx: None,
        history_draft: String::new(),
        palette_sel: 0,
        file_sel: 0,
        sessions_rect: Rect::default(),
        composer_rect: Rect::default(),
        palette_dismissed: false,
        show_help: false,
        cleared_sid: None,
        focus: Focus::Composer,
        status: "ready".into(),
        running: false,
        running_sid: None,
        streaming: String::new(),
        running_since: None,
        quit_armed: false,
        approval: None,
        approval_scroll: 0,
        approval_rx,
        approval_tx,
        msg_rx,
        msg_tx,
    };
    app.refresh_sessions();
    app.refresh_transcript();

    // A panic must not leave the user's terminal in raw alt-screen mode.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = io::stdout().execute(DisableBracketedPaste);
        let _ = io::stdout().execute(DisableMouseCapture);
        let _ = io::stdout().execute(PopKeyboardEnhancementFlags);
        let _ = io::stdout().execute(LeaveAlternateScreen);
        default_hook(info);
    }));
    enable_raw_mode()?;
    io::stdout().execute(EnterAlternateScreen)?;
    io::stdout().execute(EnableBracketedPaste)?;
    io::stdout().execute(EnableMouseCapture)?;
    // Lets supporting terminals report Shift+Enter distinctly (newline).
    let _ = io::stdout().execute(PushKeyboardEnhancementFlags(
        KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES,
    ));
    let backend = ratatui::backend::CrosstermBackend::new(io::stdout());
    let mut terminal: Terminal<ratatui::backend::CrosstermBackend<Stdout>> =
        Terminal::new(backend)?;
    let result = event_loop(&mut terminal, &mut app);
    disable_raw_mode()?;
    io::stdout().execute(DisableBracketedPaste)?;
    io::stdout().execute(DisableMouseCapture)?;
    let _ = io::stdout().execute(PopKeyboardEnhancementFlags);
    io::stdout().execute(LeaveAlternateScreen)?;
    result
}

fn event_loop(
    terminal: &mut Terminal<ratatui::backend::CrosstermBackend<Stdout>>,
    app: &mut App,
) -> Result<()> {
    let mut last_snapshot: Option<String> = None;
    loop {
        app.drain();
        app.refresh_sessions();
        app.refresh_transcript();
        // Skip redraws when nothing visible changed: drawing clones the
        // whole transcript, which is wasteful on a 200ms idle poll.
        let size = terminal.size().unwrap_or_default();
        let snapshot = format!(
            "{:?}|{:?}|{}|{}|{}|{:?}|{}|{}|{}|{}|{}x{}|{}|{}|{}|{}|{}",
            app.transcript_key,
            app.selected,
            app.input,
            app.cursor,
            app.scroll,
            app.focus == Focus::Composer,
            app.status,
            app.approval.is_some(),
            app.approval_scroll,
            app.running_since.map(|t| t.elapsed().as_secs()).unwrap_or(0),
            size.width,
            size.height,
            app.sessions.iter().map(|r| format!("{}:{}", r.id, r.status)).collect::<Vec<_>>().join(","),
            app.palette_sel,
            app.file_sel,
            app.show_help,
            app.streaming.len(),
        );
        if last_snapshot.as_deref() != Some(&snapshot) {
            terminal.draw(|f| draw(f, app))?;
            last_snapshot = Some(snapshot);
        }

        let poll_ms = if app.running { 50 } else { 200 };
        if !event::poll(Duration::from_millis(poll_ms))? {
            continue;
        }
        let ev = event::read()?;
        if let Event::Paste(text) = ev {
            if app.focus == Focus::Composer && app.approval.is_none() {
                let flat: String = text.replace("\r\n", "\n").replace('\r', "\n").replace('\t', "  ");
                app.input.insert_str(app.cursor, &flat);
                app.cursor += flat.len();
                app.palette_sel = 0;
                app.palette_dismissed = false;
            }
            continue;
        }
        if let Event::Mouse(m) = ev {
            match m.kind {
                MouseEventKind::ScrollUp => {
                    app.follow = false;
                    app.scroll = app.scroll.saturating_sub(3);
                }
                MouseEventKind::ScrollDown => {
                    app.scroll = app.scroll.saturating_add(3);
                }
                MouseEventKind::Down(MouseButton::Left) => {
                    let r = app.sessions_rect;
                    if r.width > 0 && m.column > r.x && m.column < r.x + r.width
                        && m.row > r.y && m.row < r.y + r.height
                    {
                        let offset = app.list_state.offset();
                        let idx = offset + (m.row - r.y - 1) as usize;
                        if idx < app.sessions.len() {
                            app.cleared_sid = None;
                            app.selected = Some(app.sessions[idx].id);
                            app.focus = Focus::Sessions;
                            app.follow = true;
                        }
                    } else {
                        let c = app.composer_rect;
                        if m.column >= c.x && m.column < c.x + c.width
                            && m.row >= c.y && m.row < c.y + c.height
                        {
                            app.focus = Focus::Composer;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        let Event::Key(key) = ev else { continue };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            if app.running && !app.quit_armed {
                app.quit_armed = true;
                app.status = "session running; Ctrl-C again to quit anyway, Esc to interrupt it".into();
                continue;
            }
            return Ok(());
        }
        if key.code == KeyCode::Esc && app.running && app.approval.is_none() && !app.palette_open() {
            if let Some(sid) = app.running_sid {
                let _ = app.store.request_interrupt(sid);
                app.status = format!("interrupt requested for session {sid}");
            }
            continue;
        }
        if let Some(ask) = app.approval.take() {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    let _ = ask.answer.send((true, false));
                    app.status = "approved".into();
                }
                KeyCode::Char('a') | KeyCode::Char('A') => {
                    let _ = ask.answer.send((true, true));
                    app.status = "approved (always for this session)".into();
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    let _ = ask.answer.send((false, false));
                    app.status = "denied".into();
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    app.approval_scroll = app.approval_scroll.saturating_add(1);
                    app.approval = Some(ask);
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    app.approval_scroll = app.approval_scroll.saturating_sub(1);
                    app.approval = Some(ask);
                }
                KeyCode::PageDown => {
                    app.approval_scroll = app.approval_scroll.saturating_add(10);
                    app.approval = Some(ask);
                }
                KeyCode::PageUp => {
                    app.approval_scroll = app.approval_scroll.saturating_sub(10);
                    app.approval = Some(ask);
                }
                _ => app.approval = Some(ask),
            }
            continue;
        }
        if app.show_help {
            app.show_help = false;
            continue;
        }
        if app.palette_open() {
            let matches = palette_matches(&app.input);
            match key.code {
                KeyCode::Up => {
                    app.palette_sel = app.palette_sel.saturating_sub(1);
                    continue;
                }
                KeyCode::Down => {
                    app.palette_sel = (app.palette_sel + 1).min(matches.len() - 1);
                    continue;
                }
                KeyCode::Tab => {
                    let name = matches[app.palette_sel.min(matches.len() - 1)].0;
                    app.input = format!("/{name}");
                    app.cursor = app.input.len();
                    continue;
                }
                KeyCode::Enter => {
                    let name = matches[app.palette_sel.min(matches.len() - 1)].0;
                    if app.run_command(name) {
                        return Ok(());
                    }
                    continue;
                }
                KeyCode::Esc => {
                    app.palette_dismissed = true;
                    continue;
                }
                _ => {}
            }
        }
        if app.focus == Focus::Composer && !app.palette_open() {
            if let Some((start, token)) = at_token(&app.input, app.cursor) {
                let matches = file_matches(&app.cfg.workspace, token);
                if !matches.is_empty() {
                    match key.code {
                        KeyCode::Up => {
                            app.file_sel = app.file_sel.saturating_sub(1);
                            continue;
                        }
                        KeyCode::Down => {
                            app.file_sel = (app.file_sel + 1).min(matches.len() - 1);
                            continue;
                        }
                        KeyCode::Tab => {
                            let pick = &matches[app.file_sel.min(matches.len() - 1)];
                            let end = app.cursor;
                            app.input.replace_range(start..end, &format!("@{pick} "));
                            app.cursor = start + pick.len() + 2;
                            app.file_sel = 0;
                            continue;
                        }
                        _ => {}
                    }
                }
            }
        }
        match key.code {
            KeyCode::Tab => {
                app.focus = if app.focus == Focus::Composer {
                    Focus::Sessions
                } else {
                    Focus::Composer
                };
            }
            KeyCode::PageUp => {
                app.follow = false;
                app.scroll = app.scroll.saturating_sub(10);
            }
            KeyCode::PageDown => {
                app.scroll = app.scroll.saturating_add(10);
            }
            KeyCode::End if app.focus == Focus::Sessions => {
                app.follow = true;
                app.scroll = app.transcript.len().min(u16::MAX as usize) as u16;
            }
            _ if app.focus == Focus::Sessions => match key.code {
                KeyCode::Char('j') | KeyCode::Down => move_selection(app, 1),
                KeyCode::Char('k') | KeyCode::Up => move_selection(app, -1),
                KeyCode::Esc | KeyCode::Char('q') => return Ok(()),
                _ => {}
            },
            _ => match key.code {
                KeyCode::Enter
                    if key.modifiers.contains(KeyModifiers::ALT)
                        || key.modifiers.contains(KeyModifiers::SHIFT) =>
                {
                    app.input.insert(app.cursor, '\n');
                    app.cursor += 1;
                }
                KeyCode::Enter => match enter_action(&app.input) {
                    EnterAction::Run(name, arg) => {
                        if app.run_command_arg(name, &arg) {
                            return Ok(());
                        }
                    }
                    EnterAction::Unknown(name) => {
                        app.status = format!("unknown command /{name} (try /help)");
                    }
                    EnterAction::Submit => app.submit(),
                },
                KeyCode::Backspace => {
                    if app.cursor > 0 {
                        let p = prev_boundary(&app.input, app.cursor);
                        app.input.drain(p..app.cursor);
                        app.cursor = p;
                    }
                    app.palette_sel = 0;
                    app.palette_dismissed = false;
                }
                KeyCode::Delete => {
                    if app.cursor < app.input.len() {
                        let n = next_boundary(&app.input, app.cursor);
                        app.input.drain(app.cursor..n);
                    }
                }
                KeyCode::Left => app.cursor = prev_boundary(&app.input, app.cursor),
                KeyCode::Right => app.cursor = next_boundary(&app.input, app.cursor),
                KeyCode::Home => app.cursor = 0,
                KeyCode::End => app.cursor = app.input.len(),
                KeyCode::Up => {
                    if !app.history.is_empty() {
                        let idx = match app.history_idx {
                            None => {
                                app.history_draft = app.input.clone();
                                app.history.len() - 1
                            }
                            Some(0) => 0,
                            Some(i) => i - 1,
                        };
                        app.history_idx = Some(idx);
                        app.input = app.history[idx].clone();
                        app.cursor = app.input.len();
                    }
                }
                KeyCode::Down => {
                    if let Some(i) = app.history_idx {
                        if i + 1 < app.history.len() {
                            app.history_idx = Some(i + 1);
                            app.input = app.history[i + 1].clone();
                        } else {
                            app.history_idx = None;
                            app.input = app.history_draft.clone();
                        }
                        app.cursor = app.input.len();
                    }
                }
                KeyCode::Char(c) if key.modifiers.contains(KeyModifiers::CONTROL) => match c {
                    'a' => app.cursor = 0,
                    'e' => app.cursor = app.input.len(),
                    'u' => {
                        app.input.drain(..app.cursor);
                        app.cursor = 0;
                    }
                    'k' => app.input.truncate(app.cursor),
                    'w' => delete_word_before(&mut app.input, &mut app.cursor),
                    _ => {}
                },
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    app.input.insert(app.cursor, c);
                    app.cursor += c.len_utf8();
                    app.palette_sel = 0;
                    app.palette_dismissed = false;
                }
                _ => {}
            },
        }
    }
}

fn move_selection(app: &mut App, delta: i64) {
    if app.sessions.is_empty() {
        return;
    }
    let cur = app
        .selected
        .and_then(|sid| app.sessions.iter().position(|r| r.id == sid))
        .unwrap_or(0) as i64;
    let next = (cur + delta).clamp(0, app.sessions.len() as i64 - 1) as usize;
    app.cleared_sid = None;
    app.selected = Some(app.sessions[next].id);
    app.follow = true;
    app.scroll = app.transcript.len().min(u16::MAX as usize) as u16;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_rows_counts_cells_not_chars() {
        // 30 CJK chars = 60 cells; at 20 cells wide that is 3 rows, not 2.
        let line = Line::from("中".repeat(30));
        assert_eq!(line.width(), 60);
        assert_eq!(wrapped_rows(line.width(), 20), 3);
        // A blank separator line still occupies a row.
        assert_eq!(wrapped_rows(0, 20), 1);
        assert_eq!(wrapped_rows(100, 20), 5);
        assert_eq!(wrapped_rows(1, 0), 1);
    }

    #[test]
    fn editing_boundaries_and_word_delete() {
        let s = "a中b";
        assert_eq!(prev_boundary(s, 4), 1);
        assert_eq!(next_boundary(s, 1), 4);
        assert_eq!(prev_boundary(s, 0), 0);
        assert_eq!(next_boundary(s, 5), 5);
        let mut input = "hello world  ".to_string();
        let mut cursor = input.len();
        delete_word_before(&mut input, &mut cursor);
        assert_eq!(input, "hello ");
        assert_eq!(cursor, 6);
        delete_word_before(&mut input, &mut cursor);
        assert_eq!(input, "");
    }

    #[test]
    fn at_token_detection() {
        assert_eq!(at_token("fix @src/ma", 11), Some((4, "src/ma")));
        assert_eq!(at_token("@", 1), Some((0, "")));
        assert_eq!(at_token("mail a@b", 8), None);
        assert_eq!(at_token("@a b", 4), None);
        assert_eq!(at_token("hello", 5), None);
    }

    #[test]
    fn palette_matches_prefix_only() {
        assert_eq!(palette_matches("/").len(), COMMANDS.len());
        let names: Vec<_> = palette_matches("/c").iter().map(|(n, _)| *n).collect();
        assert_eq!(names, vec!["clear"]);
        assert!(palette_matches("/help now").is_empty());
        assert!(palette_matches("hello").is_empty());
        assert!(palette_matches("/zzz").is_empty());
        assert_eq!(palette_matches("/C").len(), 1);
    }

    #[test]
    fn enter_action_commands_vs_slash_tasks() {
        assert_eq!(enter_action("/clear"), EnterAction::Run("clear", "".into()));
        assert_eq!(enter_action("/HELP"), EnterAction::Run("help", "".into()));
        assert_eq!(enter_action("/model gpt-x"), EnterAction::Run("model", "gpt-x".into()));
        assert_eq!(enter_action("/zzz"), EnterAction::Unknown("zzz".into()));
        assert_eq!(enter_action("/"), EnterAction::Unknown("".into()));
        // Slash-leading tasks with arguments are tasks, not commands.
        assert_eq!(enter_action("/etc/hosts 裡有什麼"), EnterAction::Submit);
        assert_eq!(enter_action("hello"), EnterAction::Submit);
    }
}
