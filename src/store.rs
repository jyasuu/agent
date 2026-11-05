use anyhow::{anyhow, Context, Result};
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, TransactionBehavior};
use serde_json::Value;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, source TEXT NOT NULL, payload TEXT NOT NULL,
  status TEXT NOT NULL, created_at INTEGER NOT NULL, dedupe_key TEXT);
CREATE TABLE IF NOT EXISTS threads(
  id TEXT PRIMARY KEY, source TEXT NOT NULL, last_event_id INTEGER NOT NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS filter_stats(
  day INTEGER NOT NULL, rule TEXT NOT NULL, action TEXT NOT NULL, count INTEGER NOT NULL,
  PRIMARY KEY(day, rule, action));
CREATE TABLE IF NOT EXISTS router_inbox(
  event_id INTEGER PRIMARY KEY, created_at INTEGER NOT NULL, shown_at INTEGER);
CREATE TABLE IF NOT EXISTS subscriptions(
  session_id INTEGER NOT NULL, thread TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(session_id, thread));
CREATE TABLE IF NOT EXISTS mailbox(
  id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL, event_id INTEGER NOT NULL, created_at INTEGER NOT NULL,
  delivered_at INTEGER, returned_at INTEGER, UNIQUE(session_id, event_id));
CREATE TABLE IF NOT EXISTS thread_links(
  a TEXT NOT NULL, b TEXT NOT NULL, by_session INTEGER NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(a, b));
CREATE TABLE IF NOT EXISTS replies(
  id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL, channel TEXT NOT NULL,
  text TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS schedule_state(
  id TEXT PRIMARY KEY, last_slot INTEGER NOT NULL, last_session INTEGER);
CREATE TABLE IF NOT EXISTS notices(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, severity TEXT NOT NULL, text TEXT NOT NULL,
  session_id INTEGER, created_at INTEGER NOT NULL, delivered_at INTEGER,
  attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT);
CREATE INDEX IF NOT EXISTS notices_key ON notices(kind, key, created_at);
CREATE TABLE IF NOT EXISTS health(
  component TEXT PRIMARY KEY, last_ok INTEGER, last_error_at INTEGER, last_error TEXT,
  error_count INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS upgrades(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL, session_id INTEGER NOT NULL,
  hash TEXT NOT NULL, report TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS approvals(
  id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL, tool TEXT NOT NULL,
  capability TEXT NOT NULL, tier TEXT NOT NULL, args TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL, decided_at INTEGER);
CREATE TABLE IF NOT EXISTS sessions(
  id INTEGER PRIMARY KEY, event_id INTEGER NOT NULL REFERENCES events(id),
  owner TEXT NOT NULL, status TEXT NOT NULL, interrupt INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  parent_id INTEGER, depth INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS session_log(
  session_id INTEGER NOT NULL, seq INTEGER NOT NULL, kind TEXT NOT NULL,
  payload TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(session_id, seq));
CREATE TABLE IF NOT EXISTS spend(
  id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL, input_tokens INTEGER NOT NULL,
  output_tokens INTEGER NOT NULL, cost_usd REAL NOT NULL, created_at INTEGER NOT NULL);
CREATE TRIGGER IF NOT EXISTS log_no_update BEFORE UPDATE ON session_log
  BEGIN SELECT RAISE(ABORT, 'session_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS log_no_delete BEFORE DELETE ON session_log
  BEGIN SELECT RAISE(ABORT, 'session_log is append-only'); END;
";

const MAX_THREAD_CHARS: usize = 200;
const MAX_LABEL_CHARS: usize = 100;

/// What an event source says about an event besides its text, plus what the core decided about it.
/// Everything is optional, so a source that sends none of it behaves exactly as before.
/// When passed in, `thread` is the name as the source sent it; when read back it is the stored name,
/// which has the source's name in front.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventMeta {
    pub thread: Option<String>,
    pub kind: Option<String>,
    pub sender: Option<String>,
    /// The filter rule that admitted the event, or "(default)".
    pub rule: Option<String>,
    /// What the rule said to do with it: "candidate" or "explicit_only".
    pub disposition: Option<String>,
}

/// Trim, cap the length, and treat empty as absent.
fn clean(v: Option<&str>, max: usize) -> Option<String> {
    let t = v?.trim();
    if t.is_empty() {
        return None;
    }
    Some(t.chars().take(max).collect())
}

fn bump_filter(c: &Connection, rule: &str, action: &str, t: i64) -> Result<()> {
    c.execute(
        "INSERT INTO filter_stats(day,rule,action,count) VALUES(?1,?2,?3,1)
         ON CONFLICT(day,rule,action) DO UPDATE SET count=count+1",
        params![t / 86_400, rule, action],
    )?;
    Ok(())
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub seq: i64,
    pub kind: String,
    pub payload: Value,
}

#[derive(Debug, Clone)]
pub struct SessionRow {
    pub id: i64,
    pub parent_id: Option<i64>,
    pub status: String,
    pub created_at: i64,
    pub goal: String,
}

#[derive(Debug, Clone)]
pub struct UpgradeRow {
    pub id: i64,
    pub name: String,
    pub status: String,
    pub session_id: i64,
    pub hash: String,
    pub report: Value,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct ApprovalRow {
    pub id: i64,
    pub session_id: i64,
    pub tool: String,
    pub capability: String,
    pub tier: String,
    pub args: String,
    pub created_at: i64,
}

/// One event waiting in the Router's inbox.
#[derive(Debug, Clone)]
pub struct InboxEvent {
    pub id: i64,
    pub source: String,
    pub kind: Option<String>,
    pub sender: Option<String>,
    pub thread: Option<String>,
    /// What the owner's filter rule said: "candidate" or "explicit_only". None for a Worker's report.
    pub disposition: Option<String>,
    pub payload: String,
    /// True for an event that went straight to a Worker's mailbox: shown to the Router for information only.
    pub observe: bool,
    /// For an observation: the Workers it was delivered to, as "1,2".
    pub delivered_to: Option<String>,
    /// For an event handed back to the Router: the Worker that ended or let go of it.
    pub returned_from: Option<i64>,
    /// The event before this one on the same thread, so the Router can follow a conversation backwards.
    pub prev: Option<i64>,
    /// Live Workers that follow this event's thread.
    pub followers: Vec<i64>,
}

/// Everything the core knows about one event, for `recall_object`.
#[derive(Debug, Clone)]
pub struct EventDetail {
    pub id: i64,
    pub source: String,
    pub kind: Option<String>,
    pub sender: Option<String>,
    pub thread: Option<String>,
    pub disposition: Option<String>,
    pub payload: String,
    pub prev: Option<i64>,
    pub next: Option<i64>,
    /// (Worker, delivered, handed back) for each mailbox row of the event.
    pub mailbox: Vec<(i64, bool, bool)>,
    pub followers: Vec<i64>,
}

/// Everything the core knows about one thread, for `recall_object`.
#[derive(Debug, Clone)]
pub struct ThreadDetail {
    pub id: String,
    pub source: String,
    /// The newest events, newest first: (id, kind, sender, first characters of the text).
    pub recent: Vec<(i64, Option<String>, Option<String>, String)>,
    /// Every Worker subscribed to the thread, with its status.
    pub subscribers: Vec<(i64, String)>,
    pub linked: Vec<String>,
}

/// A Worker the Router dispatched that has not ended.
#[derive(Debug, Clone)]
pub struct OpenDispatch {
    pub id: i64,
    pub template: String,
    pub status: String,
    pub threads: Vec<String>,
    pub task: String,
}

const INBOX_COLS: &str = "e.id, e.source, e.kind, e.sender, e.thread, e.disposition, e.payload, i.observe, i.delivered_to, i.returned_from";

fn inbox_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<InboxEvent> {
    Ok(InboxEvent {
        id: r.get(0)?, source: r.get(1)?, kind: r.get(2)?, sender: r.get(3)?, thread: r.get(4)?, disposition: r.get(5)?, payload: r.get(6)?,
        observe: r.get::<_, i64>(7)? != 0, delivered_to: r.get(8)?, returned_from: r.get(9)?,
        prev: None, followers: vec![],
    })
}

/// Most observations the Router's inbox keeps unshown. Older ones are dropped (the events stay stored).
const MAX_UNSHOWN_OBSERVATIONS: i64 = 200;

/// Workers that would receive an event on `thread` right now: live dispatched Workers subscribed to the thread or to a
/// thread linked to it (one hop). A Worker is live while it is queued or running.
fn live_subscribers(c: &Connection, thread: &str) -> Result<Vec<i64>> {
    let mut stmt = c.prepare(
        "SELECT DISTINCT s.session_id FROM subscriptions s JOIN sessions x ON x.id=s.session_id
         WHERE x.role='worker' AND x.template IS NOT NULL AND x.parent_id IS NULL AND x.status IN ('queued','running')
           AND (s.thread=?1 OR s.thread IN (SELECT b FROM thread_links WHERE a=?1 UNION SELECT a FROM thread_links WHERE b=?1))
         ORDER BY s.session_id",
    )?;
    let rows = stmt.query_map([thread], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<Vec<i64>>>()?)
}

/// Does `sid` still receive events of `thread`: subscribed to it, or to a thread linked to it?
fn routes_to(c: &Connection, sid: i64, thread: &str) -> Result<bool> {
    let n: i64 = c.query_row(
        "SELECT COUNT(*) FROM subscriptions WHERE session_id=?1
           AND (thread=?2 OR thread IN (SELECT b FROM thread_links WHERE a=?2 UNION SELECT a FROM thread_links WHERE b=?2))",
        params![sid, thread],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

/// Hand a Worker's undelivered mailbox events back to the Router as events that need a decision. `only_unrouted`
/// keeps those the Worker still receives through another subscription. Returns how many went back.
fn return_mailbox(c: &Connection, sid: i64, only_unrouted: bool) -> Result<usize> {
    let rows: Vec<(i64, Option<String>)> = {
        let mut stmt = c.prepare(
            "SELECT m.event_id, e.thread FROM mailbox m JOIN events e ON e.id=m.event_id
             WHERE m.session_id=?1 AND m.delivered_at IS NULL AND m.returned_at IS NULL ORDER BY m.event_id",
        )?;
        let r = stmt.query_map([sid], |r| Ok((r.get(0)?, r.get(1)?)))?;
        r.collect::<rusqlite::Result<Vec<_>>>()?
    };
    let t = now();
    let mut n = 0;
    for (eid, th) in rows {
        if only_unrouted {
            if let Some(th) = &th {
                if routes_to(c, sid, th)? {
                    continue;
                }
            }
        }
        c.execute("UPDATE mailbox SET returned_at=?3 WHERE session_id=?1 AND event_id=?2", params![sid, eid, t])?;
        // The event is already in the inbox as an observation. It becomes a decision again, shown afresh.
        c.execute(
            "UPDATE router_inbox SET observe=0, shown_at=NULL, delivered_to=NULL, returned_from=?2 WHERE event_id=?1",
            params![eid, sid],
        )?;
        n += 1;
    }
    Ok(n)
}

/// What the Router may learn about a Worker it dispatched.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub id: i64,
    pub role: String,
    pub template: Option<String>,
    pub status: String,
}

/// A message the Router wrote for the owner.
#[derive(Debug, Clone)]
pub struct ReplyRow {
    pub id: i64,
    pub session_id: i64,
    pub channel: String,
    pub text: String,
    pub created_at: i64,
}

/// A message for the owner, waiting in the outbox (stage 7f). The terminal reads these with `agent notices`;
/// an optional sink gets each one at least once, with `id` as the key to dedupe on.
#[derive(Debug, Clone)]
pub struct Notice {
    pub id: i64,
    /// `approval_pending`, `unverified`, `worker_ended` or `watchdog`.
    pub kind: String,
    /// What makes two notices "the same": the dedupe unit within a window.
    pub key: String,
    /// `info`, `warning` or `critical`.
    pub severity: String,
    pub text: String,
    pub session_id: Option<i64>,
    pub created_at: i64,
    pub delivered_at: Option<i64>,
    pub attempts: i64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoticeAdded {
    Added(i64),
    /// An identical notice went out within the window; this is its id.
    Duplicate(i64),
}

/// What a schedule did when its minute came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fire {
    Fired(i64),
    /// The minute matched, but the previous run is still going.
    Skipped(String),
    /// This minute (or a later one) already ran. A restart never runs a slot twice.
    Already,
}

/// One component's health, fed by the source host and by plugin calls. `error_count` counts failures since the last success.
#[derive(Debug, Clone)]
pub struct HealthRow {
    pub component: String,
    pub last_ok: Option<i64>,
    pub last_error_at: Option<i64>,
    pub last_error: Option<String>,
    pub error_count: i64,
}

/// What the Watchdog's `inspect` may see of a session.
#[derive(Debug, Clone)]
pub struct SessionSnap {
    pub id: i64,
    pub role: String,
    pub template: Option<String>,
    pub status: String,
    pub goal: String,
    pub steps: i64,
    pub started: i64,
    pub last_progress: i64,
    /// Newest log entries, oldest first: (kind, clipped text).
    pub tail: Vec<(String, String)>,
    pub pending_approvals: Vec<i64>,
}

fn clip_chars(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}...", s.chars().take(n).collect::<String>())
    }
}

/// One line of a log entry for the Watchdog: what kind it is and the start of what it says.
fn log_line(kind: &str, payload: &Value) -> String {
    let text = match kind {
        "assistant" => payload["content"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|b| match b["type"].as_str() {
                        Some("text") => b["text"].as_str().map(str::to_string),
                        Some("tool_use") => Some(format!("[calls {}]", b["name"].as_str().unwrap_or("?"))),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default(),
        "tool_result" => format!("{}: {}", payload["tool"].as_str().unwrap_or("?"), payload["content"].as_str().unwrap_or("")),
        _ => payload["text"].as_str().map(str::to_string).unwrap_or_else(|| payload.to_string()),
    };
    clip_chars(&text.replace('\n', " "), 240)
}

fn add_notice_on(c: &Connection, kind: &str, key: &str, severity: &str, text: &str, session: Option<i64>, within_secs: Option<i64>) -> Result<NoticeAdded> {
    let key = clip_chars(key, 200);
    let t = now();
    if let Some(w) = within_secs {
        let existing: Option<i64> = c
            .query_row(
                "SELECT id FROM notices WHERE kind=?1 AND key=?2 AND created_at > ?3 ORDER BY id DESC LIMIT 1",
                params![kind, key, t.saturating_sub(w)],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = existing {
            return Ok(NoticeAdded::Duplicate(id));
        }
    }
    c.execute(
        "INSERT INTO notices(kind,key,severity,text,session_id,created_at) VALUES(?1,?2,?3,?4,?5,?6)",
        params![kind, key, severity, clip_chars(text, 1500), session, t],
    )?;
    Ok(NoticeAdded::Added(c.last_insert_rowid()))
}

/// Sessions in these states are over as far as a schedule is concerned.
const ENDED: [&str; 4] = ["completed", "suspended", "failed", "interrupted"];

fn notice_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Notice> {
    Ok(Notice {
        id: r.get(0)?, kind: r.get(1)?, key: r.get(2)?, severity: r.get(3)?, text: r.get(4)?, session_id: r.get(5)?,
        created_at: r.get(6)?, delivered_at: r.get(7)?, attempts: r.get(8)?, last_error: r.get(9)?,
    })
}

const NOTICE_COLS: &str = "id,kind,key,severity,text,session_id,created_at,delivered_at,attempts,last_error";

/// Event queue, sessions, session log and spend ledger in one SQLite file.
/// All writes go through one connection behind a mutex (single writer).
pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let _mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        conn.execute_batch(SCHEMA)?;
        // Databases created by stage 1 have no dedupe column yet.
        let has_key: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('events') WHERE name='dedupe_key'",
            [],
            |r| r.get(0),
        )?;
        if has_key == 0 {
            conn.execute_batch("ALTER TABLE events ADD COLUMN dedupe_key TEXT;")?;
        }
        // Databases created before stage 3 have no parent or depth columns.
        let has_parent: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('sessions') WHERE name='parent_id'",
            [],
            |r| r.get(0),
        )?;
        if has_parent == 0 {
            conn.execute_batch(
                "ALTER TABLE sessions ADD COLUMN parent_id INTEGER;
                 ALTER TABLE sessions ADD COLUMN depth INTEGER NOT NULL DEFAULT 0;",
            )?;
        }
        // Databases created before stage 7c have no role or template on sessions. A session is a
        // "worker" unless it is the Router; `template` names the owner template a dispatched Worker runs as.
        for (col, ddl) in [("role", "TEXT NOT NULL DEFAULT 'worker'"), ("template", "TEXT")] {
            let has: i64 = conn.query_row(
                "SELECT COUNT(*) FROM pragma_table_info('sessions') WHERE name=?1",
                [col],
                |r| r.get(0),
            )?;
            if has == 0 {
                conn.execute_batch(&format!("ALTER TABLE sessions ADD COLUMN {col} {ddl};"))?;
            }
        }
        // Databases created before stage 7 have no thread, kind, sender or filter columns.
        for col in ["thread", "kind", "sender", "rule", "disposition"] {
            let has: i64 = conn.query_row(
                "SELECT COUNT(*) FROM pragma_table_info('events') WHERE name=?1",
                [col],
                |r| r.get(0),
            )?;
            if has == 0 {
                conn.execute_batch(&format!("ALTER TABLE events ADD COLUMN {col} TEXT;"))?;
            }
        }
        // Databases created before stage 7d have no routing marks on the Router's inbox. `observe` rows are events
        // that went straight to a Worker and are shown to the Router for information only.
        for (col, ddl) in [("observe", "INTEGER NOT NULL DEFAULT 0"), ("delivered_to", "TEXT"), ("returned_from", "INTEGER")] {
            let has: i64 = conn.query_row(
                "SELECT COUNT(*) FROM pragma_table_info('router_inbox') WHERE name=?1",
                [col],
                |r| r.get(0),
            )?;
            if has == 0 {
                conn.execute_batch(&format!("ALTER TABLE router_inbox ADD COLUMN {col} {ddl};"))?;
            }
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS events_thread ON events(thread) WHERE thread IS NOT NULL;",
        )?;
        conn.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS events_dedupe ON events(source, dedupe_key) WHERE dedupe_key IS NOT NULL;",
        )?;
        restrict_permissions(path);
        Ok(Self { conn: Mutex::new(conn) })
    }

    /// Enqueue an event and create its session in a single transaction.
    /// Returns (event_id, session_id). The event payload becomes the first log entry.
    pub fn enqueue_event(&self, source: &str, payload: &str, owner: &str) -> Result<(i64, i64)> {
        Ok(self
            .enqueue_inner(source, None, payload, owner, &EventMeta::default())?
            .expect("no dedupe key, so always inserted"))
    }

    /// Idempotent enqueue for event sources, which deliver at least once.
    /// Returns None when this (source, key) pair was already accepted.
    pub fn enqueue_event_once(&self, source: &str, key: &str, payload: &str, owner: &str) -> Result<Option<(i64, i64)>> {
        self.enqueue_inner(source, Some(key), payload, owner, &EventMeta::default())
    }

    /// Like `enqueue_event_once`, for an event that carries a thread, a kind, a sender and the filter
    /// decision made for it. The thread row, the event, its session and the filter counter are written
    /// in one transaction, so a crash can never leave one without the others.
    pub fn enqueue_event_once_with(
        &self,
        source: &str,
        key: &str,
        payload: &str,
        owner: &str,
        meta: &EventMeta,
    ) -> Result<Option<(i64, i64)>> {
        self.enqueue_inner(source, Some(key), payload, owner, meta)
    }

    /// Like `enqueue_event_once_with`, for when the Router is on: the event is stored with its thread and
    /// filter decision and put in the Router's inbox, and no session is created for it. Returns its id, or
    /// None when this (source, key) was already accepted.
    pub fn enqueue_event_routed(&self, source: &str, key: &str, payload: &str, meta: &EventMeta) -> Result<Option<i64>> {
        Ok(self.enqueue_core(source, Some(key), payload, "owner", meta, true)?.map(|(e, _)| e))
    }

    fn enqueue_inner(&self, source: &str, key: Option<&str>, payload: &str, owner: &str, meta: &EventMeta) -> Result<Option<(i64, i64)>> {
        self.enqueue_core(source, key, payload, owner, meta, false)
    }

    fn enqueue_core(&self, source: &str, key: Option<&str>, payload: &str, owner: &str, meta: &EventMeta, routed: bool) -> Result<Option<(i64, i64)>> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(k) = key {
            let seen: i64 = tx.query_row(
                "SELECT COUNT(*) FROM events WHERE source=?1 AND dedupe_key=?2",
                params![source, k],
                |r| r.get(0),
            )?;
            if seen > 0 {
                return Ok(None);
            }
        }
        let t = now();
        // The source name is always put in front of the thread. A source can therefore only ever
        // name threads of its own: "github:pr/1" sent by the chat source is stored as
        // "chat:github:pr/1", which is a different thread from the real one.
        let thread = clean(meta.thread.as_deref(), MAX_THREAD_CHARS).map(|t| format!("{source}:{t}"));
        let kind = clean(meta.kind.as_deref(), MAX_LABEL_CHARS);
        let sender = clean(meta.sender.as_deref(), MAX_LABEL_CHARS);
        tx.execute(
            "INSERT INTO events(source,payload,status,created_at,dedupe_key,thread,kind,sender,rule,disposition)
             VALUES(?1,?2,'accepted',?3,?4,?5,?6,?7,?8,?9)",
            params![source, payload, t, key, thread, kind, sender, meta.rule, meta.disposition],
        )?;
        let eid = tx.last_insert_rowid();
        if let Some(th) = &thread {
            tx.execute(
                "INSERT INTO threads(id,source,last_event_id,created_at,updated_at) VALUES(?1,?2,?3,?4,?4)
                 ON CONFLICT(id) DO UPDATE SET last_event_id=excluded.last_event_id, updated_at=excluded.updated_at",
                params![th, source, eid, t],
            )?;
        }
        if let Some(d) = &meta.disposition {
            bump_filter(&tx, meta.rule.as_deref().unwrap_or("(default)"), d, t)?;
        }
        if routed {
            // Fast path: a live Worker subscribed to this thread (or one linked to it) gets the event in its mailbox, and
            // the Router sees it as an observation. Slow path: nobody live, so the Router decides.
            let subs = match &thread {
                Some(th) => live_subscribers(&tx, th)?,
                None => vec![],
            };
            if subs.is_empty() {
                tx.execute("INSERT INTO router_inbox(event_id,created_at) VALUES(?1,?2)", params![eid, t])?;
            } else {
                for w in &subs {
                    tx.execute("INSERT INTO mailbox(session_id,event_id,created_at) VALUES(?1,?2,?3)", params![w, eid, t])?;
                }
                let list = subs.iter().map(|w| w.to_string()).collect::<Vec<_>>().join(",");
                tx.execute(
                    "INSERT INTO router_inbox(event_id,created_at,observe,delivered_to) VALUES(?1,?2,1,?3)",
                    params![eid, t, list],
                )?;
                tx.execute(
                    "DELETE FROM router_inbox WHERE observe=1 AND shown_at IS NULL AND event_id NOT IN
                       (SELECT event_id FROM router_inbox WHERE observe=1 AND shown_at IS NULL ORDER BY event_id DESC LIMIT ?1)",
                    params![MAX_UNSHOWN_OBSERVATIONS],
                )?;
            }
            tx.commit()?;
            return Ok(Some((eid, 0)));
        }
        tx.execute(
            "INSERT INTO sessions(event_id,owner,status,created_at,updated_at) VALUES(?1,?2,'queued',?3,?3)",
            params![eid, owner, t],
        )?;
        let sid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO session_log(session_id,seq,kind,payload,created_at) VALUES(?1,0,'user',?2,?3)",
            params![sid, serde_json::json!({ "text": payload }).to_string(), t],
        )?;
        tx.commit()?;
        Ok(Some((eid, sid)))
    }

    /// Count an event that a filter rule dropped. Nothing else about it is kept.
    pub fn count_dropped(&self, rule: &str) -> Result<()> {
        let c = self.conn.lock().unwrap();
        bump_filter(&c, rule, "ignore", now())
    }

    /// Totals per (rule, action) since the beginning, for tuning rules.
    pub fn filter_counts(&self) -> Result<Vec<(String, String, i64)>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare("SELECT rule, action, SUM(count) FROM filter_stats GROUP BY rule, action ORDER BY rule, action")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// What was recorded about an event. `thread` is the stored, source-prefixed name.
    pub fn event_meta(&self, event_id: i64) -> Result<Option<EventMeta>> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row(
            "SELECT thread, kind, sender, rule, disposition FROM events WHERE id=?1",
            [event_id],
            |r| {
                Ok(EventMeta { thread: r.get(0)?, kind: r.get(1)?, sender: r.get(2)?, rule: r.get(3)?, disposition: r.get(4)? })
            },
        )
        .optional()?)
    }

    /// The most recent event on a thread (stored, source-prefixed name), if the thread exists.
    pub fn thread_last_event(&self, thread: &str) -> Result<Option<i64>> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row("SELECT last_event_id FROM threads WHERE id=?1", [thread], |r| r.get(0)).optional()?)
    }

    /// How many threads exist.
    pub fn count_threads(&self) -> Result<i64> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row("SELECT COUNT(*) FROM threads", [], |r| r.get(0))?)
    }


    // ---- Router (stage 7c) ---------------------------------------------------------------

    /// The one resident Router session of this home, created on first use. It is born "suspended": it has no
    /// step to resume yet, and no worker slot ever claims it (claims look only at `role='worker'`).
    pub fn ensure_router_session(&self) -> Result<i64> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(id) = tx
            .query_row("SELECT id FROM sessions WHERE role='router' ORDER BY id DESC LIMIT 1", [], |r| r.get::<_, i64>(0))
            .optional()?
        {
            tx.commit()?;
            return Ok(id);
        }
        let t = now();
        tx.execute("INSERT INTO events(source,payload,status,created_at) VALUES('router','router session','accepted',?1)", params![t])?;
        let eid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO sessions(event_id,owner,status,created_at,updated_at,role) VALUES(?1,'router','idle',?2,?2,'router')",
            params![eid, t],
        )?;
        let sid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO session_log(session_id,seq,kind,payload,created_at) VALUES(?1,0,'user',?2,?3)",
            params![sid, serde_json::json!({ "text": "You are the Router. Events will be shown to you as they arrive." }).to_string(), t],
        )?;
        tx.commit()?;
        Ok(sid)
    }

    /// Events waiting for a Router decision. Observations (events that went straight to a Worker) do not count:
    /// they never wake the Router, they ride along with the next step.
    pub fn router_inbox_len(&self) -> Result<i64> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row("SELECT COUNT(*) FROM router_inbox WHERE shown_at IS NULL AND observe=0", [], |r| r.get(0))?)
    }

    /// Take up to `max` events from the inbox in arrival order, mark them shown and write them into the
    /// Router's log as one user entry, in a single transaction. A crash therefore leaves each event either
    /// still in the inbox or already in the log the Router resumes from, never neither. `render` turns the
    /// events into the text the Router sees. Returns the ids taken.
    pub fn take_router_batch(&self, router: i64, max: usize, render: &dyn Fn(&[InboxEvent]) -> String) -> Result<Vec<i64>> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let events: Vec<InboxEvent> = {
            // The step is for the events that need a decision. Observations older than the last of them come along,
            // so the Router keeps its picture in order; they never start a step on their own.
            let mut decide = tx.prepare(&format!(
                "SELECT {INBOX_COLS} FROM router_inbox i JOIN events e ON e.id=i.event_id
                 WHERE i.shown_at IS NULL AND i.observe=0 ORDER BY i.event_id LIMIT ?1"
            ))?;
            let mut v = decide.query_map([max as i64], inbox_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
            if let Some(last) = v.last().map(|e| e.id) {
                let mut obs = tx.prepare(&format!(
                    "SELECT {INBOX_COLS} FROM router_inbox i JOIN events e ON e.id=i.event_id
                     WHERE i.shown_at IS NULL AND i.observe=1 AND i.event_id<=?1 ORDER BY i.event_id LIMIT ?2"
                ))?;
                v.extend(obs.query_map(params![last, max as i64], inbox_row)?.collect::<rusqlite::Result<Vec<_>>>()?);
                v.sort_by_key(|e| e.id);
            }
            // Each event comes with the ids of its closest relatives, so the Router can follow a conversation
            // without a call: the event before it on its thread, and the Workers that follow the thread.
            for e in v.iter_mut() {
                if let Some(th) = &e.thread {
                    e.prev = tx
                        .query_row("SELECT id FROM events WHERE thread=?1 AND id<?2 ORDER BY id DESC LIMIT 1", params![th, e.id], |r| r.get(0))
                        .optional()?;
                    e.followers = live_subscribers(&tx, th)?;
                }
            }
            v
        };
        if events.is_empty() {
            return Ok(vec![]);
        }
        let t = now();
        for e in &events {
            tx.execute("UPDATE router_inbox SET shown_at=?2 WHERE event_id=?1", params![e.id, t])?;
        }
        let seq: i64 = tx.query_row("SELECT COALESCE(MAX(seq)+1,0) FROM session_log WHERE session_id=?1", params![router], |r| r.get(0))?;
        let ids: Vec<i64> = events.iter().map(|e| e.id).collect();
        tx.execute(
            "INSERT INTO session_log(session_id,seq,kind,payload,created_at) VALUES(?1,?2,'user',?3,?4)",
            params![router, seq, serde_json::json!({ "text": render(&events), "batch": true, "events": ids }).to_string(), t],
        )?;
        // Taking the events is also taking the step. Marked running in the same transaction, a crash before the
        // Router's thread starts is seen on restart as an interrupted step and resumed, not as an idle Router
        // with events in its log that nobody answers.
        tx.execute("UPDATE sessions SET status='running', updated_at=?2 WHERE id=?1", params![router, t])?;
        tx.commit()?;
        Ok(ids)
    }

    /// Spend by Router sessions today (UTC), for the Router's own cap.
    pub fn router_spend_today(&self) -> Result<f64> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row(
            "SELECT COALESCE(SUM(p.cost_usd),0) FROM spend p JOIN sessions s ON s.id=p.session_id
             WHERE s.role='router' AND p.created_at/86400 = ?1/86400",
            params![now()],
            |r| r.get(0),
        )?)
    }

    // ---- Scheduler, notices, health and the Watchdog (stage 7f) ---------------------------

    /// A schedule's minute has come. Decides, in one transaction, whether to start a run: never for a slot that
    /// already ran (so a restart cannot run it twice), and not while the previous run is still going. The slot is
    /// recorded either way, so a skipped minute is not retried a moment later. `role` is "watchdog" or "worker";
    /// the run's event and session are created here, queued, in the same transaction that records the slot.
    pub fn schedule_fire(&self, id: &str, slot: i64, role: &str, template: &str, payload: &str) -> Result<Fire> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let state: Option<(i64, Option<i64>)> = tx
            .query_row("SELECT last_slot, last_session FROM schedule_state WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let last_session = match state {
            Some((last, _)) if last >= slot => return Ok(Fire::Already),
            Some((_, ls)) => ls,
            None => None,
        };
        if let Some(ls) = last_session {
            let status: Option<String> = tx.query_row("SELECT status FROM sessions WHERE id=?1", [ls], |r| r.get(0)).optional()?;
            if status.map(|st| !ENDED.contains(&st.as_str())).unwrap_or(false) {
                tx.execute(
                    "INSERT INTO schedule_state(id,last_slot,last_session) VALUES(?1,?2,?3)
                     ON CONFLICT(id) DO UPDATE SET last_slot=excluded.last_slot",
                    params![id, slot, ls],
                )?;
                tx.commit()?;
                return Ok(Fire::Skipped(format!("the previous run (session {ls}) is still going")));
            }
        }
        let t = now();
        tx.execute(
            "INSERT INTO events(source,payload,status,created_at,kind) VALUES(?1,?2,'accepted',?3,'schedule')",
            params![format!("schedule:{id}"), payload, t],
        )?;
        let eid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO sessions(event_id,owner,status,created_at,updated_at,role,template) VALUES(?1,'owner','queued',?2,?2,?3,?4)",
            params![eid, t, role, template],
        )?;
        let sid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO session_log(session_id,seq,kind,payload,created_at) VALUES(?1,0,'user',?2,?3)",
            params![sid, serde_json::json!({ "text": payload }).to_string(), t],
        )?;
        tx.execute(
            "INSERT INTO schedule_state(id,last_slot,last_session) VALUES(?1,?2,?3)
             ON CONFLICT(id) DO UPDATE SET last_slot=excluded.last_slot, last_session=excluded.last_session",
            params![id, slot, sid],
        )?;
        tx.commit()?;
        Ok(Fire::Fired(sid))
    }

    /// (id, last slot run, last session) for each schedule that has ever fired.
    pub fn schedule_states(&self) -> Result<Vec<(String, i64, Option<i64>)>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare("SELECT id, last_slot, last_session FROM schedule_state ORDER BY id")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// A Watchdog session for a question typed at the terminal. It is created in the given status
    /// ("running" when the CLI runs it itself, so the daemon never claims it).
    pub fn add_watchdog_session(&self, payload: &str, source: &str, template: &str, status: &str) -> Result<i64> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let t = now();
        tx.execute("INSERT INTO events(source,payload,status,created_at,kind) VALUES(?1,?2,'accepted',?3,'ask')", params![source, payload, t])?;
        let eid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO sessions(event_id,owner,status,created_at,updated_at,role,template) VALUES(?1,'owner',?2,?3,?3,'watchdog',?4)",
            params![eid, status, t, template],
        )?;
        let sid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO session_log(session_id,seq,kind,payload,created_at) VALUES(?1,0,'user',?2,?3)",
            params![sid, serde_json::json!({ "text": payload }).to_string(), t],
        )?;
        tx.commit()?;
        Ok(sid)
    }

    /// Take the oldest queued Watchdog session. The Watchdog has its own slot: a Worker slot never claims it,
    /// and it never claims a Worker's.
    pub fn claim_next_watchdog(&self) -> Result<Option<i64>> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sid: Option<i64> = tx.query_row("SELECT id FROM sessions WHERE status='queued' AND role='watchdog' ORDER BY id LIMIT 1", [], |r| r.get(0)).optional()?;
        let Some(sid) = sid else { return Ok(None) };
        tx.execute("UPDATE sessions SET status='running', updated_at=?2 WHERE id=?1 AND status='queued'", params![sid, now()])?;
        tx.commit()?;
        Ok(Some(sid))
    }

    pub fn watchdog_queued(&self) -> Result<i64> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row("SELECT COUNT(*) FROM sessions WHERE role='watchdog' AND status='queued'", [], |r| r.get(0))?)
    }

    /// Spend by Watchdog sessions today (UTC), for the Watchdog's own cap.
    pub fn watchdog_spend_today(&self) -> Result<f64> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row(
            "SELECT COALESCE(SUM(p.cost_usd),0) FROM spend p JOIN sessions s ON s.id=p.session_id
             WHERE s.role='watchdog' AND p.created_at/86400 = ?1/86400",
            params![now()],
            |r| r.get(0),
        )?)
    }

    /// Put a message in the owner's outbox. With `within_secs`, an identical notice (same kind and key) already
    /// sent inside that window makes this one a duplicate and nothing is written.
    pub fn add_notice(&self, kind: &str, key: &str, severity: &str, text: &str, session: Option<i64>, within_secs: Option<i64>) -> Result<NoticeAdded> {
        let c = self.conn.lock().unwrap();
        add_notice_on(&c, kind, key, severity, text, session, within_secs)
    }

    /// Notices no sink has acknowledged yet, oldest first.
    pub fn pending_notices(&self, limit: i64) -> Result<Vec<Notice>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {NOTICE_COLS} FROM notices WHERE delivered_at IS NULL ORDER BY id LIMIT ?1"))?;
        let rows = stmt.query_map([limit], notice_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// The sink acknowledged it. False when it was already marked (a repeat acknowledgement).
    pub fn mark_notice_delivered(&self, id: i64) -> Result<bool> {
        let c = self.conn.lock().unwrap();
        let n = c.execute("UPDATE notices SET delivered_at=?2, attempts=attempts+1, last_error=NULL WHERE id=?1 AND delivered_at IS NULL", params![id, now()])?;
        Ok(n == 1)
    }

    /// A delivery attempt failed or went unanswered. The notice stays where it is, to be sent again.
    pub fn note_notice_failure(&self, id: i64, error: &str) -> Result<()> {
        let c = self.conn.lock().unwrap();
        c.execute("UPDATE notices SET attempts=attempts+1, last_error=?2 WHERE id=?1 AND delivered_at IS NULL", params![id, clip_chars(error, 300)])?;
        Ok(())
    }

    /// The newest notices, oldest first.
    pub fn list_notices(&self, limit: i64) -> Result<Vec<Notice>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {NOTICE_COLS} FROM notices ORDER BY id DESC LIMIT ?1"))?;
        let rows = stmt.query_map([limit], notice_row)?;
        let mut v = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        v.reverse();
        Ok(v)
    }

    /// Notices with an id above `after`, oldest first (what the daemon prints when verbose).
    pub fn notices_after(&self, after: i64, limit: i64) -> Result<Vec<Notice>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {NOTICE_COLS} FROM notices WHERE id > ?1 ORDER BY id LIMIT ?2"))?;
        let rows = stmt.query_map(params![after, limit], notice_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn max_notice_id(&self) -> Result<i64> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row("SELECT COALESCE(MAX(id),0) FROM notices", [], |r| r.get(0))?)
    }

    /// A component worked. Resets its failure count.
    pub fn health_ok(&self, component: &str) -> Result<()> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO health(component,last_ok,error_count) VALUES(?1,?2,0)
             ON CONFLICT(component) DO UPDATE SET last_ok=excluded.last_ok, error_count=0",
            params![component, now()],
        )?;
        Ok(())
    }

    /// A component failed. The count goes up until the next success.
    pub fn health_error(&self, component: &str, error: &str) -> Result<()> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO health(component,last_error_at,last_error,error_count) VALUES(?1,?2,?3,1)
             ON CONFLICT(component) DO UPDATE SET last_error_at=excluded.last_error_at, last_error=excluded.last_error, error_count=error_count+1",
            params![component, now(), clip_chars(error, 300)],
        )?;
        Ok(())
    }

    pub fn list_health(&self) -> Result<Vec<HealthRow>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare("SELECT component,last_ok,last_error_at,last_error,error_count FROM health ORDER BY component")?;
        let rows = stmt.query_map([], |r| Ok(HealthRow { component: r.get(0)?, last_ok: r.get(1)?, last_error_at: r.get(2)?, last_error: r.get(3)?, error_count: r.get(4)? }))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// What the Watchdog's `inspect` may read: top-level Workers and the Router (never Watchdog sessions, never a
    /// sub-agent's own log), with their step counts, time of last progress and the end of their logs. Running or
    /// queued ones always; ended ones only if they ended within `ended_within_secs`. `only` picks one session.
    pub fn inspect_sessions(&self, only: Option<i64>, ended_within_secs: i64, tail: usize, limit: usize) -> Result<Vec<SessionSnap>> {
        let c = self.conn.lock().unwrap();
        let t = now();
        let ids: Vec<i64> = {
            let sql = match only {
                Some(_) => "SELECT id FROM sessions WHERE id=?1 AND parent_id IS NULL AND role IN ('worker','router')".to_string(),
                None => format!(
                    "SELECT id FROM sessions WHERE parent_id IS NULL AND role IN ('worker','router') AND
                       (status IN ('queued','running','suspended','idle') OR updated_at >= ?1 - {ended_within_secs})
                       AND NOT (role='worker' AND status IN ('suspended') AND updated_at < ?1 - {ended_within_secs})
                     ORDER BY id DESC LIMIT {limit}"
                ),
            };
            let mut stmt = c.prepare(&sql)?;
            let rows = stmt.query_map([only.unwrap_or(t)], |r| r.get(0))?;
            let mut v = rows.collect::<rusqlite::Result<Vec<i64>>>()?;
            v.reverse();
            v
        };
        let mut out = Vec::new();
        for id in ids {
            let (role, template, status, started): (String, Option<String>, String, i64) =
                c.query_row("SELECT role, template, status, created_at FROM sessions WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            let goal: String = c
                .query_row("SELECT payload FROM session_log WHERE session_id=?1 AND kind='user' ORDER BY seq LIMIT 1", [id], |r| r.get::<_, String>(0))
                .optional()?
                .and_then(|p| serde_json::from_str::<Value>(&p).ok())
                .and_then(|v| v["text"].as_str().map(|s| clip_chars(&s.replace('\n', " "), 200)))
                .unwrap_or_default();
            let (steps, last): (i64, Option<i64>) = c.query_row(
                "SELECT COALESCE(SUM(kind='assistant'),0), MAX(created_at) FROM session_log WHERE session_id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let mut lines: Vec<(String, String)> = Vec::new();
            {
                let mut stmt = c.prepare("SELECT kind, payload FROM session_log WHERE session_id=?1 ORDER BY seq DESC LIMIT ?2")?;
                let rows = stmt.query_map(params![id, tail as i64], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
                for row in rows {
                    let (kind, payload) = row?;
                    let v: Value = serde_json::from_str(&payload).unwrap_or(Value::Null);
                    lines.push((kind.clone(), log_line(&kind, &v)));
                }
                lines.reverse();
            }
            let pending: Vec<i64> = {
                let mut stmt = c.prepare("SELECT id FROM approvals WHERE session_id=?1 AND status='pending' ORDER BY id")?;
                let rows = stmt.query_map([id], |r| r.get(0))?;
                rows.collect::<rusqlite::Result<Vec<i64>>>()?
            };
            out.push(SessionSnap { id, role, template, status, goal, steps, started, last_progress: last.unwrap_or(started), tail: lines, pending_approvals: pending });
        }
        Ok(out)
    }

    /// Does `sid` still exist and have it ended? (For the daemon's notices about Workers.)
    pub fn flagged_unverified(&self, sid: i64) -> bool {
        self.load_log(sid)
            .ok()
            .and_then(|l| l.iter().rev().find(|e| e.kind == "final").and_then(|e| e.payload["verification"].as_str().map(str::to_string)))
            .map(|v| v != "pass")
            .unwrap_or(false)
    }


    pub fn session_info(&self, sid: i64) -> Result<Option<SessionInfo>> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row("SELECT id, role, template, status FROM sessions WHERE id=?1", [sid], |r| {
            Ok(SessionInfo { id: r.get(0)?, role: r.get(1)?, template: r.get(2)?, status: r.get(3)? })
        })
        .optional()?)
    }

    /// Start a Worker for the Router: its event, its session (queued, so the daemon claims it into a worker
    /// slot) and, when a thread is named, its subscription, in one transaction. The thread must already exist,
    /// so the Router cannot invent one. Refused when `max_open` dispatched Workers are already open.
    pub fn dispatch_worker(&self, router: i64, task: &str, template: &str, thread: Option<&str>, max_open: usize) -> Result<i64> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(th) = thread {
            let known: i64 = tx.query_row("SELECT COUNT(*) FROM threads WHERE id=?1", [th], |r| r.get(0))?;
            if known == 0 {
                return Err(anyhow!("unknown thread '{th}': name a thread shown to you with an event"));
            }
        }
        let open: i64 = tx.query_row(
            "SELECT COUNT(*) FROM sessions WHERE role='worker' AND template IS NOT NULL AND parent_id IS NULL
             AND status NOT IN ('completed','suspended','failed','interrupted')",
            [],
            |r| r.get(0),
        )?;
        if open as usize >= max_open {
            return Err(anyhow!("{open} dispatched Workers are already open, the limit; wait for one to finish"));
        }
        let t = now();
        tx.execute(
            "INSERT INTO events(source,payload,status,created_at,thread,kind) VALUES(?1,?2,'accepted',?3,?4,'dispatch')",
            params![format!("router:{router}"), task, t, thread],
        )?;
        let eid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO sessions(event_id,owner,status,created_at,updated_at,role,template) VALUES(?1,'owner','queued',?2,?2,'worker',?3)",
            params![eid, t, template],
        )?;
        let sid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO session_log(session_id,seq,kind,payload,created_at) VALUES(?1,0,'user',?2,?3)",
            params![sid, serde_json::json!({ "text": task }).to_string(), t],
        )?;
        if let Some(th) = thread {
            tx.execute("INSERT INTO subscriptions(session_id,thread,created_at) VALUES(?1,?2,?3)", params![sid, th, t])?;
        }
        tx.commit()?;
        Ok(sid)
    }

    // ---- Subscriptions, mailbox and direct routing (stage 7d) -----------------------------

    /// Events waiting in a Worker's mailbox, not yet shown to it.
    pub fn mailbox_len(&self, sid: i64) -> Result<i64> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row(
            "SELECT COUNT(*) FROM mailbox WHERE session_id=?1 AND delivered_at IS NULL AND returned_at IS NULL",
            [sid],
            |r| r.get(0),
        )?)
    }

    /// Move a Worker's waiting mailbox events into its log as one user entry, oldest first, and mark them delivered, in
    /// one transaction: a crash leaves each event either still in the mailbox or already in the log, never neither and
    /// never both. Called only at a turn boundary. `render` turns the events into the text the Worker sees.
    pub fn drain_mailbox(&self, sid: i64, render: &dyn Fn(&[InboxEvent]) -> String) -> Result<Vec<i64>> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let events: Vec<InboxEvent> = {
            let mut stmt = tx.prepare(
                "SELECT e.id, e.source, e.kind, e.sender, e.thread, e.disposition, e.payload, 0, NULL, NULL
                 FROM mailbox m JOIN events e ON e.id=m.event_id
                 WHERE m.session_id=?1 AND m.delivered_at IS NULL AND m.returned_at IS NULL ORDER BY m.event_id",
            )?;
            let rows = stmt.query_map([sid], inbox_row)?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        if events.is_empty() {
            return Ok(vec![]);
        }
        let t = now();
        let ids: Vec<i64> = events.iter().map(|e| e.id).collect();
        for id in &ids {
            tx.execute("UPDATE mailbox SET delivered_at=?3 WHERE session_id=?1 AND event_id=?2", params![sid, id, t])?;
        }
        let seq: i64 = tx.query_row("SELECT COALESCE(MAX(seq)+1,0) FROM session_log WHERE session_id=?1", params![sid], |r| r.get(0))?;
        tx.execute(
            "INSERT INTO session_log(session_id,seq,kind,payload,created_at) VALUES(?1,?2,'user',?3,?4)",
            params![sid, seq, serde_json::json!({ "text": render(&events), "mailbox": true, "events": ids }).to_string(), t],
        )?;
        tx.commit()?;
        Ok(ids)
    }

    /// Subscribe a live dispatched Worker to an existing thread. Routing only: it changes who sees events, never who may do what.
    pub fn subscribe_worker(&self, worker: i64, thread: &str) -> Result<()> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let known: i64 = tx.query_row("SELECT COUNT(*) FROM threads WHERE id=?1", [thread], |r| r.get(0))?;
        if known == 0 {
            return Err(anyhow!("unknown thread '{thread}': name a thread shown to you with an event"));
        }
        let live: i64 = tx.query_row(
            "SELECT COUNT(*) FROM sessions WHERE id=?1 AND role='worker' AND template IS NOT NULL AND parent_id IS NULL AND status IN ('queued','running')",
            [worker],
            |r| r.get(0),
        )?;
        if live == 0 {
            return Err(anyhow!("agent-{worker} is not a running Worker you dispatched; dispatch a new one instead"));
        }
        tx.execute("INSERT OR IGNORE INTO subscriptions(session_id,thread,created_at) VALUES(?1,?2,?3)", params![worker, thread, now()])?;
        tx.commit()?;
        Ok(())
    }

    /// Remove a subscription. Events in the Worker's mailbox that it no longer receives go back to the Router.
    /// Returns (was subscribed, events handed back).
    pub fn unsubscribe_worker(&self, worker: i64, thread: &str) -> Result<(bool, usize)> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute("DELETE FROM subscriptions WHERE session_id=?1 AND thread=?2", params![worker, thread])?;
        let back = if n > 0 { return_mailbox(&tx, worker, true)? } else { 0 };
        tx.commit()?;
        Ok((n > 0, back))
    }

    /// A Worker gives its event streams back: all its subscriptions end, what it never saw goes back to the Router, and a
    /// `handoff` event with its reason is put in the Router's inbox on the Worker's first thread. Returns (event id, events handed back).
    pub fn handoff_worker(&self, worker: i64, reason: &str) -> Result<(i64, usize)> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let thread: Option<String> = tx
            .query_row("SELECT thread FROM subscriptions WHERE session_id=?1 ORDER BY created_at, thread LIMIT 1", [worker], |r| r.get(0))
            .optional()?;
        tx.execute("DELETE FROM subscriptions WHERE session_id=?1", [worker])?;
        let back = return_mailbox(&tx, worker, false)?;
        let t = now();
        tx.execute(
            "INSERT INTO events(source,payload,status,created_at,thread,kind,sender) VALUES(?1,?2,'accepted',?3,?4,'handoff',?5)",
            params![format!("worker:{worker}"), reason, t, thread, format!("worker-{worker}")],
        )?;
        let eid = tx.last_insert_rowid();
        tx.execute("INSERT INTO router_inbox(event_id,created_at,returned_from) VALUES(?1,?2,?3)", params![eid, t, worker])?;
        tx.commit()?;
        Ok((eid, back))
    }

    /// Link two existing threads, so that events on either reach Workers subscribed to the other (one hop, never transitive).
    /// Returns false when they were already linked.
    pub fn link_threads(&self, by: i64, a: &str, b: &str) -> Result<bool> {
        if a == b {
            return Err(anyhow!("a thread cannot be linked to itself"));
        }
        let (lo, hi) = if a < b { (a, b) } else { (b, a) };
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for th in [a, b] {
            let known: i64 = tx.query_row("SELECT COUNT(*) FROM threads WHERE id=?1", [th], |r| r.get(0))?;
            if known == 0 {
                return Err(anyhow!("unknown thread '{th}': name threads shown to you with events"));
            }
        }
        let n = tx.execute("INSERT OR IGNORE INTO thread_links(a,b,by_session,created_at) VALUES(?1,?2,?3,?4)", params![lo, hi, by, now()])?;
        tx.commit()?;
        Ok(n > 0)
    }

    /// Threads linked to `thread`, either way round.
    pub fn linked_threads(&self, thread: &str) -> Result<Vec<String>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare("SELECT b FROM thread_links WHERE a=?1 UNION SELECT a FROM thread_links WHERE b=?1 ORDER BY 1")?;
        let rows = stmt.query_map([thread], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<String>>>()?)
    }

    /// Workers that would receive an event on `thread` right now.
    pub fn live_subscribers_of(&self, thread: &str) -> Result<Vec<i64>> {
        let c = self.conn.lock().unwrap();
        live_subscribers(&c, thread)
    }

    /// Observations (events that went straight to a Worker) the Router has not been shown yet.
    pub fn router_observations_len(&self) -> Result<i64> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row("SELECT COUNT(*) FROM router_inbox WHERE shown_at IS NULL AND observe=1", [], |r| r.get(0))?)
    }

    /// Where an event ended up, for tests and `agent` tooling: ("mailbox", worker) rows, delivered or not.
    pub fn mailbox_rows_of_event(&self, event_id: i64) -> Result<Vec<(i64, bool, bool)>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare("SELECT session_id, delivered_at IS NOT NULL, returned_at IS NOT NULL FROM mailbox WHERE event_id=?1 ORDER BY session_id")?;
        let rows = stmt.query_map([event_id], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, i64>(2)? != 0)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    // ---- Recall and rollover (stage 7e) -----------------------------------------------------

    /// What is known about one event: its text, its thread, its neighbours on the thread, who got it.
    pub fn event_detail(&self, id: i64) -> Result<Option<EventDetail>> {
        let c = self.conn.lock().unwrap();
        let row = c
            .query_row(
                "SELECT source, kind, sender, thread, disposition, payload FROM events WHERE id=?1",
                [id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<String>>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, String>(5)?)),
            )
            .optional()?;
        let Some((source, kind, sender, thread, disposition, payload)) = row else { return Ok(None) };
        let (mut prev, mut next, mut followers) = (None, None, vec![]);
        if let Some(th) = &thread {
            prev = c.query_row("SELECT id FROM events WHERE thread=?1 AND id<?2 ORDER BY id DESC LIMIT 1", params![th, id], |r| r.get(0)).optional()?;
            next = c.query_row("SELECT id FROM events WHERE thread=?1 AND id>?2 ORDER BY id LIMIT 1", params![th, id], |r| r.get(0)).optional()?;
            followers = live_subscribers(&c, th)?;
        }
        let mut stmt = c.prepare("SELECT session_id, delivered_at IS NOT NULL, returned_at IS NOT NULL FROM mailbox WHERE event_id=?1 ORDER BY session_id")?;
        let mailbox = stmt
            .query_map([id], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, i64>(2)? != 0)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(EventDetail { id, source, kind, sender, thread, disposition, payload, prev, next, mailbox, followers }))
    }

    /// What is known about one thread (stored, source-prefixed name).
    pub fn thread_detail(&self, thread: &str) -> Result<Option<ThreadDetail>> {
        let c = self.conn.lock().unwrap();
        let Some(source) = c.query_row("SELECT source FROM threads WHERE id=?1", [thread], |r| r.get::<_, String>(0)).optional()? else {
            return Ok(None);
        };
        let recent = {
            let mut stmt = c.prepare("SELECT id, kind, sender, payload FROM events WHERE thread=?1 ORDER BY id DESC LIMIT 5")?;
            let rows = stmt.query_map([thread], |r| {
                let text: String = r.get(3)?;
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, text.chars().take(120).collect::<String>()))
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        let subscribers = {
            let mut stmt = c.prepare("SELECT s.session_id, x.status FROM subscriptions s JOIN sessions x ON x.id=s.session_id WHERE s.thread=?1 ORDER BY s.session_id")?;
            let rows = stmt.query_map([thread], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        let linked = {
            let mut stmt = c.prepare("SELECT b FROM thread_links WHERE a=?1 UNION SELECT a FROM thread_links WHERE b=?1 ORDER BY 1")?;
            let rows = stmt.query_map([thread], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<Vec<String>>>()?
        };
        Ok(Some(ThreadDetail { id: thread.to_string(), source, recent, subscribers, linked }))
    }

    /// Dispatched Workers that have not ended, oldest first.
    pub fn open_dispatches(&self) -> Result<Vec<OpenDispatch>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare(
            "SELECT s.id, s.template, s.status, (SELECT payload FROM session_log WHERE session_id=s.id AND seq=0) FROM sessions s
             WHERE s.role='worker' AND s.template IS NOT NULL AND s.parent_id IS NULL
               AND s.status NOT IN ('completed','suspended','failed','interrupted') ORDER BY s.id",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?)))?;
        let rows = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        let mut out = vec![];
        for (id, template, status, first) in rows {
            let task = first.and_then(|p| serde_json::from_str::<Value>(&p).ok()).and_then(|v| v["text"].as_str().map(String::from)).unwrap_or_default();
            let mut st = c.prepare("SELECT thread FROM subscriptions WHERE session_id=?1 ORDER BY thread")?;
            let threads = st.query_map([id], |r| r.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
            out.push(OpenDispatch { id, template, status, threads, task });
        }
        Ok(out)
    }

    /// Replace the Router session `old` by a fresh one, in one transaction: the old one is closed, the new one is
    /// born holding `note` (and the given pins, so they survive the next rollover too) and waits to be resumed.
    /// The unshown inbox is untouched. Returns the new session's id.
    pub fn rollover_router(&self, old: i64, note: &str, pins: &[(String, String)]) -> Result<i64> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let t = now();
        let is_router: i64 = tx.query_row("SELECT COUNT(*) FROM sessions WHERE id=?1 AND role='router'", [old], |r| r.get(0))?;
        if is_router == 0 {
            return Err(anyhow!("session {old} is not a Router session"));
        }
        tx.execute("UPDATE sessions SET status='closed', updated_at=?2 WHERE id=?1", params![old, t])?;
        tx.execute("INSERT INTO events(source,payload,status,created_at) VALUES('router','router session (rolled over)','accepted',?1)", params![t])?;
        let eid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO sessions(event_id,owner,status,created_at,updated_at,role) VALUES(?1,'router','idle',?2,?2,'router')",
            params![eid, t],
        )?;
        let sid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO session_log(session_id,seq,kind,payload,created_at) VALUES(?1,0,'user',?2,?3)",
            params![sid, serde_json::json!({ "text": note, "rollover": true, "from": old }).to_string(), t],
        )?;
        for (i, (kind, text)) in pins.iter().enumerate() {
            tx.execute(
                "INSERT INTO session_log(session_id,seq,kind,payload,created_at) VALUES(?1,?2,'pin',?3,?4)",
                params![sid, i as i64 + 1, serde_json::json!({ "kind": kind, "text": text }).to_string(), t],
            )?;
        }
        tx.commit()?;
        Ok(sid)
    }

    /// A Router that was just rolled over has a note nobody has answered yet: it is idle and its log ends with the
    /// rollover note or with pins written after it.
    pub fn router_needs_resume(&self, sid: i64) -> Result<bool> {
        let c = self.conn.lock().unwrap();
        let status: String = c.query_row("SELECT status FROM sessions WHERE id=?1", [sid], |r| r.get(0))?;
        if status != "idle" {
            return Ok(false);
        }
        let first: Option<String> = c.query_row("SELECT payload FROM session_log WHERE session_id=?1 AND seq=0", [sid], |r| r.get(0)).optional()?;
        let rolled = first.and_then(|p| serde_json::from_str::<Value>(&p).ok()).map(|v| v["rollover"] == true).unwrap_or(false);
        if !rolled {
            return Ok(false);
        }
        let answered: i64 = c.query_row("SELECT COUNT(*) FROM session_log WHERE session_id=?1 AND kind='assistant'", [sid], |r| r.get(0))?;
        Ok(answered == 0)
    }

    /// Threads a session is subscribed to.
    pub fn subscriptions_of(&self, sid: i64) -> Result<Vec<String>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare("SELECT thread FROM subscriptions WHERE session_id=?1 ORDER BY thread")?;
        let rows = stmt.query_map([sid], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<String>>>()?)
    }

    /// A Worker's report (or the core's note that it finished) for the Router: an event on the Worker's first
    /// subscribed thread, put in the Router's inbox. No session is created for it.
    pub fn add_worker_report(&self, worker: i64, kind: &str, text: &str) -> Result<i64> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let thread: Option<String> = tx
            .query_row("SELECT thread FROM subscriptions WHERE session_id=?1 ORDER BY created_at, thread LIMIT 1", [worker], |r| r.get(0))
            .optional()?;
        let t = now();
        tx.execute(
            "INSERT INTO events(source,payload,status,created_at,thread,kind,sender) VALUES(?1,?2,'accepted',?3,?4,?5,?6)",
            params![format!("worker:{worker}"), text, t, thread, kind, format!("worker-{worker}")],
        )?;
        let eid = tx.last_insert_rowid();
        tx.execute("INSERT INTO router_inbox(event_id,created_at) VALUES(?1,?2)", params![eid, t])?;
        tx.commit()?;
        Ok(eid)
    }

    pub fn add_reply(&self, sid: i64, channel: &str, text: &str) -> Result<i64> {
        let c = self.conn.lock().unwrap();
        c.execute("INSERT INTO replies(session_id,channel,text,created_at) VALUES(?1,?2,?3,?4)", params![sid, channel, text, now()])?;
        Ok(c.last_insert_rowid())
    }

    /// The most recent replies the Router wrote for the owner, oldest first.
    pub fn list_replies(&self, limit: i64) -> Result<Vec<ReplyRow>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare("SELECT id, session_id, channel, text, created_at FROM replies ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit], |r| Ok(ReplyRow { id: r.get(0)?, session_id: r.get(1)?, channel: r.get(2)?, text: r.get(3)?, created_at: r.get(4)? }))?;
        let mut v = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        v.reverse();
        Ok(v)
    }

    /// Atomically take the oldest queued session for a worker.
    pub fn claim_next(&self) -> Result<Option<i64>> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sid: Option<i64> = tx
            .query_row("SELECT id FROM sessions WHERE status='queued' AND parent_id IS NULL AND role='worker' ORDER BY id LIMIT 1", [], |r| r.get(0))
            .optional()?;
        let Some(sid) = sid else { return Ok(None) };
        let n = tx.execute(
            "UPDATE sessions SET status='running', updated_at=?2 WHERE id=?1 AND status='queued'",
            params![sid, now()],
        )?;
        tx.commit()?;
        Ok(if n == 1 { Some(sid) } else { None })
    }

    /// Take one specific session for in-process use (`agent run`, `agent resume`).
    /// False means a daemon or another process already has it.
    pub fn claim_session(&self, sid: i64) -> Result<bool> {
        let c = self.conn.lock().unwrap();
        let n = c.execute(
            "UPDATE sessions SET status='running', updated_at=?2
             WHERE id=?1 AND parent_id IS NULL AND role='worker' AND status IN ('queued','suspended','interrupted','failed')",
            params![sid, now()],
        )?;
        Ok(n == 1)
    }

    /// Hand a stopped session back to the daemon's queue.
    pub fn requeue(&self, sid: i64) -> Result<bool> {
        let c = self.conn.lock().unwrap();
        let n = c.execute(
            "UPDATE sessions SET status='queued', interrupt=0, updated_at=?2
             WHERE id=?1 AND parent_id IS NULL AND role='worker' AND status IN ('suspended','interrupted','failed')",
            params![sid, now()],
        )?;
        Ok(n == 1)
    }

    /// On daemon start: sessions still marked running belong to a process that died.
    pub fn recover_running(&self) -> Result<u64> {
        let c = self.conn.lock().unwrap();
        // A child never runs on its own: its grants exist only inside its parent's runner.
        // One left running is suspended, and its parent repairs the unfinished spawn call.
        c.execute(
            "UPDATE sessions SET status='suspended', updated_at=?1 WHERE status='running' AND parent_id IS NOT NULL",
            params![now()],
        )?;
        // The Router is never queued for a worker slot. One left running is marked suspended, and the
        // daemon resumes its unfinished step from its log.
        c.execute(
            "UPDATE sessions SET status='suspended', updated_at=?1 WHERE status='running' AND role='router'",
            params![now()],
        )?;
        // A Watchdog run cut off by a crash is not resumed: the next scheduled run looks at the same things afresh.
        c.execute(
            "UPDATE sessions SET status='interrupted', updated_at=?1 WHERE status='running' AND role='watchdog'",
            params![now()],
        )?;
        let n = c.execute(
            "UPDATE sessions SET status='queued', updated_at=?1 WHERE status='running' AND parent_id IS NULL",
            params![now()],
        )?;
        Ok(n as u64)
    }

    pub fn count_sessions(&self, statuses: &[&str]) -> Result<u64> {
        let c = self.conn.lock().unwrap();
        let marks = vec!["?"; statuses.len()].join(",");
        let sql = format!("SELECT COUNT(*) FROM sessions WHERE parent_id IS NULL AND status IN ({marks})");
        let n: i64 = c.query_row(&sql, params_from_iter(statuses.iter()), |r| r.get(0))?;
        Ok(n as u64)
    }

    pub fn list_sessions(&self, limit: i64) -> Result<Vec<SessionRow>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare(
            "SELECT s.id, s.status, s.created_at,
                    (SELECT payload FROM session_log l WHERE l.session_id=s.id AND l.seq=0), s.parent_id
             FROM sessions s ORDER BY s.id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            let payload: Option<String> = r.get(3)?;
            let goal = payload
                .and_then(|p| serde_json::from_str::<Value>(&p).ok())
                .and_then(|v| v["text"].as_str().map(String::from))
                .unwrap_or_default();
            Ok(SessionRow { id: r.get(0)?, parent_id: r.get(4)?, status: r.get(1)?, created_at: r.get(2)?, goal })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Ask the owner to approve an action. The request holds structured facts only.
    pub fn request_approval(&self, sid: i64, tool: &str, capability: &str, tier: &str, args: &str) -> Result<i64> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO approvals(session_id,tool,capability,tier,args,created_at) VALUES(?1,?2,?3,?4,?5,?6)",
            params![sid, tool, capability, tier, args, now()],
        )?;
        let id = c.last_insert_rowid();
        // The owner should not have to look for it. Structured facts only: the arguments are not copied into a notice.
        add_notice_on(
            &c,
            "approval_pending",
            &format!("approval-{id}"),
            "warning",
            &format!("Approval {id} is waiting: session {sid} wants to use {tool} ({capability}, {tier}). `agent approvals` shows it; `agent approve {id}` or `agent deny {id}` decides."),
            Some(sid),
            None,
        )?;
        Ok(id)
    }

    pub fn approval_status(&self, id: i64) -> Result<String> {
        let c = self.conn.lock().unwrap();
        c.query_row("SELECT status FROM approvals WHERE id=?1", params![id], |r| r.get(0))
            .map_err(|_| anyhow!("unknown approval {id}"))
    }

    pub fn pending_approvals(&self) -> Result<Vec<ApprovalRow>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare(
            "SELECT id,session_id,tool,capability,tier,args,created_at FROM approvals WHERE status='pending' ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ApprovalRow {
                id: r.get(0)?,
                session_id: r.get(1)?,
                tool: r.get(2)?,
                capability: r.get(3)?,
                tier: r.get(4)?,
                args: r.get(5)?,
                created_at: r.get(6)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Only a pending request can be decided. False means it was already decided or expired.
    pub fn decide_approval(&self, id: i64, approved: bool) -> Result<bool> {
        let c = self.conn.lock().unwrap();
        let n = c.execute(
            "UPDATE approvals SET status=?2, decided_at=?3 WHERE id=?1 AND status='pending'",
            params![id, if approved { "approved" } else { "denied" }, now()],
        )?;
        Ok(n == 1)
    }

    /// Every approval decision the owner made (not the delegate), oldest first, for rule suggestions.
    pub fn approval_history(&self) -> Result<Vec<Value>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare("SELECT payload FROM session_log WHERE kind='approval' ORDER BY session_id, seq")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let v: Value = serde_json::from_str(&row?)?;
            // Entries written before the delegate existed have no "by" and were the owner's.
            if v["by"].as_str().unwrap_or("owner") == "owner" {
                out.push(v);
            }
        }
        Ok(out)
    }

    pub fn create_upgrade(&self, name: &str, session_id: i64, hash: &str) -> Result<i64> {
        let c = self.conn.lock().unwrap();
        let t = now();
        c.execute(
            "INSERT INTO upgrades(name,status,session_id,hash,report,created_at,updated_at) VALUES(?1,'proposed',?2,?3,'{\"stages\":[]}',?4,?4)",
            params![name, session_id, hash, t],
        )?;
        Ok(c.last_insert_rowid())
    }

    pub fn set_upgrade(&self, id: i64, status: &str, report: &Value) -> Result<()> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE upgrades SET status=?2, report=?3, updated_at=?4 WHERE id=?1",
            params![id, status, report.to_string(), now()],
        )?;
        Ok(())
    }

    pub fn get_upgrade(&self, id: i64) -> Result<UpgradeRow> {
        let c = self.conn.lock().unwrap();
        c.query_row(
            "SELECT id,name,status,session_id,hash,report,created_at FROM upgrades WHERE id=?1",
            params![id],
            |r| {
                let report: String = r.get(5)?;
                Ok(UpgradeRow {
                    id: r.get(0)?, name: r.get(1)?, status: r.get(2)?, session_id: r.get(3)?, hash: r.get(4)?,
                    report: serde_json::from_str(&report).unwrap_or(Value::Null), created_at: r.get(6)?,
                })
            },
        )
        .map_err(|_| anyhow!("no upgrade #{id}"))
    }

    pub fn list_upgrades(&self) -> Result<Vec<UpgradeRow>> {
        let ids: Vec<i64> = {
            let c = self.conn.lock().unwrap();
            let mut stmt = c.prepare("SELECT id FROM upgrades ORDER BY id DESC LIMIT 50")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        ids.into_iter().map(|i| self.get_upgrade(i)).collect()
    }

    pub fn expire_approval(&self, id: i64) -> Result<()> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE approvals SET status='expired', decided_at=?2 WHERE id=?1 AND status='pending'",
            params![id, now()],
        )?;
        Ok(())
    }

    pub fn append_log(&self, sid: i64, kind: &str, payload: Value) -> Result<i64> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction()?;
        let seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(seq)+1,0) FROM session_log WHERE session_id=?1",
            params![sid],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO session_log(session_id,seq,kind,payload,created_at) VALUES(?1,?2,?3,?4,?5)",
            params![sid, seq, kind, payload.to_string(), now()],
        )?;
        tx.commit()?;
        Ok(seq)
    }

    pub fn load_log(&self, sid: i64) -> Result<Vec<LogEntry>> {
        let c = self.conn.lock().unwrap();
        let mut stmt =
            c.prepare("SELECT seq,kind,payload FROM session_log WHERE session_id=?1 ORDER BY seq")?;
        let rows = stmt.query_map(params![sid], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (seq, kind, payload) = row?;
            out.push(LogEntry { seq, kind, payload: serde_json::from_str(&payload)? });
        }
        Ok(out)
    }

    /// Create a child session for `spawn_agent`. It is born "running" so no worker can claim
    /// it, and it carries its parent's id so it can only ever run inside that parent's runner.
    /// Returns the child's session id.
    pub fn create_child_session(&self, parent: i64, task: &str, owner: &str) -> Result<i64> {
        self.create_child_session_as(parent, task, owner, "spawn")
    }

    /// `kind` names who asked for the child ("spawn" for a model's spawn_agent call, "verify" for
    /// the core's verifier). Only "spawn" children count against `max_children_per_session`.
    pub fn create_child_session_as(&self, parent: i64, task: &str, owner: &str, kind: &str) -> Result<i64> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let depth: i64 = tx
            .query_row("SELECT depth FROM sessions WHERE id=?1", params![parent], |r| r.get(0))
            .map_err(|_| anyhow!("unknown parent session {parent}"))?;
        let t = now();
        tx.execute(
            "INSERT INTO events(source,payload,status,created_at) VALUES(?1,?2,'accepted',?3)",
            params![format!("{kind}:{parent}"), task, t],
        )?;
        let eid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO sessions(event_id,owner,status,created_at,updated_at,parent_id,depth)
             VALUES(?1,?2,'running',?3,?3,?4,?5)",
            params![eid, owner, t, parent, depth + 1],
        )?;
        let sid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO session_log(session_id,seq,kind,payload,created_at) VALUES(?1,0,'user',?2,?3)",
            params![sid, serde_json::json!({ "text": task }).to_string(), t],
        )?;
        tx.commit()?;
        Ok(sid)
    }

    pub fn session_parent(&self, sid: i64) -> Result<Option<i64>> {
        let c = self.conn.lock().unwrap();
        c.query_row("SELECT parent_id FROM sessions WHERE id=?1", params![sid], |r| r.get(0))
            .map_err(|_| anyhow!("unknown session {sid}"))
    }

    pub fn session_depth(&self, sid: i64) -> Result<u32> {
        let c = self.conn.lock().unwrap();
        let d: i64 = c
            .query_row("SELECT depth FROM sessions WHERE id=?1", params![sid], |r| r.get(0))
            .map_err(|_| anyhow!("unknown session {sid}"))?;
        Ok(d as u32)
    }

    pub fn session_owner(&self, sid: i64) -> Result<String> {
        let c = self.conn.lock().unwrap();
        c.query_row("SELECT owner FROM sessions WHERE id=?1", params![sid], |r| r.get(0))
            .map_err(|_| anyhow!("unknown session {sid}"))
    }

    pub fn child_count(&self, parent: i64) -> Result<u32> {
        let c = self.conn.lock().unwrap();
        let n: i64 = c.query_row(
            "SELECT COUNT(*) FROM sessions s JOIN events e ON e.id=s.event_id WHERE s.parent_id=?1 AND e.source LIKE 'spawn:%'",
            params![parent],
            |r| r.get(0),
        )?;
        Ok(n as u32)
    }

    /// One entry of a session's own log. Used by `recall`, which can only reach the caller's own session.
    pub fn log_entry(&self, sid: i64, seq: i64) -> Result<Option<LogEntry>> {
        let c = self.conn.lock().unwrap();
        let row: Option<(String, String)> = c
            .query_row(
                "SELECT kind,payload FROM session_log WHERE session_id=?1 AND seq=?2",
                params![sid, seq],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((kind, payload)) => Ok(Some(LogEntry { seq, kind, payload: serde_json::from_str(&payload)? })),
            None => Ok(None),
        }
    }

    /// (tokens, cost) for a session and every session below it. A parent's budget pays for its children.
    pub fn tree_spend(&self, sid: i64) -> Result<(u64, f64)> {
        let c = self.conn.lock().unwrap();
        let (t, cost): (i64, f64) = c.query_row(
            "WITH RECURSIVE tree(id) AS (
               SELECT ?1 UNION ALL SELECT s.id FROM sessions s JOIN tree t ON s.parent_id = t.id)
             SELECT COALESCE(SUM(input_tokens+output_tokens),0), COALESCE(SUM(cost_usd),0.0)
             FROM spend WHERE session_id IN (SELECT id FROM tree)",
            params![sid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((t as u64, cost))
    }

    pub fn status(&self, sid: i64) -> Result<String> {
        let c = self.conn.lock().unwrap();
        c.query_row("SELECT status FROM sessions WHERE id=?1", params![sid], |r| r.get(0))
            .map_err(|_| anyhow!("unknown session {sid}"))
    }

    pub fn set_status(&self, sid: i64, status: &str) -> Result<()> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE sessions SET status=?2, updated_at=?3 WHERE id=?1",
            params![sid, status, now()],
        )?;
        // A Worker that is no longer live cannot read its mailbox. In the same transaction that makes it not live,
        // whatever it never saw goes back to the Router, so no event is lost between "delivered" and "finished".
        if matches!(status, "completed" | "suspended" | "failed" | "interrupted") {
            return_mailbox(&tx, sid, false)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn request_interrupt(&self, sid: i64) -> Result<()> {
        let c = self.conn.lock().unwrap();
        c.execute("UPDATE sessions SET interrupt=1 WHERE id=?1", params![sid])?;
        Ok(())
    }

    pub fn clear_interrupt(&self, sid: i64) -> Result<()> {
        let c = self.conn.lock().unwrap();
        c.execute("UPDATE sessions SET interrupt=0 WHERE id=?1", params![sid])?;
        Ok(())
    }

    pub fn interrupt_requested(&self, sid: i64) -> Result<bool> {
        let c = self.conn.lock().unwrap();
        let v: i64 =
            c.query_row("SELECT interrupt FROM sessions WHERE id=?1", params![sid], |r| r.get(0))?;
        Ok(v != 0)
    }

    pub fn record_spend(&self, sid: i64, input: u64, output: u64, cost: f64) -> Result<()> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO spend(session_id,input_tokens,output_tokens,cost_usd,created_at) VALUES(?1,?2,?3,?4,?5)",
            params![sid, input as i64, output as i64, cost, now()],
        )?;
        Ok(())
    }

    /// (tokens, cost) for one session.
    pub fn session_spend(&self, sid: i64) -> Result<(u64, f64)> {
        let c = self.conn.lock().unwrap();
        let (t, cost): (i64, f64) = c.query_row(
            "SELECT COALESCE(SUM(input_tokens+output_tokens),0), COALESCE(SUM(cost_usd),0.0) FROM spend WHERE session_id=?1",
            params![sid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((t as u64, cost))
    }

    /// (tokens, cost) across every session.
    pub fn global_spend(&self) -> Result<(u64, f64)> {
        let c = self.conn.lock().unwrap();
        let (t, cost): (i64, f64) = c.query_row(
            "SELECT COALESCE(SUM(input_tokens+output_tokens),0), COALESCE(SUM(cost_usd),0.0) FROM spend",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((t as u64, cost))
    }
}

#[cfg(unix)]
pub(crate) fn restrict_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub(crate) fn restrict_permissions(_path: &Path) {}
