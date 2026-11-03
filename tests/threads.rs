//! Stage 7a and 7b behavior tests: events can carry a thread, a kind and a sender; threads are named
//! per source; owner-written filter rules drop noise before any model sees it and record why each
//! other event was admitted. We look at the store, the audit log and what the daemon's source host
//! does with a real child process, never at internals.
use agent_core::audit::AuditLog;
use agent_core::config::{Config, FilterAction, FilterRule, SourceConfig};
use agent_core::filter::{decide, DEFAULT_RULE};
use agent_core::source::EventSourceHost;
use agent_core::store::{EventMeta, Store};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

static N: AtomicU32 = AtomicU32::new(0);

struct Env {
    ws: PathBuf,
    store: Store,
    audit: AuditLog,
}

fn env(name: &str) -> Env {
    let root = std::env::temp_dir().join(format!("agent-ttest-{}-{}-{name}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let ws = root.join("ws");
    let home = root.join("home");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    Env {
        store: Store::open(&home.join("sessions.db")).unwrap(),
        audit: AuditLog::open(&home.join("audit.db")).unwrap(),
        ws: ws.canonicalize().unwrap(),
    }
}

fn rule(v: Value) -> FilterRule {
    serde_json::from_value(v).unwrap()
}

fn meta(thread: Option<&str>, kind: Option<&str>, sender: Option<&str>) -> EventMeta {
    EventMeta { thread: thread.map(Into::into), kind: kind.map(Into::into), sender: sender.map(Into::into), ..Default::default() }
}

fn event(key: &str, payload: &str, extra: Value) -> Value {
    let mut e = json!({ "key": key, "payload": payload });
    for (k, v) in extra.as_object().cloned().unwrap_or_default() {
        e[k] = v;
    }
    json!({ "event": e })
}

/// A source that prints the given events once and then waits (so it is not restarted and repeated).
fn shell_source(name: &str, lines: &[Value], delay_secs: f32) -> SourceConfig {
    let printed: Vec<String> = lines.iter().map(|l| format!("'{l}'")).collect();
    let script = format!("sleep {delay_secs}; printf '%s\\n' {}; cat > /dev/null", printed.join(" "));
    serde_json::from_value(json!({ "name": name, "command": "/bin/sh", "args": ["-c", script] })).unwrap()
}

/// Drain until `want` events have been handled (admitted or dropped) or time runs out.
fn pump(host: &mut EventSourceHost, e: &Env, want: i64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        host.drain(&e.store, &e.audit, 32).unwrap();
        let handled: i64 = e.store.filter_counts().unwrap().iter().map(|c| c.2).sum();
        if handled >= want || Instant::now() > deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn count_of(e: &Env, rule: &str, action: &str) -> i64 {
    e.store.filter_counts().unwrap().into_iter().find(|c| c.0 == rule && c.1 == action).map(|c| c.2).unwrap_or(0)
}

// ---- 7a: events and threads -------------------------------------------------------------------

#[test]
fn an_event_without_the_new_fields_is_stored_as_before() {
    let e = env("plain");
    let (eid, _) = e.store.enqueue_event_once("inbox", "a@1", "do it", "owner").unwrap().unwrap();
    assert_eq!(e.store.event_meta(eid).unwrap().unwrap(), EventMeta::default());
    assert_eq!(e.store.count_threads().unwrap(), 0);
    let (cli, _) = e.store.enqueue_event("cli", "task", "owner").unwrap();
    assert_eq!(e.store.event_meta(cli).unwrap().unwrap(), EventMeta::default());
    assert!(e.store.filter_counts().unwrap().is_empty(), "no filtering happened, so nothing is counted");
}

#[test]
fn a_thread_is_stored_with_its_source_in_front() {
    let e = env("prefix");
    let (eid, _) = e.store.enqueue_event_once_with("chat", "k1", "hi", "owner", &meta(Some("topic-7"), Some("message"), Some("ann"))).unwrap().unwrap();
    let m = e.store.event_meta(eid).unwrap().unwrap();
    assert_eq!(m.thread.as_deref(), Some("chat:topic-7"));
    assert_eq!(m.kind.as_deref(), Some("message"));
    assert_eq!(m.sender.as_deref(), Some("ann"));
    assert_eq!(e.store.thread_last_event("chat:topic-7").unwrap(), Some(eid));
}

#[test]
fn a_source_cannot_name_another_sources_thread() {
    let e = env("claim");
    let (gh, _) = e.store.enqueue_event_once_with("github", "k1", "pr opened", "owner", &meta(Some("pr/1"), None, None)).unwrap().unwrap();
    // Same raw name from another source is a different thread.
    let (chat, _) = e.store.enqueue_event_once_with("chat", "k1", "talk", "owner", &meta(Some("pr/1"), None, None)).unwrap().unwrap();
    // Trying to write the other source's full name does not reach it either.
    let (claim, _) = e.store.enqueue_event_once_with("chat", "k2", "hijack", "owner", &meta(Some("github:pr/1"), None, None)).unwrap().unwrap();
    assert_eq!(e.store.event_meta(claim).unwrap().unwrap().thread.as_deref(), Some("chat:github:pr/1"));
    assert_eq!(e.store.thread_last_event("github:pr/1").unwrap(), Some(gh), "the real thread did not move");
    assert_eq!(e.store.thread_last_event("chat:pr/1").unwrap(), Some(chat));
    assert_eq!(e.store.count_threads().unwrap(), 3);
}

#[test]
fn later_events_move_a_thread_forward_and_a_repeat_does_not() {
    let e = env("forward");
    let m = meta(Some("t"), None, None);
    let (first, _) = e.store.enqueue_event_once_with("chat", "k1", "one", "owner", &m).unwrap().unwrap();
    let (second, _) = e.store.enqueue_event_once_with("chat", "k2", "two", "owner", &m).unwrap().unwrap();
    assert_eq!(e.store.thread_last_event("chat:t").unwrap(), Some(second));
    let again = e.store.enqueue_event_once_with("chat", "k1", "one", "owner", &m).unwrap();
    assert!(again.is_none());
    assert_eq!(e.store.thread_last_event("chat:t").unwrap(), Some(second), "a repeat leaves the thread alone");
    assert_eq!(e.store.count_threads().unwrap(), 1);
    assert_ne!(first, second);
}

#[test]
fn blank_labels_count_as_absent_and_long_ones_are_capped() {
    let e = env("clean");
    let long = "x".repeat(500);
    let (eid, _) = e.store.enqueue_event_once_with("chat", "k1", "hi", "owner", &meta(Some("   "), Some(""), Some(&long))).unwrap().unwrap();
    let m = e.store.event_meta(eid).unwrap().unwrap();
    assert_eq!(m.thread, None);
    assert_eq!(m.kind, None);
    assert_eq!(m.sender.unwrap().chars().count(), 100);
    assert_eq!(e.store.count_threads().unwrap(), 0, "no thread was named, so none was made");
    let (eid2, _) = e.store.enqueue_event_once_with("chat", "k2", "hi", "owner", &meta(Some(&long), None, None)).unwrap().unwrap();
    let t = e.store.event_meta(eid2).unwrap().unwrap().thread.unwrap();
    assert_eq!(t.chars().count(), "chat:".len() + 200);
}

// ---- 7b: deterministic filters ----------------------------------------------------------------

#[test]
fn the_first_matching_rule_wins_and_nothing_matching_means_explicit_only() {
    let rules = vec![
        rule(json!({ "id": "bots", "kind": "bot", "action": "ignore" })),
        rule(json!({ "id": "anything-from-ci", "source": "ci", "action": "candidate" })),
        rule(json!({ "id": "bots-too-late", "kind": "bot", "action": "candidate" })),
    ];
    let d = decide(&rules, "ci", &meta(None, Some("bot"), None));
    assert_eq!((d.rule.as_str(), d.action), ("bots", FilterAction::Ignore));
    let d = decide(&rules, "ci", &meta(None, Some("build"), None));
    assert_eq!((d.rule.as_str(), d.action), ("anything-from-ci", FilterAction::Candidate));
    let d = decide(&rules, "chat", &meta(None, Some("message"), None));
    assert_eq!((d.rule.as_str(), d.action), (DEFAULT_RULE, FilterAction::ExplicitOnly));
    let d = decide(&[], "chat", &EventMeta::default());
    assert_eq!(d.action, FilterAction::ExplicitOnly, "with no rules at all the answer is the careful one");
}

#[test]
fn every_matcher_that_is_set_must_match() {
    let rules = vec![rule(json!({
        "id": "mine", "source": "chat", "kind": "message", "senders": ["ann", "bob"],
        "thread_prefix": "team/", "action": "candidate"
    }))];
    let ok = meta(Some("team/ops"), Some("message"), Some("bob"));
    assert_eq!(decide(&rules, "chat", &ok).rule, "mine");
    assert_eq!(decide(&rules, "mail", &ok).rule, DEFAULT_RULE, "wrong source");
    assert_eq!(decide(&rules, "chat", &meta(Some("team/ops"), Some("reaction"), Some("bob"))).rule, DEFAULT_RULE, "wrong kind");
    assert_eq!(decide(&rules, "chat", &meta(Some("team/ops"), Some("message"), Some("eve"))).rule, DEFAULT_RULE, "sender not on the list");
    assert_eq!(decide(&rules, "chat", &meta(Some("team/ops"), Some("message"), None)).rule, DEFAULT_RULE, "no sender given");
    assert_eq!(decide(&rules, "chat", &meta(Some("other/ops"), Some("message"), Some("bob"))).rule, DEFAULT_RULE, "wrong thread");
    assert_eq!(decide(&rules, "chat", &meta(None, Some("message"), Some("bob"))).rule, DEFAULT_RULE, "no thread given");
}

#[test]
fn a_rule_with_no_matcher_catches_everything() {
    let rules = vec![rule(json!({ "id": "rest", "action": "ignore" }))];
    assert_eq!(decide(&rules, "any", &EventMeta::default()).action, FilterAction::Ignore);
}

#[test]
fn dropped_events_never_become_sessions_and_admitted_ones_say_why() {
    let e = env("host");
    let lines = vec![
        event("a", "fix the build", json!({ "thread": "pr/9", "kind": "message", "sender": "me" })),
        event("b", "ci is green", json!({ "kind": "bot" })),
        event("c", "just a note", json!({})),
    ];
    let mut host = EventSourceHost::start(&[shell_source("chat", &lines, 0.0)], &e.ws).unwrap();
    host.set_filters(vec![
        rule(json!({ "id": "bots", "kind": "bot", "action": "ignore" })),
        rule(json!({ "id": "mine", "senders": ["me"], "action": "candidate" })),
    ]);
    pump(&mut host, &e, 3);

    let sessions = e.store.list_sessions(10).unwrap();
    assert_eq!(sessions.len(), 2, "the bot event was dropped before it could cost anything");
    let goals: Vec<&str> = sessions.iter().map(|s| s.goal.as_str()).collect();
    assert!(goals.contains(&"fix the build") && goals.contains(&"just a note"));
    assert!(!goals.iter().any(|g| g.contains("ci is green")), "a dropped payload is not kept");

    assert_eq!(count_of(&e, "bots", "ignore"), 1);
    assert_eq!(count_of(&e, "mine", "candidate"), 1);
    assert_eq!(count_of(&e, DEFAULT_RULE, "explicit_only"), 1);

    let admitted = e.audit.rows().unwrap();
    let admits: Vec<_> = admitted.iter().filter(|r| r.entry.capability == "event:admit").collect();
    assert_eq!(admits.len(), 2, "only admitted events are audited");
    assert!(admits.iter().any(|r| r.entry.reason == "rule mine: candidate" && r.entry.plugin == "chat"));
    assert!(admits.iter().any(|r| r.entry.reason == "rule (default): explicit_only"));
    assert!(admits.iter().any(|r| r.entry.args.contains("chat:pr/9")), "the audit row names the stored thread");
    assert!(e.audit.verify().is_ok(), "the hash chain still holds");

    let mine = sessions.iter().find(|s| s.goal == "fix the build").unwrap();
    assert_eq!(mine.status, "queued", "admitted events still become ordinary queued sessions");
}

#[test]
fn an_admitted_event_carries_its_rule_and_what_the_rule_said() {
    let e = env("stored");
    let lines = vec![event("a", "look at this", json!({ "thread": "t1", "sender": "me" }))];
    let mut host = EventSourceHost::start(&[shell_source("chat", &lines, 0.0)], &e.ws).unwrap();
    host.set_filters(vec![rule(json!({ "id": "mine", "senders": ["me"], "action": "candidate" }))]);
    pump(&mut host, &e, 1);
    let eid = e.store.thread_last_event("chat:t1").unwrap().expect("thread recorded");
    let m = e.store.event_meta(eid).unwrap().unwrap();
    assert_eq!(m.rule.as_deref(), Some("mine"));
    assert_eq!(m.disposition.as_deref(), Some("candidate"));
    assert_eq!(m.thread.as_deref(), Some("chat:t1"));
}

#[test]
fn a_repeated_event_is_counted_and_audited_once() {
    let e = env("repeat");
    let line = event("same", "do it", json!({}));
    let mut host = EventSourceHost::start(&[shell_source("chat", &[line.clone(), line], 0.0)], &e.ws).unwrap();
    pump(&mut host, &e, 1);
    std::thread::sleep(Duration::from_millis(300));
    host.drain(&e.store, &e.audit, 32).unwrap();
    assert_eq!(e.store.list_sessions(10).unwrap().len(), 1);
    assert_eq!(count_of(&e, DEFAULT_RULE, "explicit_only"), 1);
    assert_eq!(e.audit.rows().unwrap().iter().filter(|r| r.entry.capability == "event:admit").count(), 1);
}

#[test]
fn changed_rules_apply_to_the_next_event() {
    let e = env("swap");
    let lines = vec![event("a", "late arrival", json!({}))];
    // The source waits before it speaks, so the rules can change first.
    let mut host = EventSourceHost::start(&[shell_source("chat", &lines, 0.5)], &e.ws).unwrap();
    host.set_filters(vec![rule(json!({ "id": "all-ignored", "action": "ignore" }))]);
    pump(&mut host, &e, 1);
    assert!(e.store.list_sessions(10).unwrap().is_empty());
    assert_eq!(count_of(&e, "all-ignored", "ignore"), 1);
}

#[test]
fn events_still_flow_when_no_rules_are_set() {
    let e = env("norules");
    let lines = vec![event("a", "one", json!({})), event("b", "two", json!({ "kind": "anything" }))];
    let mut host = EventSourceHost::start(&[shell_source("chat", &lines, 0.0)], &e.ws).unwrap();
    pump(&mut host, &e, 2);
    assert_eq!(e.store.list_sessions(10).unwrap().len(), 2, "no rules is exactly the old behavior: everything is admitted");
}

// ---- config -----------------------------------------------------------------------------------

fn load(e: &Env, filters: Value) -> anyhow::Result<Config> {
    let path = e.ws.parent().unwrap().join("home").join("config.json");
    let mut c = json!({ "workspace": e.ws, "plugins": [] });
    if !filters.is_null() {
        c["filters"] = filters;
    }
    std::fs::write(&path, c.to_string()).unwrap();
    Config::load(&path)
}

#[test]
fn a_config_without_filters_still_loads() {
    let e = env("cfg-none");
    assert!(load(&e, Value::Null).unwrap().filters.is_empty());
}

#[test]
fn valid_filter_rules_load_in_order() {
    let e = env("cfg-ok");
    let c = load(&e, json!([
        { "id": "a", "kind": "bot", "action": "ignore" },
        { "id": "b", "senders": ["me"], "action": "explicit_only" },
        { "id": "c", "action": "candidate" }
    ])).unwrap();
    let ids: Vec<&str> = c.filters.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["a", "b", "c"]);
}

#[test]
fn a_misspelled_filter_stops_the_config_from_loading() {
    let e = env("cfg-bad");
    let err = |f: Value| format!("{:#}", load(&e, f).unwrap_err());
    assert!(err(json!([{ "id": "a", "action": "ignore" }, { "id": "a", "action": "candidate" }])).contains("listed twice"));
    assert!(err(json!([{ "id": "", "action": "ignore" }])).contains("filter id"));
    assert!(err(json!([{ "id": "bad id!", "action": "ignore" }])).contains("filter id"));
    assert!(err(json!([{ "id": "a", "action": "allow" }])).contains("action") || err(json!([{ "id": "a", "action": "allow" }])).contains("variant"));
    assert!(err(json!([{ "id": "a", "kind": "", "action": "ignore" }])).contains("kind is empty"));
    assert!(err(json!([{ "id": "a", "senders": [""], "action": "ignore" }])).contains("empty sender"));
    assert!(err(json!([{ "id": "a", "thread_prefix": "", "action": "ignore" }])).contains("thread_prefix is empty"));
    assert!(err(json!([{ "id": "a" }])).contains("action"), "a rule must say what to do");
}

// ---- upgrading an existing database -----------------------------------------------------------

#[test]
fn a_database_from_before_stage_7_is_upgraded_in_place() {
    let root = std::env::temp_dir().join(format!("agent-ttest-{}-{}-old", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("sessions.db");
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE events(id INTEGER PRIMARY KEY, source TEXT NOT NULL, payload TEXT NOT NULL,
               status TEXT NOT NULL, created_at INTEGER NOT NULL, dedupe_key TEXT);
             INSERT INTO events(source,payload,status,created_at) VALUES('cli','old task','accepted',1);",
        )
        .unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(store.event_meta(1).unwrap().unwrap(), EventMeta::default(), "the old event reads back with nothing set");
    let (eid, _) = store.enqueue_event_once_with("chat", "k", "new", "owner", &meta(Some("t"), None, Some("me"))).unwrap().unwrap();
    assert_eq!(store.event_meta(eid).unwrap().unwrap().thread.as_deref(), Some("chat:t"));
    drop(store);
    Store::open(&path).unwrap(); // opening twice is harmless
}
