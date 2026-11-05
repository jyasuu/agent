//! The notifier (stage 7f): how a notice gets from the outbox to the owner.
//!
//! The terminal is the default and needs nothing: notices wait in the `notices` table, `agent notices` lists
//! them and the daemon prints them when it runs verbose. An optional sink adds a second route. It is an
//! out-of-process program the owner names in config, speaking JSON lines like a hook:
//!
//!   core -> sink   {"id":7,"notice":{"id":7,"kind":"watchdog","severity":"warning","text":"...","session":12,"created_at":1793795400}}
//!   sink -> core   {"id":7,"ok":true}        (or {"id":7,"ok":false,"error":"..."})
//!
//! A notice is marked delivered only after the sink acknowledges it. One that is not acknowledged (the sink is
//! down, slow, crashed halfway) stays in the outbox and goes out again next round, so nothing is lost and a
//! notice can arrive more than once: the sink dedupes on `id`. The sink starts with an empty environment, gets
//! no handle to the stores, and is stopped when the round ends.
use crate::config::SinkConfig;
use crate::store::{Notice, Store};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Most notices sent in one round. The rest wait for the next.
const BATCH: i64 = 50;

/// The line the sink receives for one notice.
pub fn wire(n: &Notice) -> String {
    json!({
        "id": n.id,
        "notice": {
            "id": n.id, "kind": n.kind, "severity": n.severity, "text": n.text,
            "session": n.session_id, "created_at": n.created_at
        }
    })
    .to_string()
}

/// One delivery round. Returns how many notices the sink acknowledged. Everything it did not acknowledge is
/// recorded as a failed attempt and stays pending. A sink that cannot start is an error, and the notices wait.
pub fn deliver(store: &Store, sink: &SinkConfig, workspace: &Path, timeout: Duration) -> Result<usize> {
    let pending = store.pending_notices(BATCH)?;
    if pending.is_empty() {
        return Ok(0);
    }
    let component = format!("sink:{}", sink.name);
    let mut child = match Command::new(&sink.command)
        .args(&sink.args)
        .current_dir(workspace)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .envs(sink.env.iter())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("starting notification sink '{}'", sink.name))
    {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("{e:#}");
            for n in &pending {
                store.note_notice_failure(n.id, &msg)?;
            }
            store.health_error(&component, &msg)?;
            return Err(e);
        }
    };
    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");

    // Writing happens on its own thread: a sink that stops reading must not block the daemon. Closing stdin at
    // the end tells the sink the round is over.
    let lines: Vec<String> = pending.iter().map(wire).collect();
    std::thread::spawn(move || {
        for l in lines {
            if writeln!(stdin, "{l}").and_then(|_| stdin.flush()).is_err() {
                break;
            }
        }
    });
    let (tx, rx) = mpsc::channel::<Value>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                if tx.send(v).is_err() {
                    break;
                }
            }
        }
    });

    let wanted: HashSet<i64> = pending.iter().map(|n| n.id).collect();
    let mut answered: HashSet<i64> = HashSet::new();
    let mut delivered = 0usize;
    let deadline = Instant::now() + timeout;
    while answered.len() < wanted.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(v) => {
                let Some(id) = v["id"].as_i64().filter(|i| wanted.contains(i)) else { continue };
                if !answered.insert(id) {
                    continue;
                }
                if v["ok"].as_bool() == Some(true) {
                    store.mark_notice_delivered(id)?;
                    delivered += 1;
                } else {
                    store.note_notice_failure(id, v["error"].as_str().unwrap_or("the sink refused it"))?;
                }
            }
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let missing = pending.iter().filter(|n| !answered.contains(&n.id)).count();
    for n in pending.iter().filter(|n| !answered.contains(&n.id)) {
        store.note_notice_failure(n.id, "the sink did not acknowledge it in time")?;
    }
    if missing > 0 {
        store.health_error(&component, &format!("{missing} of {} notice(s) not acknowledged", pending.len()))?;
    } else {
        store.health_ok(&component)?;
    }
    Ok(delivered)
}
