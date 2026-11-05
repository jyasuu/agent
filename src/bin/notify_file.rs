//! A notification sink that appends each notice to a file, one JSON line each (stage 7f).
//!
//! `notify_file <path>`. It speaks the sink protocol (see `agent_core::notify`): a line in, an
//! acknowledgement out, and only after the line is on disk. It dedupes on the notice `id`, reading the ids
//! already in the file when it starts, so a notice the core sends again after a crash is acknowledged but
//! not written twice. It doubles as the test sink.
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{BufRead, Write};

fn main() {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: notify_file <path>");
        std::process::exit(2);
    };
    let mut seen: HashSet<i64> = HashSet::new();
    if let Ok(text) = std::fs::read_to_string(&path) {
        for line in text.lines() {
            if let Some(id) = serde_json::from_str::<Value>(line).ok().and_then(|v| v["id"].as_i64()) {
                seen.insert(id);
            }
        }
    }
    let mut file = match std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("cannot open {path}: {e}");
            std::process::exit(1);
        }
    };
    let stdout = std::io::stdout();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
        let Some(id) = v["id"].as_i64() else { continue };
        let reply = if seen.contains(&id) {
            json!({ "id": id, "ok": true })
        } else {
            match writeln!(file, "{line}").and_then(|_| file.sync_data()) {
                Ok(()) => {
                    seen.insert(id);
                    json!({ "id": id, "ok": true })
                }
                Err(e) => json!({ "id": id, "ok": false, "error": e.to_string() }),
            }
        };
        let mut out = stdout.lock();
        let _ = writeln!(out, "{reply}");
        let _ = out.flush();
    }
}
