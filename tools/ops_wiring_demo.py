#!/usr/bin/env python3
"""End-to-end ops wiring demo: cron/hooks/permissions from ops-plugin
state, enforced by the core.

1. Seed ops.json: approved memory:write grant, a deny hook for
   memory_save containing "secret", a cron job for the current minute.
2. Base config grants everything EXCEPT memory:write.
3. ops_bridge syncs ops state into core config.
4. Session: normal memory_save must pass (bridged grant), secret one
   must be denied by the hook on the real execution path.
5. Daemon: the bridged cron schedule must fire a real session.
"""
import datetime
import glob
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "ops-demo")
HOME = os.path.join(DEMO, "home")
WS = os.path.join(DEMO, "ws")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ops_bridge  # noqa: E402


def main():
    shutil.rmtree(DEMO, ignore_errors=True)
    os.makedirs(HOME)
    os.makedirs(os.path.join(WS, "agent-state"))

    now = datetime.datetime.now(datetime.timezone.utc)
    ops = {
        "counters": {"cron": 1, "hook": 1, "perm": 1},
        "cron_jobs": {"cron-1": {
            "id": "cron-1", "name": "wiring-check", "enabled": True,
            "schedule": "%d %d * * *" % (now.minute, now.hour),
            "task": "回報接線狀態", "created_at": time.time()}},
        "cron_runs": [], "history": [], "hook_logs": [], "pending": {},
        "hooks": {"hook-1": {
            "id": "hook-1", "name": "guard-secret", "event": "tool.before",
            "match": {"tool": "memory_save", "contains": "secret"},
            "action": "deny", "reason": "secrets never enter memory",
            "enabled": True}},
        "grants": [{"id": "perm-1", "capability": "memory:write",
                    "status": "approved", "scope": "", "tool": "",
                    "connector": ""}],
    }
    json.dump(ops, open(os.path.join(WS, "agent-state", "ops.json"), "w"),
              ensure_ascii=False, indent=2)

    plugins, capabilities = [], set()
    for path in sorted(glob.glob(os.path.join(ROOT, "plugins/*/plugin.json"))):
        name = os.path.basename(os.path.dirname(path))
        if name == "codetools":
            continue
        capabilities.update(t["capability"]
                            for t in json.load(open(path))["tools"])
        plugins.append({"name": name, "command": "/usr/bin/python3",
                        "args": [os.path.join(ROOT, "plugins", name,
                                              "plugin.py")]})
    script = [
        {"tool": "memory_save", "input": {"text": "接線驗證通過的記憶"}},
        {"tool": "memory_save", "input": {"text": "my secret password"}},
        {"text": "session 完成。"},
    ]
    script_path = os.path.join(DEMO, "script.json")
    json.dump(script, open(script_path, "w"), ensure_ascii=False)
    config = {
        "workspace": WS, "plugins": plugins,
        "grants": [{"capability": c, "tier": "read_only"}
                   for c in sorted(capabilities - {"memory:write"})],
        "session_budget": {"max_steps": 40, "max_tokens": 1000000,
                           "max_cost_usd": 100.0, "max_wall_secs": 300},
        "global_budget": {"max_tokens": 10000000, "max_cost_usd": 1000.0},
        "model": {"provider": "scripted", "script_file": script_path,
                  "price_in_per_mtok": 0, "price_out_per_mtok": 0},
    }
    json.dump(config, open(os.path.join(HOME, "config.json"), "w"),
              ensure_ascii=False, indent=2)

    print("bridge:", ops_bridge.sync(HOME, WS))
    binary = os.path.join(ROOT, "target/debug/agent")
    run = subprocess.run([binary, "--home", HOME, "run", "ops 接線驗證"],
                         capture_output=True, text=True, timeout=120)
    print("session stdout:", run.stdout.strip(), "exit", run.returncode)

    conn = sqlite3.connect(os.path.join(HOME, "sessions.db"))
    results = [p for (p,) in conn.execute(
        "SELECT payload FROM session_log WHERE kind='tool_result'")]
    for result in results:
        print("tool_result:", result[:200])
    assert '"is_error":false' in results[0], "bridged grant did not allow"
    assert '"is_error":true' in results[1], "hook did not deny"
    assert "secret" in results[1]
    conn.close()
    print("permissions + hooks: ENFORCED")

    # Cron: daemon must fire the bridged schedule for this minute.
    json.dump([{"text": "排程 session 執行完成。"}],
              open(script_path, "w"), ensure_ascii=False)
    daemon = subprocess.Popen([binary, "--home", HOME, "daemon"],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True)
    fired = False
    try:
        for _ in range(30):
            time.sleep(1)
            conn = sqlite3.connect(os.path.join(HOME, "audit.db"))
            rows = conn.execute(
                "SELECT decision FROM audit WHERE tool='schedule'").fetchall()
            conn.close()
            if any(r[0] == "fired" for r in rows):
                fired = True
                break
    finally:
        subprocess.run([binary, "--home", HOME, "stop"],
                       capture_output=True, timeout=30)
        try:
            out, _ = daemon.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            daemon.kill()
            out, _ = daemon.communicate()
    print("daemon output tail:", "\n".join(out.splitlines()[-5:]))
    assert fired, "cron schedule did not fire"
    conn = sqlite3.connect(os.path.join(HOME, "sessions.db"))
    finals = [p for (p,) in conn.execute(
        "SELECT payload FROM session_log WHERE kind='final'")]
    conn.close()
    print("finals:", finals)
    assert any("排程 session" in f for f in finals), "cron session not run"
    print("cron: FIRED AND EXECUTED")


if __name__ == "__main__":
    main()
