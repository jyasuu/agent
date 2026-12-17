#!/usr/bin/env python3
"""Core wiring demo: the Rust binary loads all 11 pluggable plugins and
runs a real session (gate, audit log, session log, budgets) driven by the
scripted provider. No live model needed.

Usage: python3 tools/core_session_demo.py
Creates core-demo/{home,ws} with config + script, runs `agent run`, then
prints the session/audit evidence from the core's own stores.
"""
import glob
import json
import os
import sqlite3
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "core-demo")
HOME = os.path.join(DEMO, "home")
WS = os.path.join(DEMO, "ws")

SCRIPT = [
    {"tool": "memory_context", "input": {"limit": 5}},
    {"tool": "memory_save", "input": {
        "text": "yen 要求新增能力必須可插拔，不寫死進核心",
        "tags": "architecture plugin", "source": "user_statement",
        "session_id": "core-demo"}},
    {"tool": "memory_search", "input": {
        "queries": ["底座選擇與外掛原則"], "limit": 3}},
    {"tool": "goal_create", "input": {"title": "核心接線驗證"}},
    {"tool": "cron_add", "input": {
        "name": "demo-reminder", "schedule": "0 9 * * 1",
        "task": "提醒確認接線狀態"}},
    {"tool": "process_start", "input": {
        "command": ["python3", "-c", "print('core session ok')"]}},
    {"text": "核心 session 完成：記憶、目標、排程、子程序都經核心 gate 執行。"},
]


def main():
    os.makedirs(HOME, exist_ok=True)
    os.makedirs(WS, exist_ok=True)
    plugins, capabilities = [], set()
    for manifest_path in sorted(glob.glob(
            os.path.join(ROOT, "plugins/*/plugin.json"))):
        name = os.path.basename(os.path.dirname(manifest_path))
        if name == "codetools":
            continue
        manifest = json.load(open(manifest_path))
        capabilities.update(t["capability"] for t in manifest["tools"])
        plugins.append({
            "name": name, "command": "/usr/bin/python3",
            "args": [os.path.join(ROOT, "plugins", name, "plugin.py")],
            "call_timeout_secs": 30})
    script_path = os.path.join(DEMO, "script.json")
    json.dump(SCRIPT, open(script_path, "w"), ensure_ascii=False, indent=2)
    config = {
        "workspace": WS,
        "plugins": plugins,
        "grants": [{"capability": c, "tier": "read_only"}
                   for c in sorted(capabilities)],
        "session_budget": {"max_steps": 40, "max_tokens": 1000000,
                           "max_cost_usd": 100.0, "max_wall_secs": 300},
        "global_budget": {"max_tokens": 10000000, "max_cost_usd": 1000.0},
        "model": {"provider": "scripted", "script_file": script_path,
                  "price_in_per_mtok": 0, "price_out_per_mtok": 0},
    }
    json.dump(config, open(os.path.join(HOME, "config.json"), "w"),
              ensure_ascii=False, indent=2)
    print("plugins registered: %d, capabilities granted: %d"
          % (len(plugins), len(capabilities)))

    binary = os.path.join(ROOT, "target/debug/agent")
    run = subprocess.run(
        [binary, "--home", HOME, "run", "驗證核心接線：記憶、目標、排程、子程序"],
        capture_output=True, text=True, timeout=120)
    print("--- agent stdout ---\n" + run.stdout)
    print("--- agent stderr ---\n" + run.stderr)
    print("exit code:", run.returncode)
    if run.returncode != 0:
        sys.exit(run.returncode)

    for db_name in ("sessions.db", "audit.db"):
        path = os.path.join(HOME, db_name)
        if not os.path.exists(path):
            print(db_name, "missing")
            continue
        conn = sqlite3.connect(path)
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        print("--- %s tables: %s" % (db_name, ", ".join(tables)))
        for table in tables:
            count = conn.execute(
                "SELECT COUNT(*) FROM \"%s\"" % table).fetchone()[0]
            print("  %s: %d rows" % (table, count))
        conn.close()


if __name__ == "__main__":
    main()
