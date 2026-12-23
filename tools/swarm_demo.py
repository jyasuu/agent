#!/usr/bin/env python3
"""Swarm demo: parent spawns 3 background children (wait=false) with
different fs:read scopes, then join_agent collects them. Scripted provider,
no live model. The scripted queue is shared by parent and children, so after
the multi-spawn first response the queue repeats [join_agent, text]: a child
that draws join_agent is denied (children never hold agent:spawn) and then
finishes on text; the parent either joins or is nudged to join. It converges
regardless of interleaving.

Usage: python3 tools/swarm_demo.py   (builds target/debug/agent if missing)
State in swarm-demo/{home,ws} (gitignored-style demo dir).
"""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "swarm-demo")
HOME = os.path.join(DEMO, "home")
WS = os.path.join(DEMO, "ws")
SCOPES = ["a", "b", "c"]


def main():
    # Fresh state each run: sessions/audit DBs otherwise accumulate and the
    # counts below stop describing this run.
    shutil.rmtree(DEMO, ignore_errors=True)
    for s in SCOPES:
        os.makedirs(os.path.join(WS, s), exist_ok=True)
        with open(os.path.join(WS, s, "note.txt"), "w") as f:
            f.write(f"SWARM-{s} marker\n")
    os.makedirs(HOME, exist_ok=True)

    spawns = [{
        "type": "tool_use", "id": f"spawn-{s}", "name": "spawn_agent",
        "input": {"task": f"SCAN-{s} read your scope and report",
                  "template": "reader", "wait": False,
                  "grants": [{"capability": "fs:read", "scope": s}]},
    } for s in SCOPES]
    # Generous queue + budgets: draw order is nondeterministic, and a child
    # that keeps drawing join_agent (denied each time) must not hit its
    # step budget and end "suspended" before it draws a text. Observed
    # flake with 12 pairs / max_steps 6: 1 of 8 runs, one child suspended
    # while the parent still completed.
    script = [{"content": spawns}]
    for i in range(60):
        script.append({"tool": "join_agent", "id": f"join-{i}",
                       "input": {"handles": []}})
        script.append({"text": "child report: scope scanned, marker found"})
    script_path = os.path.join(DEMO, "script.json")
    json.dump(script, open(script_path, "w"), ensure_ascii=False, indent=2)

    config = {
        "workspace": WS,
        "plugins": [{
            "name": "codetools", "command": "/usr/bin/python3",
            "args": [os.path.join(ROOT, "plugins/codetools/plugin.py")],
            "call_timeout_secs": 30}],
        "grants": [
            {"capability": "agent:spawn", "tier": "reversible"},
            {"capability": "fs:read", "tier": "read_only"}],
        "agents": {"reader": {
            "description": "reads only, never changes anything",
            "system_prompt": "You are a careful reader. Report briefly.",
            "grants": [{"capability": "fs:read"}],
            "tools": ["code_read", "code_grep", "code_tree"],
            "budget": {"max_steps": 70}}},
        "subagents": {"max_parallel": 3, "max_depth": 1},
        "session_budget": {"max_steps": 100, "max_tokens": 1000000,
                           "max_cost_usd": 100.0, "max_wall_secs": 300},
        "global_budget": {"max_tokens": 10000000, "max_cost_usd": 1000.0},
        "model": {"provider": "scripted", "script_file": script_path,
                  "price_in_per_mtok": 0, "price_out_per_mtok": 0},
    }
    json.dump(config, open(os.path.join(HOME, "config.json"), "w"),
              ensure_ascii=False, indent=2)

    binary = os.path.join(ROOT, "target/debug/agent")
    if not os.path.exists(binary):
        # Clean checkout (e.g. patch applied to a fresh clone) has no
        # target/ yet; build instead of dying with FileNotFoundError.
        print("target/debug/agent missing, running cargo build ...")
        cargo = shutil.which("cargo") or os.path.expanduser(
            "~/.cargo/bin/cargo")
        if not os.path.exists(cargo):
            sys.exit("target/debug/agent missing and cargo not found; "
                     "run `cargo build` first")
        build = subprocess.run([cargo, "build"], cwd=ROOT, timeout=900)
        if build.returncode != 0 or not os.path.exists(binary):
            sys.exit("cargo build failed; cannot run swarm demo")
    t0 = time.time()
    run = subprocess.run(
        [binary, "--home", HOME, "run",
         "ROOT swarm demo: spawn 3 readers in parallel and join them"],
        capture_output=True, text=True, timeout=180)
    print("--- agent stdout ---\n" + run.stdout)
    print("--- agent stderr ---\n" + run.stderr)
    print("exit code:", run.returncode, "wall secs: %.1f" % (time.time() - t0))
    if run.returncode != 0:
        sys.exit(run.returncode)

    conn = sqlite3.connect(os.path.join(HOME, "sessions.db"))
    sessions = conn.execute(
        "SELECT id, parent_id, status FROM sessions ORDER BY id").fetchall()
    conn.close()
    for row in sessions:
        print(" session id=%s parent=%s status=%s" % row)
    conn = sqlite3.connect(os.path.join(HOME, "audit.db"))
    audit = {(tool, decision): count for tool, decision, count in conn.execute(
        "SELECT tool, decision, COUNT(*) FROM audit "
        "GROUP BY tool, decision ORDER BY tool")}
    conn.close()
    for (tool, decision), count in sorted(audit.items()):
        print(" audit tool=%s decision=%s count=%s" % (tool, decision, count))

    parents = [s for s in sessions if s[1] is None]
    children = [s for s in sessions if s[1] is not None]
    assert len(parents) == 1 and parents[0][2] == "completed", sessions
    assert len(children) == 3, sessions
    assert all(c[1] == parents[0][0] and c[2] == "completed"
               for c in children), sessions
    assert audit.get(("spawn_agent", "executed")) == 3, audit
    assert audit.get(("join_agent", "executed"), 0) >= 1, audit
    # Children never hold agent:spawn, so any join_agent a child draws
    # from the shared script queue must be denied, never executed by one.
    assert audit.get(("join_agent", "denied"), 0) >= 1, audit
    print("SWARM DEMO PASS: 1 parent + 3 children completed, "
          "spawn_agent executed x3, join_agent executed, "
          "child join_agent denied")


if __name__ == "__main__":
    main()
