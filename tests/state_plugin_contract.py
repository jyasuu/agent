#!/usr/bin/env python3
"""Contract + behavior tests for plugins/state, run without the Rust core.

Mirrors the upgrade pipeline contract checks: manifest matches plugin.json,
unknown tool is an error not a crash, malformed input does not kill it,
empty arguments get an answer, exits when stdin closes.
"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    tmp = tempfile.mkdtemp()
    env = dict(os.environ, AGENT_STATE_DB=os.path.join(tmp, "state.db"))
    proc = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "plugins/state/plugin.py")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
    seq = [0]

    def send(raw):
        proc.stdin.write(raw + "\n")
        proc.stdin.flush()

    def rpc(method, params=None):
        seq[0] += 1
        send(json.dumps({"id": seq[0], "method": method, "params": params}))
        return json.loads(proc.stdout.readline())

    def call(tool, args=None):
        resp = rpc("call", {"tool": tool, "args": args or {}})
        result = resp["result"]
        return result["is_error"], result["content"]

    # manifest matches plugin.json
    manifest = rpc("manifest")["result"]["tools"]
    with open(os.path.join(ROOT, "plugins/state/plugin.json")) as f:
        declared = json.load(f)["tools"]
    assert manifest == declared, "manifest drift vs plugin.json"
    assert len(manifest) == 31

    # malformed input does not kill it
    send("this is not json")
    err, content = call("todo_list")
    assert not err and json.loads(content) == {"todos": []}

    # unknown tool is an error, not a crash; empty args get an answer
    err, content = call("nope_tool")
    assert err and "unknown tool" in content
    err, _ = call("memory_search", {})
    assert err  # missing query -> tool error, process still alive

    # memory loop: save -> search -> get -> forget
    err, content = call("memory_save", {"text": "yen drinks bubble tea",
                                        "tags": "preference"})
    mem_id = json.loads(content)["id"]
    err, content = call("memory_search", {"query": "bubble tea"})
    assert [r["id"] for r in json.loads(content)["results"]] == [mem_id]
    err, content = call("memory_get", {"id": mem_id})
    assert json.loads(content)["text"] == "yen drinks bubble tea"
    err, content = call("memory_forget", {"id": mem_id})
    assert json.loads(content)["deleted"] == 1
    err, content = call("memory_search", {"query": "bubble"})
    assert json.loads(content)["results"] == []

    # todo write/list
    call("todo_write", {"todos": [{"text": "a", "status": "in_progress"},
                                  {"text": "b", "status": "pending"}]})
    err, content = call("todo_list")
    assert [t["text"] for t in json.loads(content)["todos"]] == ["a", "b"]

    # tracking + goal lifecycle
    for kind in ("tracking", "goal"):
        err, content = call(kind + "_create", {"title": kind + " one"})
        item_id = json.loads(content)["id"]
        call(kind + "_create_entry", {"id": item_id, "text": "progress"})
        err, content = call(kind + "_set_status",
                            {"id": item_id, "status": "completed",
                             "reason": "done"})
        item = json.loads(content)
        assert item["status"] == "completed" and len(item["entries"]) == 2
        err, content = call(kind + "_list", {"status": "active"})
        assert json.loads(content)["items"] == []

    # exits when stdin closes
    proc.stdin.close()
    assert proc.wait(timeout=5) == 0
    print("state plugin contract tests: OK (31 tools)")


if __name__ == "__main__":
    main()
