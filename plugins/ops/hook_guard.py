#!/usr/bin/env python3
"""Core hook program enforcing ops-plugin hooks on the real execution path.

Registered in core config as a `tool.before` hook. Reads the ops plugin
state file (env OPS_STATE, default agent-state/ops.json) on every call,
so hooks added with hooks_add take effect without a restart. Speaks the
core hook protocol: {"id", "hook", "input"} -> {"id", "result": {...}}.
Only tightens: a matching enabled deny hook denies; anything else allows.
"""
import json
import os
import sys


def verdict(state, payload):
    for hook in (state.get("hooks") or {}).values():
        if not hook.get("enabled", True):
            continue
        if hook.get("event") not in (None, "", "tool.before"):
            continue
        match = hook.get("match") or {}
        if match.get("tool") and payload.get("tool") != match["tool"]:
            continue
        if match.get("contains") and \
                match["contains"] not in json.dumps(payload, ensure_ascii=False):
            continue
        if hook.get("action") == "deny":
            return {"action": "deny",
                    "reason": hook.get("reason") or
                    "denied by ops hook %s" % hook.get("id", "")}
    return {"action": "allow"}


def main():
    path = os.environ.get("OPS_STATE") or os.path.join("agent-state", "ops.json")
    for line in sys.stdin:
        try:
            req = json.loads(line)
        except Exception:
            continue
        if req.get("hook") != "tool.before":
            continue  # event stream: no reply
        try:
            with open(path) as f:
                state = json.load(f)
        except Exception:
            state = {}
        result = verdict(state, req.get("input") or {})
        print(json.dumps({"id": req.get("id"), "result": result}), flush=True)


if __name__ == "__main__":
    main()
