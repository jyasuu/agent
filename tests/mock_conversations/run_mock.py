#!/usr/bin/env python3
"""Mock-conversation verification.

A scripted mock model plays multi-turn conversations against ALL plugins
at once (tool routing by manifest, shared state dir), the way a real
session would: user turn -> model tool calls -> tool results fed back ->
model reply. Each turn asserts the tools used, tool results, and the
reply text. No live model or API needed.
"""
import glob
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))


def dig(obj, path):
    for part in path.split("."):
        obj = obj[int(part)] if part.isdigit() else obj[part]
    return obj


def subst(value, variables):
    if isinstance(value, str):
        if value.startswith("$") and value[1:] in variables:
            return variables[value[1:]]
        for key, val in variables.items():
            value = value.replace("$" + key, str(val))
        return value
    if isinstance(value, dict):
        return {k: subst(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [subst(v, variables) for v in value]
    return value


class PluginHost:
    """Routes tool calls to plugin processes by manifest, like the core."""

    def __init__(self):
        self.tmp = tempfile.mkdtemp()
        env = dict(os.environ,
                   AGENT_STATE_DB=os.path.join(self.tmp, "state.db"),
                   AGENT_PLUGIN_STATE_DIR=self.tmp)
        self.procs = {}
        self.routes = {}
        self.seq = 0
        for path in sorted(glob.glob(os.path.join(ROOT, "plugins/*/plugin.py"))):
            name = os.path.basename(os.path.dirname(path))
            if name == "codetools":
                continue
            proc = subprocess.Popen(
                [sys.executable, path], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, text=True, env=env)
            self.procs[name] = proc
            for tool in self._rpc(proc, "manifest")["result"]["tools"]:
                self.routes[tool["name"]] = name

    def _rpc(self, proc, method, params=None):
        self.seq += 1
        proc.stdin.write(json.dumps(
            {"id": self.seq, "method": method, "params": params}) + "\n")
        proc.stdin.flush()
        return json.loads(proc.stdout.readline())

    def call(self, tool, args):
        plugin = self.routes.get(tool)
        if plugin is None:
            return True, "unknown tool: %s" % tool, None
        result = self._rpc(self.procs[plugin], "call",
                           {"tool": tool, "args": args})["result"]
        return result["is_error"], result["content"], plugin

    def close(self):
        for proc in self.procs.values():
            proc.stdin.close()
            proc.wait(timeout=5)


def main():
    with open(os.path.join(ROOT, "tests/mock_conversations/cases.json")) as f:
        suite = json.load(f)
    host = PluginHost()
    failures = []
    exercised = set()
    plugins_touched = set()
    try:
        for conversation in suite["conversations"]:
            variables = {}
            conv_failures = []
            print("\n=== %s ===" % conversation["id"])
            for turn in conversation["turns"]:
                print("user: %s" % turn["user"])
                tools_used = []
                for call in turn["model"].get("tool_calls", []):
                    tool = call["tool"]
                    tools_used.append(tool)
                    exercised.add(tool)
                    args = subst(call.get("args") or {}, variables)
                    is_error, content, plugin = host.call(tool, args)
                    if plugin:
                        plugins_touched.add(plugin)
                    print("  -> %s(%s) [%s] %s"
                          % (tool, json.dumps(args, ensure_ascii=False),
                             plugin, content[:160]))
                    expect = call.get("expect") or {}
                    if is_error != expect.get("is_error", False):
                        conv_failures.append(
                            "%s: %s is_error=%s content=%s"
                            % (conversation["id"], tool, is_error, content))
                    if "contains" in expect and expect["contains"] not in content:
                        conv_failures.append(
                            "%s: %s result missing %r"
                            % (conversation["id"], tool, expect["contains"]))
                    for needle in expect.get("not_contains") or []:
                        if needle in content:
                            conv_failures.append(
                                "%s: %s leaked %r"
                                % (conversation["id"], tool, needle))
                    if call.get("save"):
                        parsed = json.loads(content)
                        for var, path in call["save"].items():
                            variables[var] = dig(parsed, path)
                if turn.get("expect_tools") is not None and \
                        tools_used != turn["expect_tools"]:
                    conv_failures.append(
                        "%s: tools %s != expected %s"
                        % (conversation["id"], tools_used,
                           turn["expect_tools"]))
                reply = subst(turn["model"].get("reply", ""), variables)
                print("agent: %s" % reply)
                for needle in turn.get("expect_reply_contains") or []:
                    if needle not in reply:
                        conv_failures.append(
                            "%s: reply missing %r"
                            % (conversation["id"], needle))
            print("%s %s" % ("FAIL" if conv_failures else "PASS",
                              conversation["id"]))
            failures.extend(conv_failures)
    finally:
        host.close()
    print("\nconversations: %d, tools exercised: %d, plugins touched: %s"
          % (len(suite["conversations"]), len(exercised),
             ", ".join(sorted(plugins_touched))))
    for failure in failures:
        print("FAILURE:", failure)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
