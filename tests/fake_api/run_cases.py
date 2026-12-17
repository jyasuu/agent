#!/usr/bin/env python3
"""Fake-API verification harness.

No live model or external API: cases.json scripts the model's tool calls
(fixed input) and asserts each tool result (fixed expected output), the same
shape as the core's scripted provider + eval suite. A fresh temp DB per run.
Prints per-case results and tool coverage; exits non-zero on any failure.
"""
import json
import os
import subprocess
import sys
import sqlite3
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))


def dig(obj, path):
    for part in path.split("."):
        obj = obj[int(part)] if part.isdigit() else obj[part]
    return obj


def subst(value, variables):
    if isinstance(value, str) and value.startswith("$"):
        return variables[value[1:]]
    if isinstance(value, dict):
        return {k: subst(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [subst(v, variables) for v in value]
    return value


def run_suite(suite):
    tmp = tempfile.mkdtemp()
    env = dict(os.environ, AGENT_STATE_DB=os.path.join(tmp, "state.db"),
               AGENT_PLUGIN_STATE_DIR=tmp)
    setup = (suite.get("setup") or {}).get("sqlite")
    if setup:
        conn = sqlite3.connect(env[setup.get("db_env", "AGENT_STATE_DB")])
        for statement in setup["statements"]:
            conn.execute(statement)
        conn.commit()
        conn.close()
    proc = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, suite["plugin"])],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
    seq = [0]
    exercised = set()
    failures = []

    def rpc(method, params=None):
        seq[0] += 1
        proc.stdin.write(json.dumps(
            {"id": seq[0], "method": method, "params": params}) + "\n")
        proc.stdin.flush()
        return json.loads(proc.stdout.readline())

    manifest = rpc("manifest")["result"]["tools"]
    all_tools = {t["name"] for t in manifest}

    for case in suite["cases"]:
        variables = {}
        case_failures = []
        for index, step in enumerate(case["steps"]):
            tool = step["call"]["tool"]
            exercised.add(tool)
            args = subst(step["call"].get("args") or {}, variables)
            result = rpc("call", {"tool": tool, "args": args})["result"]
            expect = step.get("expect") or {}
            label = "%s step %d (%s)" % (case["id"], index + 1, tool)
            if result["is_error"] != expect.get("is_error", False):
                case_failures.append(
                    "%s: is_error=%s, content=%s"
                    % (label, result["is_error"], result["content"]))
                continue
            not_contains = expect.get("not_contains") or []
            if isinstance(not_contains, str):
                not_contains = [not_contains]
            for needle in not_contains:
                if needle in result["content"]:
                    case_failures.append("%s: %r unexpectedly in %r"
                                         % (label, needle, result["content"]))
            if "contains" in expect and expect["contains"] not in result["content"]:
                case_failures.append("%s: %r not in %r"
                                     % (label, expect["contains"],
                                        result["content"]))
            parsed = None
            if "json" in expect or step.get("save"):
                try:
                    parsed = json.loads(result["content"])
                except Exception:
                    case_failures.append("%s: content not JSON: %r"
                                         % (label, result["content"]))
                    continue
            for key, want in (expect.get("json") or {}).items():
                want = subst(want, variables)
                try:
                    got = dig(parsed, key)
                except Exception:
                    got = None
                if got != want:
                    case_failures.append("%s: %s=%r, want %r"
                                         % (label, key, got, want))
            for var, path in (step.get("save") or {}).items():
                variables[var] = dig(parsed, path)
        status = "FAIL" if case_failures else "PASS"
        print("%s %s (%d steps)" % (status, case["id"], len(case["steps"])))
        failures.extend(case_failures)

    proc.stdin.close()
    proc.wait(timeout=5)
    covered = exercised & all_tools
    print("tool coverage [%s]: %d/%d (%.0f%%)"
          % (suite["plugin"], len(covered), len(all_tools),
             100.0 * len(covered) / len(all_tools)))
    missing = sorted(all_tools - exercised)
    if missing:
        print("not exercised:", ", ".join(missing))
    return failures


def main():
    import glob as glob_module
    failures = []
    for path in sorted(glob_module.glob(
            os.path.join(ROOT, "tests/fake_api/cases*.json"))):
        with open(path) as f:
            failures.extend(run_suite(json.load(f)))
    for failure in failures:
        print("FAILURE:", failure)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
