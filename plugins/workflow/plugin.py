#!/usr/bin/env python3
"""Workflow plugin: deterministic multi-step workflows with run records.

Pluggable capability for the agent core. Stdlib only. Speaks the native
plugin protocol: one JSON object per line on stdin/stdout
(methods: manifest, call). State lives in AGENT_PLUGIN_STATE_DIR
(default agent-state/); the plugin owns its schema.

A workflow definition is JSON steps:
  {"action": "set", "var": "x", "value": ...}
  {"action": "append", "var": "items", "value": ...}
  {"action": "echo", "value": "... $x ..."}
  {"action": "sleep_ms", "ms": 250}
  {"action": "fail", "message": "..."}
"$name" substitutes a variable (exact match keeps its type; embedded in a
string it interpolates). launch runs synchronously; launch_async runs on a
thread. pause/resume/stop/stop_agent set flags the executor checks between
steps (and during sleep), so a background run can be controlled live.
"""
import json
import os
import re
import sqlite3
import sys
import threading
import time


def _schema(props, required=()):
    return {"type": "object", "properties": props, "required": list(required)}


S = {"type": "string"}
I = {"type": "integer"}
STEPS = {"type": "array", "items": {"type": "object"}}

TOOLS = [
    {"name": "workflow_create", "capability": "workflow:write", "scope_args": [],
     "description": "Create a workflow from JSON steps (set/append/echo/sleep_ms/fail).",
     "input_schema": _schema({"name": S, "steps": STEPS, "definition": {}},
                             ["name"])},
    {"name": "workflow_delete", "capability": "workflow:write", "scope_args": [],
     "description": "Delete a workflow definition.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "workflow_launch", "capability": "workflow:run", "scope_args": [],
     "description": "Run a workflow synchronously; returns the finished run.",
     "input_schema": _schema({"id": S, "workflow_id": S, "variables": {}})},
    {"name": "workflow_launch_async", "capability": "workflow:run", "scope_args": [],
     "description": "Start a workflow in the background; returns its run id.",
     "input_schema": _schema({"id": S, "workflow_id": S, "variables": {}})},
    {"name": "workflow_list", "capability": "workflow:read", "scope_args": [],
     "description": "List workflow definitions.",
     "input_schema": _schema({})},
    {"name": "workflow_list_runs", "capability": "workflow:read", "scope_args": [],
     "description": "List runs, optionally for one workflow.",
     "input_schema": _schema({"workflow_id": S, "id": S})},
    {"name": "workflow_pause", "capability": "workflow:run", "scope_args": [],
     "description": "Pause a running background run between steps.",
     "input_schema": _schema({"run_id": S, "id": S})},
    {"name": "workflow_resume", "capability": "workflow:run", "scope_args": [],
     "description": "Resume a paused run.",
     "input_schema": _schema({"run_id": S, "id": S})},
    {"name": "workflow_save_run", "capability": "workflow:write", "scope_args": [],
     "description": "Save a durable snapshot of a run.",
     "input_schema": _schema({"run_id": S, "id": S, "name": S})},
    {"name": "workflow_stop", "capability": "workflow:run", "scope_args": [],
     "description": "Stop a running background run.",
     "input_schema": _schema({"run_id": S, "id": S})},
    {"name": "workflow_stop_agent", "capability": "workflow:run", "scope_args": [],
     "description": "Stop the agent/run with the given run id.",
     "input_schema": _schema({"run_id": S, "agent_id": S, "id": S})},
    {"name": "workflow_update", "capability": "workflow:write", "scope_args": [],
     "description": "Update a workflow's name or steps.",
     "input_schema": _schema({"id": S, "name": S, "steps": STEPS,
                              "definition": {}}, ["id"])},
    {"name": "workflow_view", "capability": "workflow:read", "scope_args": [],
     "description": "View one workflow definition.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "workflow_view_run", "capability": "workflow:read", "scope_args": [],
     "description": "View one run: status, variables, log, snapshot.",
     "input_schema": _schema({"run_id": S, "id": S})},
]

ACTIONS = {"set", "append", "echo", "sleep_ms", "fail"}

DDL = """
CREATE TABLE IF NOT EXISTS workflows(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, definition TEXT NOT NULL,
  created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY, workflow_id INTEGER NOT NULL, status TEXT NOT NULL,
  variables TEXT NOT NULL DEFAULT '{}', log TEXT NOT NULL DEFAULT '[]',
  snapshot TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL);
"""

LOCK = threading.Lock()
FLAGS = {}    # run row id -> {"pause": bool, "stop": bool}
THREADS = {}  # run row id -> Thread


def state_dir():
    path = os.environ.get("AGENT_PLUGIN_STATE_DIR") or "agent-state"
    os.makedirs(path, exist_ok=True)
    return path


def db():
    conn = sqlite3.connect(os.path.join(state_dir(), "workflow.db"))
    conn.row_factory = sqlite3.Row
    conn.executescript(DDL)
    return conn


def _parse_id(value, prefix):
    text = str(value or "")
    if text.startswith(prefix + "-"):
        text = text[len(prefix) + 1:]
    return int(text)


def _steps_from(args):
    steps = args.get("steps")
    if steps is None and isinstance(args.get("definition"), dict):
        steps = args["definition"].get("steps")
    if steps is None and isinstance(args.get("definition"), list):
        steps = args["definition"]
    if not isinstance(steps, list):
        raise ValueError("workflow needs steps: a list of step objects")
    for step in steps:
        if not isinstance(step, dict) or step.get("action") not in ACTIONS:
            raise ValueError("invalid step action: %r" % (step,))
    return steps


def _workflow(conn, raw_id):
    row = conn.execute("SELECT * FROM workflows WHERE id=?",
                       (_parse_id(raw_id, "wf"),)).fetchone()
    if row is None:
        raise ValueError("workflow not found: %s" % raw_id)
    return {"id": "wf-%d" % row["id"], "name": row["name"],
            "steps": json.loads(row["definition"])["steps"],
            "created_at": row["created_at"], "updated_at": row["updated_at"]}


def _run_view(conn, row_id):
    row = conn.execute("SELECT * FROM runs WHERE id=?", (row_id,)).fetchone()
    if row is None:
        raise ValueError("run not found: run-%s" % row_id)
    return {"run_id": "run-%d" % row["id"],
            "workflow_id": "wf-%d" % row["workflow_id"],
            "status": row["status"],
            "variables": json.loads(row["variables"]),
            "log": json.loads(row["log"]),
            "snapshot": json.loads(row["snapshot"]) if row["snapshot"] else None,
            "created_at": row["created_at"], "updated_at": row["updated_at"]}


def _update_run(row_id, status=None, variables=None, log=None):
    with LOCK:
        conn = db()
        try:
            row = conn.execute("SELECT * FROM runs WHERE id=?",
                               (row_id,)).fetchone()
            conn.execute(
                "UPDATE runs SET status=?, variables=?, log=?, updated_at=? "
                "WHERE id=?",
                (status or row["status"],
                 json.dumps(variables) if variables is not None
                 else row["variables"],
                 json.dumps(log) if log is not None else row["log"],
                 time.time(), row_id))
            conn.commit()
        finally:
            conn.close()


def _subst(value, variables):
    if isinstance(value, str):
        match = re.fullmatch(r"\$([A-Za-z_][A-Za-z0-9_]*)", value)
        if match:
            return variables.get(match.group(1))
        return re.sub(r"\$([A-Za-z_][A-Za-z0-9_]*)",
                      lambda m: str(variables.get(m.group(1), "")), value)
    if isinstance(value, dict):
        return {k: _subst(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [_subst(v, variables) for v in value]
    return value


class _Stopped(Exception):
    pass


def _check_flags(row_id, variables, log):
    flags = FLAGS.get(row_id) or {}
    if flags.get("stop"):
        raise _Stopped()
    if flags.get("pause"):
        _update_run(row_id, status="paused", variables=variables, log=log)
        while (FLAGS.get(row_id) or {}).get("pause"):
            if (FLAGS.get(row_id) or {}).get("stop"):
                raise _Stopped()
            time.sleep(0.01)
        _update_run(row_id, status="running", variables=variables, log=log)


def _execute(row_id, steps, variables):
    log = []
    status = "completed"
    try:
        for index, step in enumerate(steps):
            _check_flags(row_id, variables, log)
            action = step["action"]
            if action == "set":
                variables[step["var"]] = _subst(step.get("value"), variables)
                log.append("set %s" % step["var"])
            elif action == "append":
                current = variables.get(step["var"])
                value = _subst(step.get("value"), variables)
                if isinstance(current, list):
                    current.append(value)
                elif current is None:
                    variables[step["var"]] = [value]
                else:
                    variables[step["var"]] = str(current) + str(value)
                log.append("append %s" % step["var"])
            elif action == "echo":
                log.append(str(_subst(
                    step.get("value", step.get("message", "")), variables)))
            elif action == "sleep_ms":
                deadline = time.time() + int(step.get("ms") or 0) / 1000.0
                while time.time() < deadline:
                    _check_flags(row_id, variables, log)
                    time.sleep(min(0.01, max(0, deadline - time.time())))
                log.append("slept %sms" % step.get("ms"))
            elif action == "fail":
                raise RuntimeError(str(_subst(
                    step.get("message", "workflow failed"), variables)))
            _update_run(row_id, status="running",
                        variables=variables, log=log)
    except _Stopped:
        status = "stopped"
        log.append("stopped")
    except Exception as exc:
        status = "failed"
        log.append("error: %s" % exc)
    _update_run(row_id, status=status, variables=variables, log=log)
    return status


def _start(conn, args, background):
    workflow = _workflow(conn, args.get("workflow_id") or args.get("id"))
    variables = dict(args.get("variables") or args.get("input") or {})
    now = time.time()
    cur = conn.execute(
        "INSERT INTO runs(workflow_id,status,variables,created_at,updated_at) "
        "VALUES(?,?,?,?,?)",
        (_parse_id(workflow["id"], "wf"), "running",
         json.dumps(variables), now, now))
    conn.commit()
    row_id = cur.lastrowid
    FLAGS[row_id] = {"pause": False, "stop": False}
    if background:
        thread = threading.Thread(
            target=_execute, args=(row_id, workflow["steps"], variables),
            daemon=True)
        THREADS[row_id] = thread
        thread.start()
        return {"run_id": "run-%d" % row_id, "workflow_id": workflow["id"],
                "status": "running"}
    _execute(row_id, workflow["steps"], variables)
    return _run_view(conn, row_id)


def _control(args, action):
    raw = args.get("run_id") or args.get("agent_id") or args.get("id")
    row_id = _parse_id(raw, "run")
    conn = db()
    try:
        view = _run_view(conn, row_id)  # raises if missing
    finally:
        conn.close()
    flags = FLAGS.setdefault(row_id, {"pause": False, "stop": False})
    if action == "pause":
        flags["pause"] = True
        if view["status"] == "running":
            _update_run(row_id, status="paused")
    elif action == "resume":
        flags["pause"] = False
        if view["status"] == "paused":
            _update_run(row_id, status="running")
    elif action in ("stop", "stop_agent"):
        flags["stop"] = True
        flags["pause"] = False
        thread = THREADS.get(row_id)
        if thread is not None and thread.is_alive():
            thread.join(timeout=5)
        conn = db()
        try:
            view = _run_view(conn, row_id)
            if view["status"] in ("running", "paused"):
                _update_run(row_id, status="stopped")
        finally:
            conn.close()
    conn = db()
    try:
        return _run_view(conn, row_id)
    finally:
        conn.close()


def call(tool, args):
    conn = db()
    try:
        now = time.time()
        if tool == "workflow_create":
            steps = _steps_from(args)
            cur = conn.execute(
                "INSERT INTO workflows(name,definition,created_at,updated_at) "
                "VALUES(?,?,?,?)",
                (str(args["name"]), json.dumps({"steps": steps}), now, now))
            conn.commit()
            return _workflow(conn, cur.lastrowid)
        if tool == "workflow_list":
            return {"workflows": [
                _workflow(conn, r["id"]) for r in conn.execute(
                    "SELECT id FROM workflows ORDER BY id")]}
        if tool == "workflow_view":
            return _workflow(conn, args["id"])
        if tool == "workflow_update":
            current = _workflow(conn, args["id"])
            steps = (_steps_from(args)
                     if ("steps" in args or "definition" in args)
                     else current["steps"])
            conn.execute(
                "UPDATE workflows SET name=?, definition=?, updated_at=? "
                "WHERE id=?",
                (str(args.get("name", current["name"])),
                 json.dumps({"steps": steps}), now,
                 _parse_id(args["id"], "wf")))
            conn.commit()
            return _workflow(conn, args["id"])
        if tool == "workflow_delete":
            workflow = _workflow(conn, args["id"])
            conn.execute("DELETE FROM workflows WHERE id=?",
                         (_parse_id(args["id"], "wf"),))
            conn.commit()
            return {"deleted": workflow["id"]}
        if tool == "workflow_launch":
            return _start(conn, args, background=False)
        if tool == "workflow_launch_async":
            return _start(conn, args, background=True)
        if tool == "workflow_list_runs":
            sql = "SELECT id FROM runs"
            params = []
            wf = args.get("workflow_id") or args.get("id")
            if wf:
                sql += " WHERE workflow_id=?"
                params.append(_parse_id(wf, "wf"))
            return {"runs": [_run_view(conn, r["id"]) for r in conn.execute(
                sql + " ORDER BY id", params)]}
        if tool == "workflow_view_run":
            raw = args.get("run_id") or args.get("id")
            return _run_view(conn, _parse_id(raw, "run"))
        if tool == "workflow_save_run":
            raw = args.get("run_id") or args.get("id")
            row_id = _parse_id(raw, "run")
            view = _run_view(conn, row_id)
            snapshot = {"name": args.get("name"), "saved_at": now,
                        "status": view["status"],
                        "variables": view["variables"], "log": view["log"]}
            conn.execute("UPDATE runs SET snapshot=?, updated_at=? WHERE id=?",
                         (json.dumps(snapshot), now, row_id))
            conn.commit()
            return {"run_id": view["run_id"], "saved": True,
                    "snapshot": snapshot}
        if tool == "workflow_pause":
            return _control(args, "pause")
        if tool == "workflow_resume":
            return _control(args, "resume")
        if tool == "workflow_stop":
            return _control(args, "stop")
        if tool == "workflow_stop_agent":
            result = _control(args, "stop_agent")
            result["stopped_agent"] = result["run_id"]
            return result
        return None  # unknown tool
    finally:
        conn.close()


def main():
    for line in sys.stdin:
        try:
            req = json.loads(line)
        except Exception:
            continue  # never exit on bad input
        method, rid = req.get("method"), req.get("id")
        if method == "manifest":
            out = {"id": rid, "result": {"tools": TOOLS}}
        elif method == "call":
            params = req.get("params") or {}
            try:
                result = call(params.get("tool"), params.get("args") or {})
                if result is None:
                    content, is_error = (
                        "unknown tool: %s" % params.get("tool"), True)
                else:
                    content, is_error = json.dumps(result, ensure_ascii=False), False
            except Exception as exc:  # tool errors are data, not crashes
                content, is_error = "error: %s" % exc, True
            out = {"id": rid,
                   "result": {"content": content, "is_error": is_error}}
        else:
            out = {"id": rid, "error": "unknown method"}
        print(json.dumps(out), flush=True)


if __name__ == "__main__":
    main()
