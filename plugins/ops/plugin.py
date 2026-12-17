#!/usr/bin/env python3
"""Ops plugin: cron, hooks, permissions, tool_search as pluggable tools.

Turns the base's config-level scheduler/hooks/gate/deferred-loading into
tool-for-tool equivalents. Stdlib only, native plugin protocol (manifest /
call, one JSON object per line). State: $AGENT_PLUGIN_STATE_DIR/ops.json
(default agent-state/). Cron/hooks/permissions state is bridged into the core by tools/ops_bridge.py (cron fires via daemon schedules, hooks enforce via plugins/ops/hook_guard.py, approved grants sync into config grants); cron_run and hooks_dry_run remain local simulations
(no live API); every run/verdict/decision is recorded for audit.
"""
import datetime
import glob
import json
import os
import sys
import time


def _schema(props, required=()):
    return {"type": "object", "properties": props, "required": list(required)}


S = {"type": "string"}
B = {"type": "boolean"}
O = {"type": "object"}
A = {"type": "array"}

TOOLS = [
    {"name": "cron_add", "capability": "cron:write", "scope_args": [],
     "description": "Add a scheduled job. schedule is a 5-field cron expression (UTC). Returns the job with next_run_at.",
     "input_schema": _schema({"name": S, "schedule": S, "task": S, "enabled": B}, ["schedule", "task"])},
    {"name": "cron_list", "capability": "cron:read", "scope_args": [],
     "description": "List scheduled jobs.",
     "input_schema": _schema({})},
    {"name": "cron_view", "capability": "cron:read", "scope_args": [],
     "description": "View one scheduled job by id.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "cron_update", "capability": "cron:write", "scope_args": [],
     "description": "Update a job's name, schedule, task or enabled flag.",
     "input_schema": _schema({"id": S, "name": S, "schedule": S, "task": S, "enabled": B}, ["id"])},
    {"name": "cron_remove", "capability": "cron:write", "scope_args": [],
     "description": "Remove a scheduled job.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "cron_run", "capability": "cron:write", "scope_args": [],
     "description": "Trigger a job now (simulated) and record the run.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "cron_runs", "capability": "cron:read", "scope_args": [],
     "description": "List recorded runs, optionally for one job id.",
     "input_schema": _schema({"id": S})},
    {"name": "cron_status", "capability": "cron:read", "scope_args": [],
     "description": "Status of one job (next/last run) or a summary of all jobs.",
     "input_schema": _schema({"id": S})},
    {"name": "cron_stop", "capability": "cron:write", "scope_args": [],
     "description": "Stop (disable) a scheduled job without removing it.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "hooks_add", "capability": "hooks:write", "scope_args": [],
     "description": "Add a hook: event (tool.before/tool.after/event), optional match {tool, contains}, action allow|deny, reason.",
     "input_schema": _schema({"name": S, "event": S, "match": O, "action": S, "reason": S, "enabled": B}, ["event"])},
    {"name": "hooks_list", "capability": "hooks:read", "scope_args": [],
     "description": "List hooks.",
     "input_schema": _schema({})},
    {"name": "hooks_view", "capability": "hooks:read", "scope_args": [],
     "description": "View one hook by id.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "hooks_update", "capability": "hooks:write", "scope_args": [],
     "description": "Update a hook's name, event, match, action, reason or enabled flag.",
     "input_schema": _schema({"id": S, "name": S, "event": S, "match": O, "action": S, "reason": S, "enabled": B}, ["id"])},
    {"name": "hooks_remove", "capability": "hooks:write", "scope_args": [],
     "description": "Remove a hook.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "hooks_enable", "capability": "hooks:write", "scope_args": [],
     "description": "Enable a hook.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "hooks_disable", "capability": "hooks:write", "scope_args": [],
     "description": "Disable a hook.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "hooks_dry_run", "capability": "hooks:read", "scope_args": [],
     "description": "Simulate a hook verdict for a fixed input without enforcing it; recorded as a dry-run log.",
     "input_schema": _schema({"id": S, "input": O}, ["id"])},
    {"name": "hooks_run", "capability": "hooks:write", "scope_args": [],
     "description": "Run a hook against a fixed input, return the verdict and record it in the logs.",
     "input_schema": _schema({"id": S, "input": O}, ["id"])},
    {"name": "hooks_logs", "capability": "hooks:read", "scope_args": [],
     "description": "List hook verdict logs, optionally for one hook id.",
     "input_schema": _schema({"id": S})},
    {"name": "permissions_list_active", "capability": "permissions:read", "scope_args": [],
     "description": "List active permission grants.",
     "input_schema": _schema({})},
    {"name": "permissions_list_pending", "capability": "permissions:read", "scope_args": [],
     "description": "List pending preapproval requests.",
     "input_schema": _schema({})},
    {"name": "permissions_history", "capability": "permissions:read", "scope_args": [],
     "description": "List permission decision history.",
     "input_schema": _schema({})},
    {"name": "permissions_preapprove", "capability": "permissions:write", "scope_args": [],
     "description": "Create a preapproval request (connector/tool/capability, scope). With decision=approved|denied it transitions immediately; with id+decision it decides an existing pending request. Approved requests become active grants.",
     "input_schema": _schema({"id": S, "connector": S, "tool": S, "capability": S, "scope": S, "decision": S})},
    {"name": "tool_search_load_tool_namespace", "capability": "tools:read", "scope_args": [],
     "description": "Deferred-load a tool namespace: scans plugins/*/plugin.json and returns that namespace's tool definitions.",
     "input_schema": _schema({"namespace": S, "paths": A})},
]

EMPTY = {"counters": {}, "cron_jobs": {}, "cron_runs": [], "hooks": {},
         "hook_logs": [], "grants": [], "pending": {}, "history": []}


def state_path():
    directory = os.environ.get("AGENT_PLUGIN_STATE_DIR") or "agent-state"
    os.makedirs(directory, exist_ok=True)
    return os.path.join(directory, "ops.json")


def load():
    path = state_path()
    if os.path.exists(path):
        with open(path) as f:
            data = json.load(f)
        for key, value in EMPTY.items():
            data.setdefault(key, value)
        return data
    return json.loads(json.dumps(EMPTY))


def save(data):
    path = state_path()
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


def next_id(data, prefix):
    data["counters"][prefix] = data["counters"].get(prefix, 0) + 1
    return "%s-%d" % (prefix, data["counters"][prefix])


# --- cron expressions -------------------------------------------------------
BOUNDS = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]


def parse_field(field, lo, hi):
    values = set()
    for part in field.split(","):
        step = 1
        if "/" in part:
            part, step_text = part.split("/", 1)
            step = int(step_text)
            if step < 1:
                raise ValueError("bad cron step: %s" % field)
        if part == "*":
            start, end = lo, hi
        elif "-" in part:
            start_text, end_text = part.split("-", 1)
            start, end = int(start_text), int(end_text)
        else:
            start = end = int(part)
        if start < lo or end > hi or start > end:
            raise ValueError("cron value out of range: %s" % field)
        values.update(range(start, end + 1, step))
    return values


def parse_cron(expression):
    fields = str(expression).split()
    if len(fields) != 5:
        raise ValueError("cron expression needs 5 fields: %r" % expression)
    return [parse_field(f, lo, hi) for f, (lo, hi) in zip(fields, BOUNDS)]


def next_run(expression, after=None):
    minutes, hours, doms, months, dows = parse_cron(expression)
    fields = str(expression).split()
    moment = (after or datetime.datetime.now(datetime.timezone.utc)
              ).replace(second=0, microsecond=0) + datetime.timedelta(minutes=1)
    for _ in range(366 * 24 * 60):
        dow = (moment.weekday() + 1) % 7  # cron: Sunday=0
        dom_ok = moment.day in doms
        dow_ok = dow in dows or (dow == 0 and 7 in dows)
        if fields[2] != "*" and fields[4] != "*":
            day_ok = dom_ok or dow_ok
        else:
            day_ok = dom_ok and dow_ok
        if (moment.minute in minutes and moment.hour in hours
                and moment.month in months and day_ok):
            return moment.isoformat()
        moment += datetime.timedelta(minutes=1)
    raise ValueError("no run within a year for %r" % expression)


def job_view(job):
    out = dict(job)
    out["next_run_at"] = next_run(job["schedule"]) if job["enabled"] else None
    return out


def get_job(data, job_id):
    job = data["cron_jobs"].get(str(job_id))
    if job is None:
        raise ValueError("cron job not found: %s" % job_id)
    return job


def get_hook(data, hook_id):
    hook = data["hooks"].get(str(hook_id))
    if hook is None:
        raise ValueError("hook not found: %s" % hook_id)
    return hook


def hook_verdict(hook, payload):
    if not hook["enabled"]:
        return "skipped", "hook disabled"
    payload = payload or {}
    if payload.get("event") and payload["event"] != hook["event"]:
        return "allow", "event does not match"
    match = hook.get("match") or {}
    if match.get("tool") and payload.get("tool") != match["tool"]:
        return "allow", "tool does not match"
    if match.get("contains") and match["contains"] not in json.dumps(payload):
        return "allow", "input does not contain %r" % match["contains"]
    return hook.get("action", "allow"), hook.get("reason", "")


def call(tool, args):
    data = load()
    now = time.time()
    result = _call(data, tool, args, now)
    if result is not None:
        save(data)
    return result


def _call(data, tool, args, now):
    # --- cron ---
    if tool == "cron_add":
        schedule = args.get("schedule") or args.get("cron") or args.get("expression")
        task = args.get("task") or args.get("command") or args.get("prompt")
        if not schedule or not task:
            raise ValueError("cron_add needs schedule and task")
        parse_cron(schedule)
        job = {"id": next_id(data, "cron"), "name": args.get("name", ""),
               "schedule": schedule, "task": task,
               "enabled": bool(args.get("enabled", True)),
               "created_at": now}
        data["cron_jobs"][job["id"]] = job
        return job_view(job)
    if tool == "cron_list":
        return {"jobs": [job_view(j) for j in data["cron_jobs"].values()]}
    if tool == "cron_view":
        return job_view(get_job(data, args["id"]))
    if tool == "cron_update":
        job = get_job(data, args["id"])
        for key in ("name", "task"):
            if key in args:
                job[key] = args[key]
        if "schedule" in args:
            parse_cron(args["schedule"])
            job["schedule"] = args["schedule"]
        if "enabled" in args:
            job["enabled"] = bool(args["enabled"])
        return job_view(job)
    if tool == "cron_remove":
        job = get_job(data, args["id"])
        del data["cron_jobs"][job["id"]]
        return {"removed": job["id"]}
    if tool == "cron_stop":
        job = get_job(data, args["id"])
        job["enabled"] = False
        return job_view(job)
    if tool == "cron_run":
        job = get_job(data, args["id"])
        if not job["enabled"]:
            raise ValueError("cron job is stopped: %s" % job["id"])
        run = {"id": next_id(data, "run"), "job_id": job["id"],
               "status": "completed", "trigger": "manual",
               "started_at": now, "finished_at": now,
               "result": "simulated run: %s" % job["task"]}
        data["cron_runs"].append(run)
        return run
    if tool == "cron_runs":
        runs = data["cron_runs"]
        if args.get("id"):
            runs = [r for r in runs if r["job_id"] == args["id"]]
        return {"runs": runs}
    if tool == "cron_status":
        if args.get("id"):
            job = get_job(data, args["id"])
            runs = [r for r in data["cron_runs"] if r["job_id"] == job["id"]]
            out = job_view(job)
            out["status"] = "active" if job["enabled"] else "stopped"
            out["last_run"] = runs[-1] if runs else None
            out["run_count"] = len(runs)
            return out
        jobs = list(data["cron_jobs"].values())
        return {"jobs": len(jobs),
                "active": sum(1 for j in jobs if j["enabled"]),
                "stopped": sum(1 for j in jobs if not j["enabled"]),
                "runs": len(data["cron_runs"])}
    # --- hooks ---
    if tool == "hooks_add":
        action = args.get("action", "allow")
        if action not in ("allow", "deny"):
            raise ValueError("hook action must be allow or deny")
        hook = {"id": next_id(data, "hook"), "name": args.get("name", ""),
                "event": args["event"], "match": args.get("match") or {},
                "action": action, "reason": args.get("reason", ""),
                "enabled": bool(args.get("enabled", True)),
                "created_at": now}
        data["hooks"][hook["id"]] = hook
        return dict(hook)
    if tool == "hooks_list":
        return {"hooks": list(data["hooks"].values())}
    if tool == "hooks_view":
        return dict(get_hook(data, args["id"]))
    if tool == "hooks_update":
        hook = get_hook(data, args["id"])
        for key in ("name", "event", "match", "reason"):
            if key in args:
                hook[key] = args[key]
        if "action" in args:
            if args["action"] not in ("allow", "deny"):
                raise ValueError("hook action must be allow or deny")
            hook["action"] = args["action"]
        if "enabled" in args:
            hook["enabled"] = bool(args["enabled"])
        return dict(hook)
    if tool == "hooks_remove":
        hook = get_hook(data, args["id"])
        del data["hooks"][hook["id"]]
        return {"removed": hook["id"]}
    if tool in ("hooks_enable", "hooks_disable"):
        hook = get_hook(data, args["id"])
        hook["enabled"] = tool == "hooks_enable"
        return dict(hook)
    if tool in ("hooks_dry_run", "hooks_run"):
        hook = get_hook(data, args["id"])
        verdict, reason = hook_verdict(hook, args.get("input"))
        entry = {"id": next_id(data, "hooklog"), "hook_id": hook["id"],
                 "verdict": verdict, "reason": reason,
                 "dry_run": tool == "hooks_dry_run",
                 "input": args.get("input") or {}, "created_at": now}
        data["hook_logs"].append(entry)
        return entry
    if tool == "hooks_logs":
        logs = data["hook_logs"]
        if args.get("id"):
            logs = [entry for entry in logs if entry["hook_id"] == args["id"]]
        return {"logs": logs}
    # --- permissions ---
    if tool == "permissions_list_active":
        return {"grants": data["grants"]}
    if tool == "permissions_list_pending":
        return {"pending": [p for p in data["pending"].values()
                             if p["status"] == "pending"]}
    if tool == "permissions_history":
        return {"history": data["history"]}
    if tool == "permissions_preapprove":
        decision = args.get("decision")
        if decision in ("approve", "approved"):
            decision = "approved"
        elif decision in ("deny", "denied"):
            decision = "denied"
        elif decision is not None:
            raise ValueError("decision must be approved or denied")
        if args.get("id"):
            request = data["pending"].get(str(args["id"]))
            if request is None:
                raise ValueError("pending request not found: %s" % args["id"])
            if request["status"] != "pending":
                raise ValueError("request already %s" % request["status"])
        else:
            if not (args.get("capability") or args.get("tool")
                    or args.get("connector")):
                raise ValueError(
                    "preapprove needs capability, tool or connector")
            request = {"id": next_id(data, "perm"),
                       "connector": args.get("connector", ""),
                       "tool": args.get("tool", ""),
                       "capability": args.get("capability", ""),
                       "scope": args.get("scope", ""),
                       "status": "pending", "created_at": now}
            data["pending"][request["id"]] = request
            data["history"].append(
                {"request_id": request["id"], "event": "requested",
                 "capability": request["capability"], "created_at": now})
        if decision:
            request["status"] = decision
            request["decided_at"] = now
            data["history"].append(
                {"request_id": request["id"], "event": decision,
                 "capability": request["capability"], "created_at": now})
            if decision == "approved":
                data["grants"].append(
                    {"id": next_id(data, "grant"),
                     "connector": request["connector"],
                     "tool": request["tool"],
                     "capability": request["capability"],
                     "scope": request["scope"], "status": "active",
                     "granted_at": now})
        return dict(request)
    # --- tool_search ---
    if tool == "tool_search_load_tool_namespace":
        namespaces = []
        if args.get("namespace"):
            namespaces.append(str(args["namespace"]))
        namespaces.extend(str(p) for p in args.get("paths") or [])
        if not namespaces:
            raise ValueError("needs namespace or paths")
        roots = [os.getcwd(),
                 os.path.dirname(os.path.dirname(
                     os.path.dirname(os.path.abspath(__file__))))]
        manifests = {}
        for root in roots:
            for path in glob.glob(os.path.join(root, "plugins", "*",
                                               "plugin.json")):
                try:
                    with open(path) as f:
                        manifest = json.load(f)
                except Exception:
                    continue
                manifests[path] = manifest
        loaded, plugins = [], []
        for path, manifest in sorted(manifests.items()):
            for entry in manifest.get("tools", []):
                if any(manifest.get("name") == ns
                       or entry["name"].startswith(ns + "_")
                       for ns in namespaces):
                    loaded.append(entry)
                    if manifest.get("name") not in plugins:
                        plugins.append(manifest.get("name"))
        available = sorted({manifest.get("name")
                            for manifest in manifests.values()})
        return {"namespaces": namespaces, "count": len(loaded),
                "tools": loaded, "plugins": plugins,
                "available_plugins": available}
    return None  # unknown tool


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
