#!/usr/bin/env python3
"""Bridge ops-plugin state into the core's execution path.

The ops plugin owns cron/hooks/permissions state (agent-state/ops.json);
the core enforces config (schedules, hooks, grants) and the daemon
hot-reloads config. This bridge syncs one into the other, pluggably:
remove the bridge entries and the core is back to owner config only.

- cron_jobs (enabled) -> config.schedules + agents["ops-<id>"] templates
  whose system_prompt carries the job task. The daemon fires them.
- permissions grants (approved) -> config.grants at read_only tier, so
  the gate pre-approves them; denied grants remove the capability.
- hooks -> one config.hooks entry running plugins/ops/hook_guard.py,
  which reads ops.json live on every tool.before call.

Bridge-managed entries are tracked in <home>/ops-bridge.json so owner
config is preserved across syncs.

Usage: python3 tools/ops_bridge.py --home DIR --workspace DIR
"""
import argparse
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


def sync(home, workspace):
    ops = load(os.path.join(workspace, "agent-state", "ops.json"), {})
    config_path = os.path.join(home, "config.json")
    config = load(config_path, {})
    bridge_path = os.path.join(home, "ops-bridge.json")
    previous = load(bridge_path, {"grant_capabilities": []})

    # Permissions: owner grants minus previously bridged, plus approved,
    # minus denied.
    approved = {g["capability"] for g in ops.get("grants", [])
                if g.get("status") == "approved" and g.get("capability")}
    denied = {g["capability"] for g in ops.get("grants", [])
              if g.get("status") == "denied" and g.get("capability")}
    grants = [g for g in config.get("grants", [])
              if g["capability"] not in previous["grant_capabilities"]
              and g["capability"] not in denied]
    have = {g["capability"] for g in grants}
    for capability in sorted(approved - denied - have):
        grants.append({"capability": capability, "tier": "read_only"})
    config["grants"] = grants

    # Cron: replace bridge schedules/templates, keep owner's.
    schedules = [s for s in config.get("schedules", [])
                 if not s["id"].startswith("ops-")]
    agents = {k: v for k, v in (config.get("agents") or {}).items()
              if not k.startswith("ops-")}
    for job in (ops.get("cron_jobs") or {}).values():
        if not job.get("enabled", True):
            continue
        template = "ops-" + job["id"]
        schedules.append({"id": template, "cron": job["schedule"],
                          "template": template})
        agents[template] = {
            "description": "Ops cron job %s" % job.get("name", job["id"]),
            "system_prompt": "Scheduled task: %s" % job["task"],
            "grants": [{"capability": g["capability"]} for g in grants],
            "deny_tools": [], "can_spawn": False,
            "budget": {"max_steps": 20, "max_tokens": 200000,
                       "max_cost_usd": 10.0, "max_wall_secs": 300},
        }
    config["schedules"] = schedules
    config["agents"] = agents

    # Hooks: one live guard entry.
    hooks = [h for h in config.get("hooks", []) if h["name"] != "ops-guard"]
    hooks.append({
        "name": "ops-guard", "command": "/usr/bin/python3",
        "args": [os.path.join(ROOT, "plugins/ops/hook_guard.py")],
        "subscribe": ["tool.before"],
        "env": {"OPS_STATE": os.path.join(
            workspace, "agent-state", "ops.json")},
    })
    config["hooks"] = hooks

    json.dump(config, open(config_path, "w"), ensure_ascii=False, indent=2)
    json.dump({"grant_capabilities": sorted(approved - denied)},
              open(bridge_path, "w"), indent=2)
    return {"schedules": len(schedules), "approved_grants": sorted(approved),
            "denied_grants": sorted(denied), "hooks": len(hooks)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--home", required=True)
    parser.add_argument("--workspace", required=True)
    args = parser.parse_args()
    print(json.dumps(sync(os.path.abspath(args.home),
                          os.path.abspath(args.workspace)),
                     ensure_ascii=False))
