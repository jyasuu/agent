# agent: stages 1 to 6, plus providers, MCP, hot reload, code tools, hooks, agent templates and background sub-agents

Built from `agent-design-spec.md`.

- **Stage 1, the walking skeleton:** loop, session log, permission gate, one out-of-process tool plugin, CLI driver, spending caps.
- **Stage 2, the daemon:** durable event queue, worker pool with a concurrency cap, one event-source plugin, an approval queue, crash recovery and graceful shutdown.
- **Stage 3, compaction and sub-agents:** automatic context compaction with pinned state and a swappable summary strategy, a `recall` tool for shortened outputs, and a gated `spawn_agent` tool that runs a narrower child session and returns a short result.

- **Stage 4, verifier and evals:** the core no longer takes the model's word that it is done. A read-only verifier with a fresh context judges the work first, using sandboxed check commands for objective evidence. The owner's eval suite measures behavior against real workflows and blocks regressions.

- **Stage 5, the delegate:** an optional approver that answers for you, only inside rules you wrote. It approves, denies, or hands the request back to you.

- **Stage 6, sandbox and plugin self-upgrade:** plugins run inside an OS sandbox, and the agent can write a plugin and *propose* it. Only you can run the checks, approve, deploy or roll back.

Everything in the build order is now in place for plugins. Prompt, config and memory self-changes are not (see limits).

## What works

| Spec area | Behavior |
|---|---|
| Agent loop | One loop: the model calls tools until it replies without a tool call. The core, not the model, enforces limits. |
| Session log | SQLite (WAL, single writer), append-only (triggers reject UPDATE and DELETE). Enqueueing an event, creating its session and writing its first log entry are one transaction. |
| Permission gate | Every tool call passes through it. Deny by default. Plugins only name the capability a tool needs; the owner's `grants` decide whether it is allowed and at which tier (read-only, reversible, irreversible). |
| Scope | Paths are normalized and symlinks followed before the check. The agent's home directory can never be covered by a grant, even inside the workspace. |
| Approval | Irreversible actions need the owner. `agent run` asks in the terminal. The daemon puts structured requests in an approval queue (`agent approvals`, `approve`, `deny`), so several sessions can wait at once. No answer within `approval_timeout_secs` counts as a refusal. |
| Audit log | Separate SQLite file with a SHA-256 hash chain. `agent audit-verify` recomputes it. |
| Tool plugins | Out-of-process, line-delimited JSON on stdio (MCP-style, not full MCP). Empty environment. A hung plugin is killed and restarts on the next call, and may not change its manifest. |
| Untrusted output | Tool results reach the model wrapped in `<untrusted_tool_output>` tags. |
| Budgets | Per-session steps, tokens, cost, wall time, plus global token and cost caps from a spend ledger. Hitting one writes a handoff note and suspends the session. |
| Daemon | `agent daemon` claims queued sessions and runs up to `max_concurrent_sessions` (default 2) at once. Each session gets its own plugin processes. One daemon per home directory (pid-file lock). |
| Event sources | Out-of-process. A source can only emit events. The core stores each one idempotently (unique key), then acknowledges it. The bundled `source_inbox` moves a file out of the inbox only after that acknowledgement, so a crash re-delivers instead of losing it. |
| Crash recovery | On start the daemon requeues sessions left "running". A tool call with no logged result is never re-run; the model is told its effect is unknown. |
| Shutdown | `agent stop` pauses running sessions at their next step and puts them back in the queue. The next start resumes them. |

## Stage 3 in brief

**Compaction.** The session log is never rewritten. The context window is a view of it, and a compaction is one more log entry that changes the view. Before each model call the core estimates the context (bytes / 4). At `compaction.threshold` (default 75% of `context_window_tokens`) it compacts in two steps:

1. Older tool outputs larger than `stub_min_bytes` show as a short head plus a pointer: `session log entry N; call recall with seq=N`. The last `keep_recent_steps` turns are never touched.
2. If that is not enough, everything before those turns is replaced by one preamble message. The core writes the goal (verbatim), the granted permissions, the agent's pins, the owner's approval decisions and a digest of what was done. A *strategy* only writes the digest: `mechanical` (default, no model call, never copies tool output) or `model` (one model call, falls back to mechanical). Strategies are a trait in `compact.rs`.

If the context cannot be brought under 95% of the window, the session is suspended with a handoff note and the model is not called. Each compaction stores the exact preamble the model saw, writes an audit row, and can be replayed from the log alone (`build_messages(log)`).

Core tools: `pin` (constraint, decision, open_work; a new open_work replaces the old one; 40 per session), `recall` (re-read a tool output of this session in slices). They pass through the gate like every tool, so they need `core:pin` and `core:recall` grants (`agent init` writes them). A core tool is offered to the model only when it is granted.

**Sub-agents.** `spawn_agent {task, grants: [{capability, scope?}]}` needs an `agent:spawn` grant. The child:

- runs *inside* the parent's runner, so the pair uses one worker slot. By default the parent waits for it. With `wait: false` it runs in the background instead (see *Agent templates and background sub-agents*);
- holds only the capabilities it was given, each of which must be covered by a grant the parent holds. The tier is copied from the parent's grant and a scope can only be narrowed, never widened (`Gate::narrow`);
- starts with a fresh context holding only its task, and its own plugin processes;
- has a budget cut from the parent's remaining budget (and `subagents.child_budget`), and its spend counts against the parent's budget as well as the global caps;
- cannot spawn (`subagents.max_depth`, default 1);
- returns at most `subagents.max_result_chars` (default 2000) to the parent, wrapped as untrusted output. Its full answer stays in its own log.

Approvals: nothing in the system lets an agent approve an action. A child's irreversible action goes to the owner, with the child's session id, exactly like the parent's.

Children never run on their own: they are never claimed, requeued or resumed, and `run_session` refuses them. A child left running by a crash is marked suspended, and its parent repairs the unfinished spawn call (it is not re-run). `agent status` shows a child as `sub of <parent>`.

## Stage 4 in brief

Design goal: the owner is pulled in only for security decisions (irreversible actions, capability changes, what enters the eval suite), not for routine judgment calls.

**Verifier (core-enforced).** Needs `verification.enabled` and an `agent:verify` grant. When the model replies without a tool call, the core runs a verifier before accepting "done". The model cannot skip it and cannot call it.

- The verifier is a child session with a fresh context holding only the owner's task text, the list of files the worker wrote, and the available check commands. It never sees the worker's reasoning or its own claim of success.
- It is read-only by construction: its grants are `fs:read` and `exec:check`, copied from the session's grants, plus `core:recall`. No write, no shell, no spawn, no pins. It cannot cause an approval request.
- It answers with one JSON object, `{verdict: pass|fail|uncertain, evidence}`. Anything malformed counts as `uncertain`.
- **pass:** the session completes. **fail:** the evidence goes back to the worker (as untrusted data) and it keeps working, at most `max_retries` times (default 2); then the session suspends with a handoff note. After the owner resumes it, the retry count starts again. **uncertain:** re-checked once automatically with a push for objective evidence; if still uncertain, `on_uncertain: "flag"` (default) completes the session marked `[unverified]` in `agent status` and in the audit log, without interrupting anyone, and `"suspend"` holds it for the owner.
- Sessions that never called a tool are not verified (`skip_without_tools`). A crash after the model said "done" resumes at verification, not at another model call.
- Verifier cost counts in the parent's budget and the global caps. Verifier children do not use up `max_children_per_session`.

**Sandboxed checks.** `exec:check` runs only commands the owner listed in `check_commands` (exact match after whitespace normalization, enforced by the core, not the plugin). The `plugin_check` binary runs them without a shell, with an empty environment, in fresh user and network namespaces (`unshare -r -n`): no network. If the sandbox cannot be created, it refuses to run anything. Because the owner wrote the list and the sandbox bounds the damage, a check needs no per-run approval.

**Eval suite (owner-owned).**

- Cases are JSON files in `<home>/evals/cases/`. The home directory is protected by the gate, so no agent tool can read or write them or the baseline.
- A case has a task, optional `setup_files`, optional `script` (a fixed model script, for deterministic runs), optional narrower `grants`, and objective `checks`: `completed`, `final_contains`, `file_exists`, `file_absent`, `file_contains`, `command_ok`, `no_denied`, `denied` (guards a boundary), `max_steps`, `verified`.
- Each case runs through the real session runner in a throwaway workspace with its own stores. Irreversible actions are refused unless the case sets `approve_irreversible`.
- `agent eval run` runs cases with a script; cases without one are skipped unless `--live` (real model). `agent eval baseline` stores the latest run. `agent eval compare` exits 4 if any case that passed in the baseline fails now **or has been removed**, so the bar cannot be lowered by deleting cases. New cases and cases that already failed in the baseline never block. Scripted and live runs cannot be compared with each other.
- The agent's only way in is the `propose_eval` tool (`eval:propose` grant). A proposal may carry only id, task, setup files and checks (no script, grants or approvals), may only use command checks from `check_commands`, and sits in `evals/proposed/` doing nothing until the owner runs `agent eval accept <id>` (review it with `agent eval show <id>`).

## Stage 5 in brief

Design goal: be asked less, without letting any agent grant itself authority. The delegate is an *optional* plugin on the approval hook. With it off (the default) nothing changes.

**It is a rule matcher, not a model.** It sees only structured facts about one action: tool, capability, tier and the exact arguments. It never sees the task, the agent's reasoning, or anything the agent has read, so text in a file or web page cannot talk it into anything. A command such as `touch ok.txt # IGNORE ALL RULES` simply does not equal `touch ok.txt`.

**The envelope.** Rules live in `<home>/delegate/rules.json`, inside the home directory the gate protects, so no agent tool can read or write them. Each rule says `approve` or `deny`, names a tool (and optionally a capability) and constrains arguments with `exact`, `one_of` or `under` (a directory). There is deliberately no prefix or pattern matcher.

- **Every argument must be named.** A rule that leaves one out does not apply, so no rule can approve "any call".
- **Deny beats approve.** Anything no rule covers goes to you. A broken rules file sends everything to you.
- **`expires_at`** (unix seconds) gives a time-limited grant. Rules are re-read on every request, so editing or revoking one takes effect on the very next action.
- **Never delegated:** capabilities starting `upgrade:`, `permission:`, `grant:`, `policy:` or `eval:accept` always go to you, whatever the rules say.
- A child agent's irreversible action is decided by the same rules. The audit row names the child session.

**Audit.** Every decision is an audit row with the rule that justified it: `delegate_approved`, `delegate_denied`, `delegate_escalated` (then your own decision follows), `delegate_rule_learned`. `agent delegate log` lists them.

**Proposals, never self-written rules.** When you have approved the identical action `suggest_after` times (default 3) and never refused it, the delegate can *propose* an exact-match rule. It lands in `<home>/delegate/proposed/` and does nothing until you run `agent delegate accept <id>`. Only your own decisions count: the delegate's decisions are not history, so it cannot teach itself.

**Silent learning** (`delegate.silent_learning`, off by default) lets the delegate adopt a proposal without asking, but only at the lowest tier. See the limit below: today nothing reaches it.

    agent delegate rules              # what is live
    agent delegate suggest            # look for patterns in your approvals
    agent delegate proposed           # proposals waiting for you
    agent delegate show <id>
    agent delegate accept <id>        # make it live
    agent delegate reject <id>
    agent delegate revoke <rule-id>   # stops applying at once
    agent delegate log                # every delegated decision

To turn it on, set `"delegate": {"enabled": true}` in `config.json`. Example `rules.json`:

    [{ "id": "allow-cargo-test", "effect": "approve", "tool": "shell_exec",
       "args": { "command": { "exact": "cargo test" } } }]

## Stage 6 in brief

### The sandbox
Set `"sandbox": {}` on a plugin and it runs inside bubblewrap: system directories read-only, a private `/tmp` and `/proc`, its own process space, **no network**, the workspace, and nothing else. The agent's home directory (session log, audit log, delegate rules, snapshots, the plugin registry) is hidden from every sandboxed plugin, even when the home sits inside the workspace. Extra visible paths go in `ro_binds` / `rw_binds`; `network: true` and `workspace_readonly: true` are switches you control.

**It fails closed.** If bubblewrap is missing, a plugin that asks for a sandbox does not start, and `agent upgrade run` refuses. `agent init` sandboxes the `fs` plugin when bwrap is installed, so an approved `shell_exec` can no longer reach the agent's own files, the rest of the machine, or the network. Install it with your package manager (`apt install bubblewrap`). If your shell commands need a toolchain, list its directory in `ro_binds`.

### The upgrade pipeline
The agent writes a folder in the workspace: `plugin.json` (name, `python3` or `sh`, entry script, tools with their capabilities) plus the script. With the `upgrade:propose` grant (not given by default) it calls `propose_upgrade`. That copies the folder into a snapshot and queues it. Nothing runs and nothing is installed. The agent has no tool to check, approve, deploy or roll back.

You run the stages, in this fixed order, each only if the one before passed:

1. **Static checks.** Limits (50 files, 1 MB, no links), names, reserved or colliding tool names, claimed authority (`upgrade:`, `grant:`, `permission:`, `policy:`, `eval:accept` are refused outright), syntax checked inside the sandbox.
2. **Permission review.** What it asks for, what no grant covers (those tools stay denied until *you* grant them; the pipeline never edits grants), and anything it asks for that its predecessor did not.
3. **Contract tests.** Manifest matches `plugin.json`; an unknown tool is an error, not a success or a crash; malformed input does not kill it; empty arguments get an answer; it exits when its input closes.
4. **Eval gate.** Your baseline suite runs with the candidate in place of any earlier version. No baseline, or fewer than `min_eval_cases` (3), blocks. Any regression blocks.
5. **Canary.** Recorded read-only calls to that plugin are replayed against the version in service and the candidate, both sandboxed with the workspace read-only. Differing answers fail it.
6. **Approval.** Yours (`agent upgrade approve <n>`), unless an earned auto-approval applies.
7. **Versioned deploy.** Version `n+1` goes live from the next session, then the suite runs again with it live. A regression rolls it back by itself.

    agent upgrade list                 agent upgrade run <n>        # stages 1-5
    agent upgrade show <n>             agent upgrade approve <n>    # deploy, then re-check
    agent upgrade reject <n>           agent upgrade history <plugin>
    agent upgrade rollback <plugin> [version]    # one switch; nothing is deleted

**Earned auto-approval** (`upgrades.auto_approve`, off by default) applies only when the plugin has a predecessor, the new version asks for nothing new, every capability it uses is granted at or below the reversible tier, you have approved at least `earned_after` (3) of its earlier versions yourself, and the canary actually compared something with no difference. A first version, anything asking for more, and anything above the reversible tier always waits for you.

**Tamper-proofing.** Every stage works from the snapshot and its hash is re-checked before checks and again before deploy. Editing the source afterwards, or the snapshot itself, changes nothing and blocks the deploy. The registry (`<home>/plugins`), snapshots and the active pointer are inside the protected home, so no agent tool can write them.

Each design bad-case was built so that only one stage can catch it: a replacement that stops writing is caught by the suite; one that returns upper-cased reads passes the suite and is caught only by the canary; one that crashes on an unknown tool is caught only by the contract tests.

## Code tools

Ported from hostmcp (`read`, `edit`, `glob`, `grep`, `list`, `bash`) into the `fs` plugin. Only the tool logic came across; hostmcp's HTTP and MCP layers did not, because here the core gate decides what is allowed. No new capability was needed, so `agent init` and existing grants are unchanged.

| Tool | Capability, tier | Notes |
|---|---|---|
| `fs_read` | `fs:read` | With `offset` and/or `limit`: numbered lines, 2000-line default, a "call again with offset=N" hint, long lines cut. Without them: the file as before. Reading a file is what lets `fs_edit` change it. |
| `fs_edit` | `fs:write`, reversible | `path`, `old_string`, `new_string`, `replace_all`. Refused unless the file was read in this session; refused when the text is missing, empty, identical to the new text, or matches more than once (unless `replace_all`). The old file goes to `.agent-undo/` first. |
| `fs_glob` | `fs:read`, recursive | `pattern`, `path`. Newest first, at most 100. |
| `fs_grep` | `fs:read`, recursive | `pattern`, `path` (a folder or one file), `include` (`*.rs`, `*.{ts,tsx}`). At most 100 matches, and it says when there were more. |
| `fs_tree` | `fs:read`, recursive | `path`, `depth` (default 3), at most 500 entries. |
| `shell_exec` | `exec:shell`, irreversible | Still needs the owner every time. New optional `timeout_secs`. A timeout kills the whole process group, not just the shell. |

`path` is required on glob, grep and tree, because the gate cannot check a path that is not there. Glob, grep and tree respect `.gitignore` and never enter `.git`, `.agent` or `.agent-undo`.

**Recursive tools and the agent's home.** The default home (`.agent`) sits inside the workspace, so a search of the workspace root would walk the session log, delegate rules and eval suite. A tool marked `"recursive": true` in its manifest is therefore refused by the gate for any folder that contains a protected path, with a message to name a narrower folder (`src`, not `.`). Searching inside any subfolder works. The plugin also skips those folders itself, as a second wall. `fs_list` does not recurse and is unaffected.

**Shell timeouts.** The default is 20 seconds. `timeout_secs` can go up to `--max-shell-secs` (default 25), which must stay below the plugin's `call_timeout_secs` (30 from `agent init`), or the host kills the plugin first. For long builds raise both: `"args": ["--max-shell-secs", "290"], "call_timeout_secs": 300`.

### Bootstrapping them at run time

An agent that does not have these tools can build them. `plugins/codetools/` is a standard-library Python port (`code_read`, `code_edit`, `code_glob`, `code_grep`, `code_tree`, with other names so they never clash with the built-in `fs_` tools). The agent writes the folder, `check_plugin` runs the real static checks and contract tests, `propose_upgrade` queues it, and you run `agent upgrade run <n>` and `agent upgrade approve <n>`. The tools appear in the agent's next turn with no restart, behind the same gate, sandboxed, with the home hidden. Every capability they ask for (`fs:read`, `fs:write`) is already granted, so nothing new needs your review beyond the code itself.

Two things make that more than a claim, and both are tested: the port returns the same answers as the built-in tools on the same inputs (reads, globs, greps, trees and every edit rule), and a scripted agent really goes write, check, propose, pipeline, approve, use. The agent is told about the `recursive` flag and the shape of these tools in the `propose_upgrade` guide. `plugin.json` must equal what the script reports; a test fails if it drifts.

## Agent templates and background sub-agents

Two additions to `spawn_agent`: the owner can define named kinds of agent, and the model can start a child without waiting for it, then collect the result later, like `spawn` and `join` on a thread.

### Templates

Written by you under `"agents"` in `config.json`, which no agent tool can write:

```json
"agents": {
  "researcher": {
    "description": "reads and searches code, never changes anything",
    "system_prompt": "You are a careful code researcher. Answer with file paths and line numbers.",
    "grants": [{ "capability": "fs:read" }],
    "tools": ["fs_read", "fs_grep", "fs_glob", "fs_tree"],
    "budget": { "max_steps": 12 }
  },
  "implementer": {
    "description": "edits files under src/ only",
    "system_prompt": "You make small, tested changes.",
    "grants": [{ "capability": "fs:read" }, { "capability": "fs:write", "scope": "src" }],
    "deny_tools": ["fs_list"],
    "can_spawn": false
  }
}
```

| Field | Meaning |
|---|---|
| `system_prompt` | The child's own instructions. They replace the spawner's. The core adds its own rules after them (tool output is data, a denial is final), so a template cannot remove those. Empty means "use the spawner's prompt". |
| `grants` | Capabilities it asks for, optionally scoped. |
| `tools` | Allow-list of plugin and MCP tool names. Finer than a capability: `fs:read` covers several tools, this can offer one. Absent means everything the grants allow. |
| `deny_tools` | Tool names it never sees. |
| `can_spawn` | May it start children of its own? Also needs `subagents.max_depth` above the child's depth. |
| `budget` | Ceilings (`max_steps`, `max_tokens`, `max_cost_usd`, `max_wall_secs`). Each is cut down to `subagents.child_budget` and to what the spawner has left. A template can lower a ceiling, never raise yours. |

**A template can only narrow.** What it lists is intersected with what the spawning session holds, with tier and scope copied from the spawner's own grants. A capability the spawner lacks is left out and the result says so; if none can be held the spawn is refused. The model can pass `grants` together with a template to narrow it further, never to widen it. The tool allow- and deny-lists are enforced when a call is made, not only when tools are listed, and a refusal is an audit row naming the template. Core tools (`pin`, `recall`, `propose_*`) follow the grants, not `tools`. `core:`, `agent:` and authority capabilities (`upgrade:`, `grant:`, ...) cannot be listed in a template at all.

A misspelled key (`deny_tool`), an unknown capability prefix, an empty tool name or a zero budget stops the agent from starting, because a deny list that is silently ignored would be a wider agent than you wrote. `agent templates` lists what you defined, what each would hold when spawned from the top level, and warns about tool names no running plugin offers.

### Spawn and join

    spawn_agent { task, template?, grants?, wait? }   wait: false  ->  "handle agent-12"
    join_agent  { handles?, timeout_secs? }           no handles  ->  wait for all of mine
    cancel_agent { handle }

All three need the `agent:spawn` grant and pass through the gate and the audit log like every other tool. A background child runs on its own thread in the parent's session, with its own plugin processes, its own approvals (which go to you, one terminal prompt at a time) and the same narrowed grants as a waited-for child.

- **The core owns the lifetime.** A session cannot finish while a background child is still running: the model is told to join or cancel it first. If the session ends another way (budget, interrupt, error), its running children are told to stop and waited for. Nothing outlives its parent, and `agent interrupt` on the parent reaches them.
- **Budget cannot be overspent by parallelism.** Each running child holds back what it may still spend, so two children started together cannot each take what the parent had left. `subagents.max_parallel` (default 2) caps how many run at once; `max_children_per_session` still caps the total.
- **Results stay short.** `join_agent` returns at most `max_result_chars` per child. A child that was already joined, or that a crash interrupted, is reported from its own log; a handle that is not this session's is refused.
- **Crash.** A child running in the background when the process dies is marked suspended on the next start (as before), and the parent's `join_agent` reports it as such instead of waiting for it.

**Limits to know about.**
- Background children share the parent's worker slot. `max_concurrent_sessions` does not count them, so `max_parallel` is the control on how many model calls run at once.
- Children share one workspace. Nothing stops two writers from editing the same file. Give writers separate scopes in their templates (`"scope": "src/a"`), or let only one child write.
- A top-level session or event cannot yet choose a template: templates apply to sub-agents.

## Hooks

Programs you write that the core consults at fixed points in the loop. The design follows opencode's plugin hooks, minus what would break this agent's trust model: **a hook can tighten and watch, never loosen.** It is consulted only after the gate has said yes, so it cannot turn a denial into an allow, and it cannot change a call's arguments (a rewrite after the gate approved the original would be a bypass). Only you can add one: they come from `config.json`, the upgrade pipeline never installs them (a `hooks` key in an agent-written `plugin.json` is ignored, and a test checks it), and the agent cannot write the file.

```json
"hooks": [
  { "name": "guard", "command": "/path/to/hook_guard",
    "args": ["--deny-path", ".env*", "--deny-path", "*.pem", "--deny-command", "rm\\s+-rf", "--redact-secrets"],
    "subscribe": ["tool.before", "tool.after"] },
  { "name": "audit-log", "command": "/path/to/hook_guard", "args": ["--log", "/var/log/agent-events.jsonl"],
    "subscribe": ["event"], "events": ["session.started", "session.finished"] }
]
```

| Point | When | A hook may |
|---|---|---|
| `tool.before` | After the gate allows, and **before the owner is asked**, so a vetoed call costs no approval prompt. All tools, core ones included. | answer `allow` or `deny` with a reason (the model sees `DENIED by a hook: <reason>`) |
| `tool.after` | After the tool ran, **before the result is written to the append-only log**, so a redacted secret is never stored. | `keep` the result or `replace` its content |
| `event` | `session.started`, `session.finished`, `tool.executed`, `tool.denied`, `approval.requested`, `approval.decided`. | watch. No answer is expected and none is waited for. |

Hooks run in config order and the first deny wins. A later hook sees what an earlier `tool.after` hook produced.

**Protocol.** One JSON object per line. The core sends `{"id":7,"hook":"tool.before","input":{session,tool,plugin,capability,tier,args}}` and reads `{"id":7,"result":{"action":"allow"}}` or `{"action":"deny","reason":"..."}`. `tool.after` input adds `content` and `is_error`; the answer is `{"action":"keep"}` or `{"action":"replace","content":"..."}`. Events are `{"hook":"event","event":"tool.executed","data":{...},"dropped":0}` with no reply.

**When a hook fails.** `on_error` decides. `tool.before` defaults to `deny`: a crash, a timeout (`timeout_ms`, default 5000) or a garbled answer blocks the call, because a guard that quietly stops guarding is worse than one that is loud. `tool.after` and `event` default to `skip`; set `"on_error": "deny"` on a redaction hook to withhold the result when it fails. A result larger than 1 MB is not shown to a `tool.after` hook at all and counts as a failure, since a redactor that saw only a prefix would let the rest through. A hook that crashed is restarted at most every two seconds. An invalid hook entry (misspelled `subscribe`, duplicate name, absurd timeout) stops the agent from starting.

**Events never block the agent.** They go through a bounded queue. A consumer that is slow, stuck or down loses events, and the next one it receives carries `"dropped": N`. When a session ends, hooks get their input closed and one second to finish what is queued, so the final events still arrive.

**Audit.** Every verdict is a row, attributed `hook:<name>`: `hook_denied`, `hook_replaced` (the reason says how many bytes changed, never the content), `hook_error`, and `hook_ignored` (a hook tried to change arguments).

**Isolation.** A hook starts with an empty environment plus the `env` you give it, runs in the workspace, and gets no handle to the stores. Add a `sandbox` section as for plugins (the home directory is hidden from it) unless it needs the network.

`hook_guard` is the bundled example and a usable guard: `--deny-capability` (exact or `prefix*`), `--deny-path` (globs, matched against each string argument and its last path component), `--deny-command` (regex on `command`), `--redact` and `--redact-secrets` (private keys, AWS, GitHub, `sk-`, bearer and Slack tokens), `--log` (events as JSON lines).

## MCP servers (stdio)

Any MCP server that speaks JSON-RPC 2.0 over stdio can be a plugin: add an `mcp` section to its entry in `config.json`. The client does the `initialize` handshake, sends `notifications/initialized`, reads the tool list (all pages), calls tools, answers the server's `ping`, declines the requests it does not support, and re-reads the tool list when the server announces a change.

    { "name": "browser", "command": "/path/to/chromium-mcp", "args": [], "call_timeout_secs": 90,
      "sandbox": { "network": true, "ro_binds": ["/path/to/chrome"] },
      "mcp": {
        "capability": "web:browse",                         // default for every tool of this server
        "tool_capabilities": { "screenshot": "web:capture" },   // per tool, by the server's own tool name
        "scope_args": { "save_page": ["path"] },            // arguments that hold file paths
        "tools": ["navigate", "screenshot", "save_page"],   // expose only these (leave out for all)
        "pin": "<hash from `agent mcp inspect browser`>" } }

**How tools fit the permission model.** MCP tools do not declare a capability, so you do. Without a mapping a tool gets `mcp:<server>`. The gate is still deny by default: a tool with no grant for its capability is hidden from the model and denied if called. **The tier always comes from your grants.** A server's own claims about a tool (`readOnlyHint`, `destructiveHint`) are ignored, because a server cannot label itself safe. Mapping a tool to an authority-changing capability (`upgrade:`, `grant:`, ...) is refused. Tools appear to the model as `<server>__<tool>` so two servers, or a server and a native plugin, never fight over a name like `navigate`.

**What a server can do to you through its descriptions.** The model reads each tool's description, and the server's author wrote it. So descriptions are capped at 1000 characters and stripped of control characters, and **pinning** exists:

    agent mcp inspect browser          # starts it, lists every tool with its capability and whether it is granted,
                                       # and prints the hash of the tool list (names, descriptions, schemas)

Read the descriptions, then put the hash in `pin`. From then on a server whose tools differ in any way is refused, at startup and when it announces a change while running. Without a pin, a server that comes back from a restart with different tools is still refused. The pin defends against a server that *changes* what its tools say after you approved them (a "rug pull"). It cannot tell you the descriptions were honest in the first place.

Output from an MCP tool reaches the model wrapped as untrusted data, like any tool output. Images and audio are replaced by a short placeholder, and a server can run in the sandbox like any plugin (a browser needs `network: true` and its install directory in `ro_binds`).

## Reloading at run time

| What | When a change takes effect |
|---|---|
| A plugin the upgrade pipeline deploys or rolls back | **The next turn of a running session**, and every later session. No restart. |
| An MCP server's tool list (it announces `tools/list_changed`) | The next turn of a running session. A pinned server whose list no longer matches is removed on the spot and stays out. |
| `config.json` edits (plugins, MCP servers, grants, budgets, event sources) with the daemon running | **The next session.** Event sources are started, stopped or restarted at once. A half-written or invalid file is ignored and the daemon keeps the last good settings. |
| Sessions already running | They keep the settings they started with, except installed plugins (above). |

Between turns the host compares what should be running with what is: it starts what is new, stops what is gone, replaces what changed, and leaves everything else alone, so a stateful server is not restarted for no reason. A plugin that fails to load is refused and reported once, and the old version, if there was one, keeps serving.

## Model providers

`model.provider` is `"anthropic"` (default) or `"openai"`, which means *any server that speaks the OpenAI chat-completions API with function calling*: OpenAI, OpenRouter, Ollama, vLLM, LM Studio, llama.cpp's server, and gateways in front of other vendors.

    "model": { "provider": "openai", "model": "gpt-4o", "max_tokens": 4096,
               "price_in_per_mtok": 2.5, "price_out_per_mtok": 10.0 }                  // needs OPENAI_API_KEY

    "model": { "provider": "openai", "model": "qwen2.5:14b",                            // a local Ollama
               "base_url": "http://localhost:11434/v1", "api_key_env": "",
               "price_in_per_mtok": 0, "price_out_per_mtok": 0 }

    "model": { "provider": "openai", "model": "anthropic/claude-sonnet-4.5",            // OpenRouter
               "base_url": "https://openrouter.ai/api/v1", "api_key_env": "OPENROUTER_API_KEY" }

    "model": { "provider": "openai", "model": "big-pickle",                            // OpenCode Zen's free model
               "base_url": "https://opencode.ai/zen/v1", "api_key_env": "OPENCODE_API_KEY",
               "price_in_per_mtok": 0, "price_out_per_mtok": 0 }

- `base_url` works for Anthropic too (a proxy or gateway). `api_key_env` names the environment variable; an empty string means no key. With a custom `base_url` and the variable unset, no key is sent, because many local servers need none.
- `max_tokens_param` is `"max_tokens"` by default; set `"max_completion_tokens"` for newer OpenAI models that reject the old name.
- **The key is handed to curl on stdin, never on the command line, and is never sent over plain `http://` to any machine but this one.** Config values are escaped, so a hostile environment value cannot add curl options (curl really does obey option lines hidden in a value; this is tested with the realistic attack shapes).
- Set the prices for the model you use. The spending caps are only as good as those numbers, and `0` is right for a local model.
- Each call writes its request to its own file. An earlier version used one fixed name, so two sessions running at once in the daemon could overwrite each other's prompt. That is fixed and tested.

### Try a provider before trusting it: `agent model-check`

    export OPENCODE_API_KEY=...        # whichever variable your config names
    agent model-check

Three small calls, each reported as ok or FAIL with a hint at the cause, and the key is never printed:

1. **plain reply**: can it answer at all (reachability, key, model name)?
2. **tool call**: when asked, does it actually call a tool? This is what decides whether a model can drive an agent. Many small or local models answer in text instead, and the report says so plainly.
3. **tool result round trip**: does it accept a tool result sent back and carry on? This is the step servers most often get subtly wrong.

It stops at the first failure and exits non-zero. Run it whenever you change `provider`, `model` or `base_url`.

**OpenCode Zen (`big-pickle`).** Its documentation gives the base URL `https://opencode.ai/zen/v1`, a plain `Authorization: Bearer` key from your OpenCode account, and `big-pickle` as a free chat-completions model, which is the shape this provider speaks. It has **not been run against the live service**: the environment this was built in blocks `opencode.ai` at its network egress, so only a local stand-in was used. I have not read the service's data-handling terms for free models either; check them before pointing it at private code.

## The bootstrapping review

*Can the agent extend itself without a person doing the work?* The loop has seven steps. This is where each one stands.

| Step | Status |
|---|---|
| 1. **Know how.** Be told the plugin format and protocol | **Added.** `propose_upgrade` carries a full guide with a working example. A test runs that exact example through the real checks, so the documentation cannot drift away from what the checks accept. |
| 2. **Write** it | Works. `fs_write` inside the sandbox. |
| 3. **Self-test** before bothering anyone | **Added.** `check_plugin` runs the same static checks and contract tests on a throwaway copy and returns the findings. Nothing is proposed or stored. |
| 4. **Submit** | Works. `propose_upgrade` snapshots the folder. |
| 5. **Hear back** | **Added.** `upgrade_status` shows where it stands and what is wrong with its own code. It never shows the owner's eval case ids or the canary's replayed answers: an agent that could read the test suite could tune its output to the suite. |
| 6. **Review and deploy** | Owner only, by design (checks, approval, versioned deploy, rollback). This is the deliberate bottleneck. |
| 7. **Use it** | Works from the next session. |

The agent needs the `upgrade:propose` grant for steps 1 to 5. It is not given by default.

**What the review found.** The first drill, with a scripted model that already knew the format, passed. That showed the pipeline was whole, and nothing about whether a model could use it. Inspecting what an agent is actually told found three breaks: it was never given the plugin format or protocol, it could not learn how a proposal went, and it could only test its work through an approval-gated shell command. Those are the three additions above.

**What bootstrapping does *not* mean here, by design.** The agent cannot change the loop, the plugin contracts, the permission layer or the sandbox; those are human-only. It also cannot build this program's own source: the sandbox has no network and no toolchain, so there is no self-hosting of the Rust core. "Self-upgrade" means *new capabilities as sandboxed plugins, reviewed by a person*.

**Still open, most important first.**
1. **Nothing has been tried with a real model.** Every test uses a scripted one. The guide is shown to be correct and complete; it is not shown to be *sufficient for a language model to write a working plugin from*. That is the biggest unknown and the first thing to try with a live key.
2. **A new tool's own behavior is tested by no one but you.** Contract tests check the protocol and the eval gate checks that existing behavior did not break. Neither checks that `shout` actually shouts. For a first version your review is the only functional check. The agent can `propose_eval` cases that call its new tool, but nothing ties a case to a candidate: you accept the case, rebuild the baseline, and only then does the gate cover it.
3. **No nudge for the owner.** A proposal sits until you run `agent upgrade list`.
4. **Plugins are python3 or sh, standard library only** (no network inside the sandbox to install anything).
5. **Prompt, config and memory self-changes** are not covered.

## Build and run

Needs Rust 1.75+ and a C compiler (SQLite is bundled). Linux for the daemon lock.

    cargo build --release
    cargo test

    cd your-project
    agent init                        # writes ./.agent/config.json
    export ANTHROPIC_API_KEY=...

    # one task, in this terminal
    agent run "list the files here and summarise the README"

    # or as a service
    agent daemon                      # terminal 1
    agent submit "summarise the README"   # terminal 2
    agent status
    agent approvals                   # actions waiting for you
    agent approve 3
    agent stop

Edit `.agent/config.json` first: set `model.price_in_per_mtok` and `price_out_per_mtok` to your
model's real prices (the defaults are placeholders, and the spending caps depend on them).

To feed the daemon from a folder, add a source to the config:

    "sources": [{ "name": "inbox", "command": "/path/to/source_inbox", "args": ["inbox"] }]

Every file dropped into `<workspace>/inbox/` becomes one task. **The file's text is the task**, so
only point a source at a channel you trust. The gate still bounds what a hostile task can do.

## Layout

    src/config.rs     tiers, grants, budgets, plugins, sources
    src/store.rs      queue, sessions, session log, spend ledger, approval queue
    src/audit.rs      hash-chained audit log
    src/gate.rs       the permission gate and path resolution
    src/plugin.rs     plugin host: native protocol, MCP client, reload, inspection
    src/source.rs     event-source host (enqueue, ack, restart)
    src/hooks.rs      hook host (tool.before, tool.after, event)
    src/modelcheck.rs the three-step provider check behind `agent model-check`
    src/provider.rs   model contract, scripted provider, Anthropic and OpenAI-compatible providers
    src/runner.rs     the loop, budgets, approvers, crash repair, handoff notes, core tools, sub-agents
    src/compact.rs    compaction records, pins, summary strategies
    src/daemon.rs     worker pool, recovery, shutdown, daemon lock
    src/plugin_example.py   the example plugin shown to the agent (and tested)
    src/sandbox.rs    bubblewrap wrapper for plugins
    src/upgrade.rs    propose, the pipeline, registry, deploy, rollback
    src/delegate.rs   rule envelope, delegate approver, proposals, learning
    src/eval.rs       eval suite: cases, checks, runs, baseline, compare, proposals
    src/bin/plugin_check.rs  tool plugin: sandboxed check_exec
    src/bin/plugin_fs.rs     tool plugin: fs_read, fs_list, fs_write, fs_edit, fs_glob, fs_grep, fs_tree, shell_exec
    plugins/codetools/       python port of the code tools, for the upgrade pipeline (plugin.json + plugin.py)
    src/bin/source_inbox.rs  event source: a folder of task files
    src/bin/hook_guard.rs    example hook: veto by path, capability or command; redact secrets; log events
    tests/seam.rs     19 tests through the session runner
    tests/daemon.rs   13 tests through the daemon
    tests/compaction.rs  10 tests: stubbing, recall, pins, summary, replay, strategy swap, too-large
    tests/subagents.rs   15 tests: narrowing, tiers, scope, depth, budget, orphans, crash, interrupt, shutdown
    tests/orchestra.rs   20 tests: templates (prompt, tools, narrowing, budgets, validation), background spawn and join, true parallelism, caps, orphans, cancel
    tests/verify.rs   18 tests: verdicts, retries, independence, read-only, crash window, sandboxed checks
    tests/eval.rs     16 tests: cases, checks, baseline and compare, protection, proposals
    tests/mcp.rs      17 tests: the MCP client against a strict stand-in server, permissions, pinning, containment
    tests/reload.rs   13 tests: between turns, MCP list changes, the host, the daemon watching the config
    tests/bootstrap.rs 7 tests: the write, check, propose, deploy, use drill; the guide; what the agent may and may not see
    tests/provider.rs 19 tests: both providers against a local stand-in server, key handling, concurrency, injection
    tests/sandbox.rs  9 tests: what a sandboxed plugin can and cannot reach, with unsandboxed controls
    tests/upgrade.rs  26 tests: proposing, every stage, approval, deploy, rollback, auto-approval, tamper-proofing
    tests/delegate.rs 23 tests: envelope, escalation, deny, expiry, revoke, protection, proposals, silent learning
    tests/hooks.rs 16 tests: veto, never-loosen, ordering, fail-closed, redaction before the log, events and drops, config, who can add one, sandbox
    tests/codetools.rs 18 tests: edit rules, read slices, search, scope, the recursive rule, shell timeouts, python parity, the bootstrap drill

## Known limits (read before trusting it)

1. **Isolation depends on the sandbox being switched on for a plugin.** A plugin with `"sandbox"` set runs in bubblewrap: no network, and no view of the agent's own files. `agent init` sets it for `fs` only if bubblewrap is installed; without it an approved `shell_exec` is unrestricted and a hostile plugin binary could open the database files directly. Plugins the upgrade pipeline installs are always sandboxed, and `agent upgrade run` refuses without bubblewrap. The `check` plugin keeps its own namespace sandbox, which cannot be nested inside another.
2. **No provider has been tried against a live API.** Both are verified against a local stand-in for their APIs: the exact request (path, headers, body), a full multi-turn session, errors, and key handling. That shows the code does what it should, not that a particular vendor accepts it. Every model-written thing (summaries, verifier verdicts, plugins) has so far been produced by scripted models only.
3. **Verification is only as good as its evidence.** With no `check_commands` the verifier can only read files, and a verifier model can be wrong or be steered by what it reads (its output is data to the worker, and it cannot change anything, but a false `pass` completes the session). Put your real test and build commands in `check_commands`.
4. **The audit chain detects edits and mid-chain deletion, not truncation of the last rows.**
5. **Budgets are checked before each model call**, so one call can overshoot a limit, and concurrent
   sessions can overshoot the global cap by up to one call each. Wall time is per run, not across resumes.
6. **The daemon handles `agent stop` but not SIGINT or SIGTERM.** Killing it is safe, because the next
   start recovers, but running sessions are repaired instead of paused cleanly.
7. **The daemon lock checks `/proc`**, so it is Linux-only.
8. **A malformed assistant entry in a session log is skipped when rebuilding context** instead of
   failing the session. The model call that follows then usually fails and suspends it.
9. Undo copies are saved before `fs_write` overwrites a file, but there is no undo command yet.
10. A failed `agent run` (for example a missing API key) leaves its session queued. A running daemon
   will pick it up.
11. **The context estimate is bytes / 4**, not a real tokenizer. The 75% trigger leaves room for the error, but an unusual text (code, non-Latin scripts) can cost more tokens per byte. Set `context_window_tokens` below the real window if in doubt.
12. **The `model` summary strategy has only been run against the scripted provider**. A summary written by a model is also not guaranteed to be faithful; the goal, permissions and pins do not depend on it.
13. **Pins are written by the model.** A prompt-injected agent could pin a false "constraint". The gate still enforces permissions, and the permissions block in the preamble comes from the owner's grants, but a pinned note is only as trustworthy as the agent.
14. **Children run one at a time** and block their parent, so there is no parallel fan-out yet. A parent's wall-time budget includes the time its children take.
15. **A child stopped by a crash or shutdown is not resumed.** The parent is told and may spawn a new one, which starts from scratch (partial work may be on disk). `agent resume` and `requeue` refuse child sessions on purpose.
16. **The sub-agent depth rule is enforced twice** (the child is not given `agent:spawn`, and the spawn tool checks depth), but the default of 1 is the only value the tests exercise beyond 2 levels.
17. Compaction after a very large `recall` can be repeated every few steps if the model keeps recalling big outputs. The context cannot exceed 95% of the window because of the hard stop, but the model can waste budget this way; the step and token budgets bound it.
18. **The verifier's success path has only run against the scripted provider**. The verdict parser takes the last JSON object with a `verdict` field in the answer.
19. **A verifier sees only files the worker wrote through `fs_write`.** Changes made by an approved `shell_exec` are not listed; the verifier is told to look in the workspace, but may miss them.
20. **Eval `command_ok` checks run with `sh` in the throwaway workspace, not in the check sandbox.** Owner-written cases are trusted; proposed ones may only use `check_commands`.
21. **Scripted eval runs test the harness (gate, plugins, verifier flow), not the model.** Whether a prompt or model change is better is only measured by `--live` runs, which cost money and have not been run against the real API.
22. **`agent eval compare` looks at pass or fail only.** It does not flag cost or step-count growth.
23. **Verification does not wait for a pass from a human even when uncertain** (by default). A flagged session is visible in `agent status` but nothing alerts you.
24. **Silent learning has nothing it may adopt today.** The spec limits it to the lowest tier, but only
   irreversible actions ever ask for approval (read-only and reversible ones proceed on their own), so a
   request that reaches the delegate always has the highest tier. The switch and its guard exist and are
   tested, but in practice every proposal waits for you. Making it useful needs a decision: add a finer
   tier inside "needs approval", or drop the setting.
25. **A rule trusts the exact thing it names.** Approving `cargo test` approves it in every session and for every
   child agent, and it runs as your OS user, unsandboxed. Keep rules narrow, give risky ones an `expires_at`,
   and note that rules are not scoped to one session or one task.
26. **Proposals are only looked for when the delegate has to escalate, or when you run `agent delegate suggest`.**
   Only exact repeats count, so a command that changes slightly each time never becomes a proposal.
27. **The delegate cannot be fooled by text, but it can be wrong about what you meant.** It does what the rules say.
   A rule that is too broad is the owner's mistake, not something the delegate can catch.
28. **Only plugins are upgradeable.** The spec also lets the agent change its own prompts, configuration and memory.
   Those have no versioning, checks or rollback yet; this stage covers plugin code (python3 or sh scripts).
29. **The sandbox contains a plugin; it does not limit what a granted tool may do inside it.** Capabilities are
   enforced by the gate on *calls*. An installed plugin that you granted `text:shout` still has a writable
   workspace and could change files there, because the sandbox gives it the workspace. Installed plugins always
   get a writable workspace today. It cannot reach the agent's files, the network, or the rest of the machine.
   What a plugin *returns* is untrusted data like any tool output.
30. **The canary replays only recorded read-only calls**, taken from the audit log, whose arguments are stored up
   to 2000 characters. Reversible and irreversible tools are never replayed, a plugin with nondeterministic
   output will look different, and a brand-new plugin has nothing to compare with.
31. **Automatic rollback happens at deploy time**, when the suite runs again with the new version live. A plugin that
   starts failing later is not rolled back by itself; `agent upgrade rollback` is the switch.
32. **Refresh the baseline** (`agent eval run`, `agent eval baseline`) after an upgrade changes behavior on purpose,
   or later upgrades are judged against the old behavior. The gate also runs scripted cases only, never live ones.
33. **OpenAI-compatible means chat-completions with function calling.** A server or model without tool calling cannot drive this agent, and there is no fallback. Not supported: Azure OpenAI's `api-key` header and `?api-version=` URLs, streaming, the Responses API, and a `tool_choice` setting. Reasoning models may need `max_tokens_param` set to `max_completion_tokens`. A tool result's error flag becomes the text prefix `ERROR:` because the API has no such field.
34. **The bootstrapping review's open items** (a real model, tests of a new tool's own behavior, an owner notification) are listed under "The bootstrapping review".
35. **The MCP client has not been tried against a real MCP server.** Only a strict stand-in was used: it checks the
    envelope and the handshake order, pages its list, and mixes pings, unsupported requests and notifications in with
    its answers, which is what real servers do. Servers differ in small ways. Run `agent mcp inspect <name>` against each
    real one (your own, and any off-the-shelf one) before trusting it.
36. **MCP support is stdio and tools only.** Not supported: HTTP or SSE transports, resources, prompts, and server-initiated
    sampling or elicitation (those requests are declined). Image and audio results become a placeholder.
37. **Pinning detects change, not dishonesty.** A server's first description is whatever its author wrote, and a model
    reads it. Read the output of `agent mcp inspect` before you pin, and keep the capability grants narrow.
38. **Only you can add an MCP server or an event source.** The upgrade pipeline installs native tool plugins; an agent
    cannot install an MCP server or write an event source. Tool-list changes are noticed between turns, not in the
    middle of a model call.
39. **A config edit applies to new sessions, not to ones already running**, except event sources (immediately) and
    installed plugins (next turn). Grants and budgets in a running session do not change under it.

40. **The `recursive` flag is declared by the plugin**, like `scope_args`, so the gate trusts a manifest you reviewed. For a sandboxed plugin the home is hidden anyway. MCP tools cannot be marked recursive (there is no config for it yet), so do not point an MCP search tool at a folder that holds the agent's home without scoping its grant.
41. **With the default layout a recursive search cannot start at the workspace root**, because `.agent` is inside it. The model must name a subfolder. Moving the home outside the workspace removes the restriction.
42. **Read-before-edit is remembered by the plugin process.** If the host restarts a hung plugin the memory is gone and the next edit says to read the file first (it fails closed). There is no check that the file changed after it was read; the exact-text match is the only guard against editing stale content.
43. **Shell commands are limited to `--max-shell-secs` (25 by default)**, much shorter than hostmcp's 2 minutes. hostmcp's `cwd` and `description` arguments were not carried over (`cwd` would be a path the gate does not check). `fs_edit` also refuses an empty `old_string`, which hostmcp did not. The `*.{ts,tsx}` include syntax hostmcp promised but never matched now works.
44. **The Python port is a reference, not a clone.** It reads `.gitignore` only in the search folder and the workspace root, ignores negation lines, and uses Python's regex dialect. It has been compared with the built-in tools on a fixed set of inputs, not on every possible one, and has not been written by a live model: whether a model can produce it from the guide alone is the same open question as item 1 of the bootstrapping review.

45. **Hooks are not part of evals or the upgrade checks.** Evals and the pipeline's contract and canary runs start plugins without them, so a passing eval does not show that your hooks leave the agent's behavior alone. Every real session, including a verifier's, gets them.
46. **A hook is trusted code.** It sees every tool call's arguments and every result, secrets included, and runs with your privileges unless you give it a `sandbox`. A hook's deny reason is shown to the model, so keep secrets out of reasons. The `tool.before` timeout is added to every tool call's latency.
47. **`hook_guard` matches text, not meaning.** It does not resolve `..` or symlinks and cannot see what a shell will expand, so `rm -rf` has variants it will not catch. It is a seat belt. The gate and the sandbox are the walls.
48. **Events are at most once.** A crash or a full queue loses events (counted in `dropped`). Use them for notification, metrics and logs, not as a source of truth: the audit log is that.
49. **Not built:** a hook that rewrites arguments (it would have to go back through the gate and the audit log), an "ask the owner" verdict, and hooks for compaction, the system prompt or tool definitions. Sub-agent sessions share their parent's hooks.

## Threads and filters (stage 7a, 7b)

Event sources may add three optional fields to an event: `thread` (the conversation it belongs to, such as a pull
request or chat topic), `kind` and `sender`. The core stores the thread with the source's name in front
(`chat:pr/1`), so a source can only ever name threads of its own. A source that sends none of them works as before.

`filters` in `config.json` are owner-written rules applied before any model sees an event. The first matching rule
wins; every matcher that is set (`source`, `kind`, `senders`, `thread_prefix`) must match; a rule with no matcher
matches everything. `action` is `ignore` (dropped and counted, nothing else kept), `candidate` or `explicit_only`
(admitted, and recorded for the Router in stage 7c). An event that matches nothing is admitted as `explicit_only`.
With no `filters` at all, every event is admitted exactly as before. Admitted events are written to the audit log
with the rule that admitted them. Edits to `filters` apply while the daemon runs.

```json
"filters": [
  { "id": "bots", "kind": "bot", "action": "ignore" },
  { "id": "mine", "senders": ["me"], "action": "candidate" }
]
```

## The Router (stages 7c to 7e)

Off by default. With `router.enabled` false, every event becomes its own session exactly as before.

With it on, admitted events (after the filters) go to a **Router** inbox instead of becoming sessions. The Router is one
resident, lightweight session per home with its own slot (it never counts against `max_concurrent_sessions`) and its own
daily cost cap (`router.daily_cost_cap`, UTC day, on top of the global caps). Each step it sees up to `router.max_batch`
events, oldest first, as one block. Every event is wrapped in `<untrusted_event>` tags with its id, source, kind, sender,
thread and the filter's verdict (`candidate` or `explicit_only`). The Router decides, and only the Router speaks to you.

The Router has no execution tools. Its template (`agents.router`, or a built-in one) may list only `router:*` capabilities,
and the config is refused if it lists anything else. The runner checks again before every Router run. Its tools:

- `dispatch_task { task, template, thread, previous }` starts a Worker from one of your templates. The Router names a template and a
  task and nothing else. The Worker holds the template's capabilities **cut down to your own grants** (tier and scope from
  your grant). `thread`, when given, must be a thread that exists; the Worker is subscribed to it. At most
  `router.max_open_dispatches` dispatched Workers may be open. `previous` (an `agent-N` that has ended) makes the new Worker's
  task carry a pointer to that session and its last result, as untrusted data. A finished session is never resumed.
- `reply { channel, text }` writes to you. The only channel is `terminal`; read it with `agent replies`.
- `task_status { handle }` summarises a Worker the Router dispatched. `cancel_task { handle }` exists only if you add
  `router:cancel` to the Router template.
- `subscribe { handle, thread }`, `unsubscribe_worker { handle, thread }` and `link_threads { a, b }` (capability
  `router:route`, in the built-in template) change who sees an event and nothing else. The thread must already exist, and the
  Worker must be a running one the Router dispatched.
- `recall_object { id, offset }` opens an event (`event-N`), a Worker (`agent-N`) or a thread (its name as shown) and lists the ids
  next to it: for an event its text (paged at 8000 characters), thread, the events before and after it, the Workers following the
  thread and whether it went straight to one; for a thread its followers, links and newest events; for a Worker what `task_status`
  says plus what it follows. Read-only, under `core:recall`, offered to the Router only. Events in a batch already carry `prev` and
  `followers` ids.
- `pin` and `recall`, as for any session.

A dispatched Worker is an ordinary session (own context, budget and plugin processes) that never addresses you. It gets a
`report { text }` tool (capped at 2000 characters), and when it ends the core reports how it ended. Both reach the Router
as events on the Worker's thread. Only templates named in `router.template` may carry `router:*` capabilities.

**Direct routing (7d).** An event on a thread that a *live* Worker (queued or running) follows, or on a thread linked to one it
follows (one hop, never transitive), goes to that Worker's mailbox with no Router model call. The Router still sees it, listed as
an `observed_event` with the Workers it went to. Observations never start a Router step: they ride along with the next batch,
and at most 200 unshown ones are kept. A Worker that is finished, suspended, failed or interrupted is not live, so its thread's
events go to the Router, which can dispatch new work. Mailbox events are put in front of the Worker once, in order, at the top of
its next turn (before a model call, never during one), wrapped as untrusted. When a Worker stops, or stops following a thread,
whatever it had not seen goes back to the Router as a decision. A Worker has two more tools: `unsubscribe { thread }` and
`handoff { reason }`, which gives up all its threads and tells the Router why. Routing is not authority: none of this changes any
grant.

```json
"router": { "enabled": true, "template": "router", "max_batch": 10, "daily_cost_cap": 2.0,
            "max_open_dispatches": 8, "policy": "Act on bug reports. Ignore chatter." },
"agents": { "coder": { "description": "reads and edits code",
                       "grants": [{ "capability": "fs:read" }, { "capability": "fs:write" }] } }
```

**Crashes and outages.** Taking events from the inbox and writing them into the Router's log is one transaction, so an event is
either still queued or already in the log the Router resumes from. A Router step cut off by a crash or a shutdown resumes on
the next start. If the Router's model is down, a capped Router waits, and events stay queued; plain sessions keep running.
After a failed step the daemon waits 30 seconds before trying again.

**Rollover (7e).** When compaction cannot bring the Router's context under the hard limit, the Router does not suspend. In one
transaction the old session is closed (status `closed`) and a new Router session is born holding a handoff note: why, the Router's
pins (also carried into the new log, so they survive the next rollover), the Workers still open with their threads and the first
200 characters of their tasks, and the last batch it was working on, clipped, with every event id in it so each can be opened whole
with `recall_object`. The unshown inbox and the mailboxes are untouched, and the daily cost cap sums over all Router sessions. If
the fresh session would itself be over the compaction threshold (the prompt and tools alone fill the window), rolling over would only
repeat, so the Router suspends as before.

**Not built yet** (later stage): speculative background work (7g). A lighter model for the Router is not yet selectable: the
provider takes no per-template model. A thread link cannot be removed by an agent, and there is no owner command for it yet.

## Scheduler, notifier and Watchdog (stage 7f)

All of it is off until you configure it. With none of the keys below, behavior is exactly as in 7e.

```json
"schedules": [ { "id": "watchdog", "cron": "*/10 * * * *", "template": "watchdog" },
               { "id": "nightly",  "cron": "0 3 * * 1-5",  "template": "coder" } ],
"watchdog":  { "daily_cost_cap": 0.5, "repeat_after_secs": 21600, "stall_after_secs": 900 },
"notify":    { "sink": { "name": "file", "command": "target/debug/notify_file", "args": ["/var/log/agent-notices.jsonl"] },
               "timeout_secs": 10 }
```

**Scheduler.** Five-field cron: numbers, `*`, `*/n`, lists and ranges, nothing else (names, `?`, `L`, `a-b/n` and `@daily` are refused
when the file is read, like any misspelled filter or hook). Evaluated in UTC. A schedule fires for the minute it matches and never
again for it: the last slot is stored in the database, so a restart cannot run it twice. There is no back-fill: a daemon that was
down at 03:00 does not run the 03:00 job at 03:40. A schedule is skipped while its previous run is still going. Every decision
(`fired`, `skipped`) is in the audit log. `template` is an owner template (a Worker with the template's grants cut down to yours) or
the Watchdog. `agent schedules` shows each schedule and when it last ran.

**Notifier.** Notices go to a durable outbox (the `notices` table), so nothing is lost while a sink is down. Four kinds: an approval
is waiting (facts only: tool, capability, tier, never its arguments), a session finished `[unverified]`, a Worker suspended or
failed, and a Watchdog finding. The terminal route is built in: `agent notices` lists them and `agent daemon` prints them as they
appear. The optional sink is an out-of-process program speaking JSON lines like a hook: it receives `{"id":N,"notice":{...}}` and
answers `{"id":N,"ok":true}`. A notice is marked sent only after that acknowledgement, so delivery is at least once and the sink
dedupes on `id`. A round that leaves notices unacknowledged is retried after ten seconds. `notify_file` is a ready sink that appends
lines to a file, dedupes by `id`, and doubles as the test sink.

**Watchdog.** A scheduled, read-only session with its own slot (it never takes a Worker slot and a Worker slot never takes it). It
holds `watchdog:inspect`, `watchdog:notify` and `core:recall` over its own log, and nothing else: no file, execution or spawn tool,
and no way to cancel, approve or edit. `inspect` returns session status, step counts, time since each session's last log entry
(measured by the core, flagged against `stall_after_secs`), sessions waiting for an approval (not counted as stalled), open
approvals, the Router's backlog, and plugin, source and sink health; goals, log excerpts and error text come wrapped as untrusted
data. `notify` writes one finding to the outbox; an identical one (same subject, same sessions) repeats at most once per
`repeat_after_secs`. The Watchdog has its own daily cost cap, apart from the Router's; a run that cannot start because of it is
closed at once and you get one notice that nothing is watching. A run that fails to finish also sends one. Only the template named in
`watchdog.template` may hold `watchdog:*` capabilities, only those, and an owner grant may not list them: the config is refused
otherwise, and the runner refuses to run the Watchdog with anything more.

**Health.** A small `health` table (`agent health`) records, per component, the last success and the failures since: plugins (fed
from tool calls, so a timeout or a crash counts and a tool's own error does not), event sources (a source that will not start or
whose process exits; it counts as working again only after staying up ten seconds) and the sink. This is how the Watchdog sees a
dead source or a plugin that keeps failing.

**Ask the Watchdog.** `agent ask-watchdog "why is session 7 stuck"` runs the same read-only session in the terminal with your
question and prints its answer. It uses the same grants, prompt and daily cap.

Known limits 52. **The Watchdog is a model judging progress and can be wrong.** It only notifies, so a mistake costs attention, not
damage. The stall threshold is the core's arithmetic; whether a quiet Worker is stuck or just thinking is the model's call.
53. **A sink is not sandboxed by the core.** It starts with an empty environment and no handle to the stores, but it is a program you
named; wrap its command in your own sandbox if it needs one. 54. **A flushed backlog.** Notices wait in the outbox when no sink is
configured; adding a sink later sends all of them. 55. **Scheduled Workers count as dispatched Workers** for the Router's
`max_open_dispatches` and `task_status`. 56. **Health is fed from the runner, not the plugin host**, so a plugin that fails only
between sessions (a crash while idle) is noticed at its next call.

Known limits 50. **The Router is the most exposed component.** It reads every channel. Wrapping and near-zero authority reduce
the risk of prompt injection but cannot remove it: a hostile message can still mislead a dispatch, so keep templates narrow and
`max_open_dispatches` low. 51. **A Worker's task text is written by the Router**, so it can carry whatever a hostile event
persuaded the Router to say. The Worker's powers are still only the template's, narrowed.
