# chat plugin

Pluggable chats, messages, messaging connections, decision-gated company
conversations, and two-phase forget (15 tools). Stdlib-only Python; own
state in `$AGENT_PLUGIN_STATE_DIR/chat.db` (default `agent-state/chat.db`).

`forget_plan` / `forget_confirm` scan and delete the state plugin's
memories table in `$AGENT_STATE_DB` (default `agent-state/state.db`):
plan records matches without deleting; confirm deletes exactly that plan.

Messages sent to a `kind="company"` chat are stored `pending` until
`company_authorize_message` sends or declines them; `company_close` ends
the conversation with pending messages unsent.

Register in `.agent/config.json` (owner-written; grants decide access):

```json
{
  "plugins": [
    { "name": "chat", "command": "python3",
      "args": ["plugins/chat/plugin.py"],
      "sandbox": { "workspace_readonly": false } }
  ],
  "grants": [
    { "capability": "chat:read",     "tier": "read_only" },
    { "capability": "chat:write",    "tier": "reversible" },
    { "capability": "company:write", "tier": "irreversible" },
    { "capability": "memory:write",  "tier": "reversible" }
  ]
}
```

Remove the plugin entry and its grants to uninstall; delete
`agent-state/chat.db` to erase its data. Core needs no change either way.

Tests: `tests/fake_api/cases_chat.json` via `run_cases.run_suite`
(the forget case's `setup` seed must be applied to `$AGENT_STATE_DB` first).
