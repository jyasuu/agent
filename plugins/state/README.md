# state plugin

Pluggable long-term memory, todo, tracking and goals (29 tools).
Stdlib-only Python; state in `workspace/agent-state/state.db`.

Register in `.agent/config.json` (owner-written; grants decide access):

```json
{
  "plugins": [
    { "name": "state", "command": "python3",
      "args": ["plugins/state/plugin.py"],
      "sandbox": { "workspace_readonly": false } }
  ],
  "grants": [
    { "capability": "memory:read",  "tier": "read_only" },
    { "capability": "memory:write", "tier": "reversible" },
    { "capability": "state:read",   "tier": "read_only" },
    { "capability": "state:write",  "tier": "reversible" }
  ]
}
```

Remove the plugin entry and its grants to uninstall; delete
`agent-state/state.db` to erase its data. Core needs no change either way.

Tests: `python3 tests/state_plugin_contract.py`
