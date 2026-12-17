# adapters plugin

Pluggable map / media / ads / device tools (11 tools). Stdlib-only Python.
No live API is connected: a deterministic fake provider answers every tool
and every response is marked `provider: "fake"`, so coverage reports can
distinguish replicated-but-faked from live. Media tools really write files
(SVG for icon/image, a metadata placeholder for video) under
`AGENT_PLUGIN_STATE_DIR` (default `agent-state/`), device pairing state is
kept in `devices.json` there.

To go live, implement the `FakeProvider` method surface against a real API,
register it in `PROVIDERS`, and select it with `AGENT_ADAPTERS_PROVIDER`.
Tool names, schemas and capabilities do not change.

Register in `.agent/config.json` (owner-written; grants decide access):

```json
{
  "plugins": [
    { "name": "adapters", "command": "python3",
      "args": ["plugins/adapters/plugin.py"],
      "sandbox": { "workspace_readonly": false } }
  ],
  "grants": [
    { "capability": "map:read",     "tier": "read_only" },
    { "capability": "media:write",  "tier": "reversible" },
    { "capability": "ads:read",     "tier": "read_only" },
    { "capability": "device:read",  "tier": "read_only" },
    { "capability": "device:write", "tier": "reversible" }
  ]
}
```

Remove the plugin entry and its grants to uninstall; core needs no change.

Tests: `tests/fake_api/cases_adapters.json` via `tests/fake_api/run_cases.py`
