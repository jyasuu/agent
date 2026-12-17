# meta plugin

Pluggable `muse.*` meta tools (11): connector/skill catalog search
(built-in lists + local `plugins/*/plugin.json` scan), options/reaction/
skip/nothing intent records, preference offer + save, session status,
read-only SELECT via `muse_db`, and visual grounding via a marked fake
provider (deterministic coordinates, `"fake": true`).

Stdlib-only Python; state in `AGENT_PLUGIN_STATE_DIR` (default
`agent-state/`), `meta.db`. Capabilities: `meta:read`, `meta:write`.

Tests: fake-API suite `tests/fake_api/cases_meta.json` via `run_suite`.
