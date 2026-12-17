# ops plugin

Pluggable cron, hooks, permissions and tool_search tools (24 tools),
turning the base's config-level scheduler/hooks/gate/deferred-loading into
tool-for-tool equivalents. Stdlib-only Python; state in
`$AGENT_PLUGIN_STATE_DIR/ops.json` (default `agent-state/`).

Cron runs and hook verdicts are simulated locally and recorded (runs, logs,
permission history) for audit; no live API is called. Capabilities:
`cron:read/write`, `hooks:read/write`, `permissions:read/write`,
`tools:read` — owner grants in config decide access.

Tests: fake-API cases in `tests/fake_api/cases_ops.json`, run via
`tests/fake_api/run_cases.py` (`run_suite`).
