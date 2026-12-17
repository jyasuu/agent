# workflow plugin

Pluggable deterministic workflows (14 tools): create/view/list/update/delete
definitions (JSON steps: `set`, `append`, `echo`, `sleep_ms`, `fail`, with
`$var` substitution), synchronous `workflow_launch`, background
`workflow_launch_async` on a thread, pause/resume/stop/stop_agent via flags
checked between steps, run records with variables + log, and
`workflow_save_run` snapshots.

Stdlib-only Python; state in `AGENT_PLUGIN_STATE_DIR` (default
`agent-state/`), `workflow.db`. Capabilities: `workflow:read`,
`workflow:write`, `workflow:run`.

Tests: fake-API suite `tests/fake_api/cases_workflow.json` via `run_suite`.
