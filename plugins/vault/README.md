# vault plugin

Pluggable credentials / traveler / onboarding / proactivity tools (9).
Stdlib-only Python; state in `$AGENT_PLUGIN_STATE_DIR/vault.json`
(default `agent-state/`), mode `0600`.

Security: never stores or returns secret values. `credentials_request_*`
and `traveler_request` only create pending secure-card request records and
return a request id; secret-looking arguments are dropped and reported by
field name. `credentials_list` / `traveler_list` return metadata only
(which fields are present, never their values).

Grants: `credentials:read/write`, `traveler:read/write`,
`onboarding:write`, `proactivity:write`.

Tests: `tests/fake_api/cases_vault.json` via
`tests/fake_api/run_cases.py` `run_suite`.
