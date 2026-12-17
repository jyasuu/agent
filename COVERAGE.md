# Capability replication coverage

Target: 146 functions (199 inventory minus 53 MCP-mounted: artifact, avatar, browser, shopping, social, travel, ui, wallet, widget).

- Full replication: **146/146 (100.0%)**
- Base equivalents (jyasuu/agent): **9**
- Pluggable plugin tools: **137** mapped of 144 plugin tools (extras: goal_create_briefing, memory_context, memory_extract, memory_forget, memory_save, process_start, todo_list)
- Missing: **0**
- Fake-API verification: 45 cases / 272 steps, every plugin tool exercised (`python3 tests/fake_api/run_cases.py`)
- Mock-conversation verification: 6 multi-turn conversations, 27 tools, 9 plugins routed with shared state (`python3 tests/mock_conversations/run_mock.py`)
- Rust core: cargo build OK; cargo test 355 passed / 0 failed (2026-12-17, after sandbox /proc fallback in src/sandbox.rs)
- Caveat: adapters (map/media/ads/device) and visual grounding run on a deterministic fake provider until a real API is connected.

| Namespace | Total | Base | Plugin | Missing |
|---|---|---|---|---|
| ads | 1 | 0 | 1 | 0 |
| chat | 11 | 0 | 11 | 0 |
| company_conversation | 2 | 0 | 2 | 0 |
| credentials | 4 | 0 | 4 | 0 |
| cron | 9 | 0 | 9 | 0 |
| device | 4 | 0 | 4 | 0 |
| feed | 13 | 0 | 13 | 0 |
| forget | 2 | 0 | 2 | 0 |
| hooks | 10 | 0 | 10 | 0 |
| idea | 5 | 0 | 5 | 0 |
| map | 3 | 0 | 3 | 0 |
| media | 3 | 0 | 3 | 0 |
| muse | 18 | 4 | 14 | 0 |
| onboarding | 2 | 0 | 2 | 0 |
| permissions | 4 | 0 | 4 | 0 |
| proactivity | 1 | 0 | 1 | 0 |
| process | 7 | 0 | 7 | 0 |
| subagent | 5 | 5 | 0 | 0 |
| todo | 1 | 0 | 1 | 0 |
| tool_search | 1 | 0 | 1 | 0 |
| tracking | 10 | 0 | 10 | 0 |
| trash | 3 | 0 | 3 | 0 |
| traveler_details | 2 | 0 | 2 | 0 |
| user_goal | 11 | 0 | 11 | 0 |
| workflow | 14 | 0 | 14 | 0 |

Regenerate: `python3 tools/coverage.py`
