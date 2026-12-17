# Pluggable roadmap: filling the core tool set on jyasuu/agent

Base: jyasuu/agent @ 18623a9. Target: the 146 raw functions from the Muse
("奶茶") inventory, excluding avatar, artifact, browser, shopping, social,
ui, wallet, widget, travel (53 functions) — those mount via MCP.

## Non-negotiable: everything pluggable

1. **Core stays governance only**: agent loop, permission gate, audit log,
   session log, budgets, compaction, sub-agents, router, scheduler, hooks,
   verifier, evals, upgrade pipeline, plugin host, MCP client. No product
   capability is hardcoded into the Rust core.
2. **Every capability is a plugin folder** `plugins/<name>/` with
   `plugin.json` (manifest: tools, capabilities, scope_args) + entry script
   (python3/sh, stdlib only), or an external MCP server registered in config.
3. **Owner grants decide**: a tool with no grant for its capability is hidden
   and denied. Capabilities are `area:read` / `area:write` style; authority
   capabilities (`upgrade:`, `grant:`, `permission:`, `policy:`) can never be
   claimed by a plugin.
4. **Sandboxed by default**: bubblewrap, no network unless the owner flips
   `network: true`, agent home hidden. State lives in
   `workspace/agent-state/<plugin>.db`, owned by the plugin (schema +
   migrations inside the plugin), exportable as JSON, removable without
   touching core.
5. **Hot reload + upgrade pipeline**: new/changed plugins take effect next
   turn; agent-proposed plugins go through static checks, contract tests,
   eval gate, canary, owner approval, versioned deploy/rollback.
6. **Contract tests per plugin**: manifest matches plugin.json, unknown tool
   is an error not a crash, malformed input does not kill it, empty args get
   an answer, exits when stdin closes.
7. **Naming**: tools are `<namespace>_<function>` to mirror the Muse
   inventory (e.g. `memory_search`, `tracking_create`), so the mapping from
   the 146 functions is auditable one-to-one.

## Already covered by the base

| Muse namespace | Base equivalent |
|---|---|
| muse exec/read/write/edit | fs plugin (`fs_read/edit/glob/grep/tree`, `shell_exec`) |
| subagent (5) | `spawn_agent` + templates + background join/cancel |
| cron (9) | scheduler (stage 7f) |
| hooks (10) | hooks (tool.before/after/event, tighten-only) |
| permissions (4) | gate + approval queue + delegate rules |
| tool_search (1) | MCP tool list + hot reload + pinning |
| chat / company_conversation (13) | threads, mailbox, Router (partial) |

## Phases (each phase = one or more plugins, independently removable)

### Phase 1 — state plugin (`plugins/state/`)
Long-term memory, todo, tracking, goals. Covers muse.memory_* (3),
forget (2), todo (1), tracking (10), user_goal (11) = 27 functions.
SQLite in `workspace/agent-state/state.db`. Capabilities: `memory:read/write`,
`state:read/write`.

### Phase 2 — info plugins
`map` (3) via an MCP server or a network-enabled plugin; `media` (3)
generation via MCP (needs an external API); `idea` (5) and `feed` (13) as
state-backed plugins on top of Phase 1 storage conventions.

### Phase 3 — comms adapters
`chat` remainder + `company_conversation` as event-source + reply-channel
plugins feeding the Router; each messaging platform is its own plugin.

### Phase 4 — system plugins
`process` (7) persistent PTY sessions, `trash` (3), `credentials` (4) vault
(encrypted at rest, owner key, never in model context), `device` (4).

### Phase 5 — product plugins
`proactivity` (1), `onboarding` (2), `ads` (1), `traveler_details` (2,
vault-backed), `workflow` (14) — deterministic multi-agent orchestration.
Workflow is the one item that may need a new core extension point (a plugin
type that can request spawns through the gate), because a plain tool plugin
cannot spawn agents. Design that interface before building it; do not
hardcode workflow into core.

## Open blockers

- No Rust toolchain on this machine yet (cargo/rustc absent): core cannot be
  built or `cargo test` run until installed. Python plugins can be built and
  contract-tested now.
- Upstream repo has no LICENSE file: fine for local experimentation, must be
  resolved before any redistribution.
- No model API key configured: live runs untested upstream too; scripted
  provider + eval suite first.

## Status 2026-12-17

All phases implemented as pluggable plugins: state, feed, idea, process,
trash, vault, adapters, meta, workflow, ops, chat. Coverage 146/146
(`tools/coverage.py`, derived from manifests), fake-API verification
42 cases / 256 steps, every plugin tool exercised
(`tests/fake_api/run_cases.py`). Remaining: build the Rust core
(toolchain), connect real providers behind the adapter interface,
resolve upstream licensing before redistribution.

## 狀態更新（2026-12-17 mock 對話 + Rust build）

- Mock 對話驗證：`tests/mock_conversations/run_mock.py`，6 段多輪對話、27 個工具、9 個 plugin 路由共用狀態，全部 PASS；過程中修了 8 個 plugin 的中文 JSON 跳脫（ensure_ascii=False）。
- Rust toolchain 已安裝（rustc/cargo 1.100.1，~/.cargo/bin）。`cargo build` 成功。
- `cargo test` 初跑 316 passed / 39 failed，失敗全屬 sandbox 相關套件：此 VM 禁止在 user namespace 掛載 /proc（bwrap: Can't mount proc: Operation not permitted）。
- 修法（核心唯一改動，`src/sandbox.rs`）：啟動時 probe 一次 /proc 是否可掛，不可掛時改用空 tmpfs /proc（隱藏更多，不放寬隔離）。
- 修後 `cargo test --no-fail-fast`：**355 passed / 0 failed**。
- 尚未做：真模型 session（binary 無 scripted provider 設定，eval 為 scripted cases）；fork 仍未 commit。

## 狀態更新（2026-12-17 核心接線）

- 核心新增 scripted provider 入口：`model.provider="scripted"` + `model.script_file`
  （JSON 固定回應：text / tool+input / content blocks），binary 可在無真模型下跑 session。
  改動：src/config.rs（script_file 欄位）、src/provider.rs（from_file）。
- `tools/core_session_demo.py`：產生 config 註冊全部 11 個 plugin、37 個 capability grants，
  以 scripted script 跑真 session：memory_context → memory_save → memory_search（改寫查詢）
  → goal_create → cron_add → process_start，全部經核心 gate，audit log 每步 allowed+executed，
  session_log 15 筆、spend 7 筆，exit 0。
- Gate 拒絕驗證：移除 memory:write grant 後，memory_save 被 DENIED（audit: denied，
  tool_result is_error），session 繼續完成不崩潰。
- cargo test 重跑全綠（見當日紀錄）。
- 仍未接：cron/hooks/permissions 的 plugin 狀態與核心執行路徑（BEHAVIOR-FIDELITY.md 下一條縫）；
  真模型 provider 未驗。

## 狀態更新（2026-12-17 cron/hooks/permissions 接線）

- `tools/ops_bridge.py`：把 ops plugin 狀態同步進核心 config（daemon 會 hot-reload）：
  cron_jobs → schedules + agents["ops-<id>"] template（task 進 system_prompt）；
  approved permissions → config grants（read_only 預核准），denied → 移除 capability；
  hooks → 一個 ops-guard hook entry。Bridge 管理的條目記在 home/ops-bridge.json，
  owner config 不被覆蓋；移除 bridge 條目即還原，核心零改動。
- `plugins/ops/hook_guard.py`：核心 tool.before hook 程式，每次呼叫即時讀 ops.json，
  hooks_add 新增的 deny 立即生效，不需重啟。只收緊不放寬。
- 驗證 `tools/ops_wiring_demo.py` 全過：base config 無 memory:write，
  bridged grant 放行正常 memory_save；含 secret 的被 hook DENIED（真執行路徑）；
  daemon 依 bridged cron schedule 真的 fire session 並執行完成（audit: schedule fired）。
- 邊界：cron/permissions 變更需跑一次 bridge sync 才進 config（daemon 之後 hot-reload）；
  hooks 是即時的。cron_run/hooks_dry_run 仍是本地模擬工具。
