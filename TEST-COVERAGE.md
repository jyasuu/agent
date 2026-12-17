# 測試覆蓋率評估（2026-12-17）

## 工具層（plugin）

- 工具覆蓋：**142/142（100%）**，11 個 plugin 每個工具都被 fake API case 實際執行
- Fake API：42 cases / 256 steps / 518 個 expect 斷言；錯誤路徑 40 steps（16%）
- 深度警告：76 個工具只被呼叫 1 次，中位數 1 次，最大值 9 次。廣度滿分，深度偏淺
- Mock 對話：6 段 / 16 turns / 27 個工具跨 plugin 串聯
- Python 行覆蓋（coverage.py，fake+mock+contract 合併）：**92%**（2022 stmts，miss 157）
  - 最弱：process 85%、chat 89%、ops 90%、workflow 91%
  - 最強：feed 98%、state 97%、vault 96%

## 核心層（Rust）

- cargo test：**355 passed / 0 failed**（21 個整合套件 348 + lib unit 7）
- 行覆蓋（cargo-llvm-cov）：總計 **77.3%**，但含 main.rs 與 5 個 bin（0%，CLI 入口未測）
- 排除 main.rs + bin 後的 library 行覆蓋：**90.9%**（7490 行，miss 679）；函式覆蓋 91.2%
- 最弱模組：source.rs 78%、modelcheck.rs 81%、daemon.rs 84%、compact.rs 85%、delegate.rs 86%
- 最強：gate.rs 98%、config.rs 95%、store.rs 95%、sandbox.rs 94%（含本次 /proc fallback）

## 完全未覆蓋（0%）

1. **核心 binary 載入我們的 11 個 plugin 跑真 session**：plugin 只在協議層驗過，
   核心的 gate/grants/sandbox 與 plugin 的整合未驗（binary 無 scripted provider 入口）
2. **真模型**：provider 只用 scripted model 測過，Anthropic/OpenAI 真 API 未驗
3. **真外部 API**：adapters/visual grounding 是 fake provider
4. **真 MCP server**：mcp 套件用的是假 server
5. **main.rs CLI**：627 行 0%（init/run/daemon/status 等指令入口）
6. **語意等價**：feed/idea/chat 是本地等價實作，與 Muse 雲端行為的差異無法用現有測試量測

## 評估

- 廣度：工具 100%、核心模組 91% 行覆蓋，屬於高覆蓋
- 深度：plugin 工具中位數只測 1 次、錯誤路徑 16%，邊界條件（併發、重啟持久化、
  大量資料、逾時）大多未測
- 最大風險不在行覆蓋率，而在整合縫：核心↔plugin、模型↔工具、plugin↔真 API
  三條縫目前都是假的或沒接上

## 補強優先序

1. scripted provider 入口 → 核心真 session 載入全部 plugin（補最大縫）
2. main.rs CLI smoke tests（627 行 0% → 至少指令分派）
3. plugin 深度：每個工具至少 1 成功 + 1 錯誤 + 1 邊界
4. 接一個真 API 驗 adapters provider 替換
