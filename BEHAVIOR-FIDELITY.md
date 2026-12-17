# 行為保真度稽核（介面等價 ≠ 行為等價）

日期：2026-12-17。方法：逐 plugin 讀實作，問同一個問題——
「工具存在，但奶茶那邊的**特性**（自動發生、強制執行、模型生成、外部世界）
在這裡是真的、模擬的、還是缺席的？」記憶三層補齊後，用同一把尺量其餘部分。

結論先行：146/146 是介面覆蓋。行為層最大的共同缺口不是某個 plugin，
而是**plugin 狀態與核心執行路徑沒有接線**——cron/hooks/permissions/proactivity
都把狀態存在自己的 JSON/SQLite 裡，核心的 scheduler、gate、hooks 讀的是
config，兩邊互不相認。**2026-12-17 已接線**：tools/ops_bridge.py 同步
cron/permissions 進 config（daemon hot-reload），hook_guard.py 即時讀 ops.json
在 tool.before 強制 deny；ops_wiring_demo.py 驗證三者都在真執行路徑生效。
proactivity 仍無引擎。

## 分級

- **真**：行為本身成立，不靠假資料。
- **模擬**：回傳形狀正確，內容是模板/fake/pending，永遠不會完成。
- **缺席**：特性不存在，只有狀態儲存。

## 逐項

| 區域 | 介面 | 行為 | 缺口 |
|---|---|---|---|
| memory（state） | 真 | 大部分真 | BM25+同義詞表非 embedding；萃取是關鍵詞啟發式；`memory_context` 需外部主動注入 |
| todo/tracking/goal（state） | 真 | CRUD 真，產品行為缺席 | briefing 只存 title 不生成內容；無 watch 觸發、無 momentum/主動跟進 |
| process / trash | 真 | 真 | 少數完全成立的：真的管子程序、真的搬檔案 |
| cron（ops） | 真 | **模擬** | `cron_run` 回 `"simulated run: …"`，task 不執行；沒有 daemon 依排程觸發；與核心 `schedule.rs`（config 定義、真的會 fire）是兩套互不相通的系統 |
| hooks（ops） | 真 | **缺席（強制力）** | verdict 只在手動 `hooks_run` 時計算；工具執行路徑不查它，deny 擋不下任何呼叫。核心有自己的 hooks 機制，同樣未接 plugin 狀態 |
| permissions（ops） | 真 | **缺席（強制力）** | grants 存在 ops.json，沒有任何檢查點讀它；核心 gate 用 config grants。preapprove 批准了也不會放行任何事 |
| proactivity（vault） | 真 | **缺席（引擎）** | 只有 settings 儲存。沒有「對話安靜後回顧」、沒有定時 look、沒有 handoff——也就是產生這份稽核的那個機制本身不存在 |
| feed | 真 | 模擬 | `feed_regenerate` 是字串模板（"X briefing 1.1" + prompt 原文），無模型生成、無個人化、無排程 |
| idea | 真 | 模擬 | 固定 4 項 starters 目錄 + seed，無生成、無依使用者脈絡的推薦 |
| workflow | 真 | 部分真 | JSON steps（set/append/echo/sleep/fail）真的執行，但不能 spawn subagent、不能平行、不能呼叫其他工具——奶茶的 workflow 本質是「程式化的多代理編排」，這裡是確定性腳本引擎 |
| chat / company | 真 | 本地模擬 | 訊息存本地 DB，沒有另一端的人或代理會回；company pending/authorize 狀態機是真的，但「送出」不離開這台機器 |
| vault（credentials/traveler） | 真 | 模擬 | pending card 永遠不會被填、永遠不 resolve；安全性質（secret 不經手）是真的，功能閉環不存在 |
| adapters（map/media/ads/device） | 真 | 模擬（已標記） | deterministic fake provider，`provider:"fake"`；media 真的寫檔但內容是 SVG/placeholder |
| meta | 真 | 混合 | skill/connector search 是內建清單+掃 plugin.json；visual grounding fake（已標記）；options/react 等回 intent 紀錄，無 host 渲染 |
| subagent（底座） | 真 | 核心真、未整合驗證 | 核心有 narrowed sub-agent 且 cargo test 覆蓋，但我們的 plugin 從未被核心 binary 載入跑過 session（TEST-COVERAGE.md 已記 0% 的縫） |

## 排序：先補哪個最有價值

1. **核心接線（scripted provider + plugin 註冊進 config）**：一次解開
   subagent×plugin、hooks 強制力、cron 真觸發三條縫的驗證前提。
   沒有這步，其餘補強都只能在 plugin 協議層自證。
2. **cron/hooks/permissions 接核心**：讓 plugin 寫的狀態被核心
   scheduler/gate/hooks 讀取（或反過來，plugin 改寫 config）。
   這是「模擬→真」落差最大的一組。
3. **proactivity 引擎**：after-conversation 回顧 + 定時 look + handoff，
   本質是排程 + prompt 協議，可用 cron 接線後的機制承載。
4. **feed/idea/workflow 的模型生成**：需要真模型 provider，
   與 adapters 接真 API 同屬「等外部依賴」類。

## 誠實邊界

- 本稽核是讀碼判定，未逐項跑探針；cron simulated、feed 模板、
  permissions 無檢查點三項是直接讀到實作確認的。
- 「奶茶那邊的特性」以對話中已揭露的行為為準（常駐注入、主動檢索、
  背景整理、proactive handoff 等），未揭露的產品內部行為不在比較範圍。
