# Dark Factory PDF 簡報草稿

狀態：已以真實 stage 結果修訂（台北 2026-12-20 17:24），PDF 待重產，room 與 usage 官方匯出仍待補，不填推測數字

## 標題（80 字內）

Dark Factory：讓多個 agent 分工規劃、建造與驗證交付

## 摘要（280 字內）

Dark Factory 把一項交付拆給 planner、builder、checker 三個角色：planner 定義範圍與驗收條件，builder 依計畫產出並留下自檢紀錄，checker 獨立檢查並退回不合格項目，修正後重新送檢；全程在 BAND room 內交接並留存紀錄，讓產出可回溯、可驗證，而不是單一 agent 做完就交

## 簡報結構（四軸）

### 軸一 Factory：工廠如何運作

- 三個角色與各自 mandate：planner、builder、checker，設定載於 `mandates/` 三檔
- 工作流：計畫、產出、檢查、修正循環、整理交件包
- 階段劃分：stage-1 至 stage-4 的內容與各自產出
- 驗證關卡：harness check 與 isolated run 的目的與通過條件
- 實際結果：Stage 1 至 4 全 accepted/PASS，commit cf49625、6b5a042、cbcdd1a、ef1030a，Builder tests 13/15/12/13，Checker probes 全 PASS，Stage 4 Quarter-Loss 4810 對 9530
- isolated run：Stage 4 server GET /health HTTP 200，live Docker 未驗證（daemon 未啟動）

### 軸二 Exposure：過程如何被看見與回溯

- BAND room 內的交接紀錄：誰在何時把什麼交給誰
- room 證據與 usage 證據的存放方式：`room.json` 與 `usage.json`
- 未完成與未驗證項目的明示方式，不以完成的外觀包裝
- 交接時間軸：Stage 1 accepted 15:43、Stage 2 16:12、Stage 3 16:44 前、Stage 4 Checker PASS 17:14（台北 2026-12-20）
- 待補：官方 room.json 與 usage.json 匯出

### 軸三 Teamwork：角色如何協作

- 交接規則：交接物自包含、註明輸入與輸出、明列未驗證項
- 退回與修正循環：checker 只判定與給理由，builder 修正後重新送檢
- 範圍紀律：builder 不自行擴大範圍，計畫外問題回報 planner
- 實際協作：每段 Checker 獨立 black-box probes 加 forced-kill durability，前段 zero diff 才解鎖下一段，本輪無退回重做紀錄

### 軸四 App：最終交付物

- 交付物本體與其使用方式
- 交付物如何對照驗收條件逐項通過
- 公開 repo 連結與取得方式
- 交付物：stage-4/ 零依賴 Node 24 服務，21 條 HTTP routes，dashboard 零外部請求
- 待補：公開 repo 連結與 YouTube 影片

## 產出 PDF 前待辦

- [ ] 四軸內容以實際運作結果修訂，刪除與實際不符的敘述
- [ ] 待補數據以 `room.json` 與 `usage.json` 的實際值填入，或明示尚無數據
- [ ] 產出 PDF 並確認檔案大小不超過 50MB
- [ ] 逐頁檢查文字、圖表標籤與連結是否正確
