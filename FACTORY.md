# FACTORY：工廠架構與工作流（草稿）

狀態：Stage 1 至 4 全完成，Checker 全 PASS，詳見 STATUS.md
room.json 已入包，公開 repo https://github.com/17291856/darkfactoryexposure

## 設計目標

- 讓多個 agent 以明確分工完成一項交付，而不是單一 agent 從頭做到尾
- 每個角色只負責自己那一段，交接物有固定格式，下一個角色能直接接手
- 產出必須經過獨立檢查，未通過檢查的項目回到前一階段修正，不直接交件
- 全程留存紀錄，讓任何人都能回溯誰做了什麼、依據什麼、結果如何

## 角色

| 角色 | 職責 | 主要交接物 | Mandate |
| --- | --- | --- | --- |
| planner | 拆解目標、定義範圍、排定順序與驗收條件 | 計畫與驗收條件清單 | `mandates/planner.md` |
| builder | 依計畫實際產出交付物 | 交付物與自檢紀錄 | `mandates/builder.md` |
| checker | 對照驗收條件獨立檢查、回報通過或退回 | 檢查結果與退回理由 | `mandates/checker.md` |

三個角色的 harness、model 與 effort 設定寫在各自的 mandate 檔內，runtime check 已通過

## 工作流

1. planner 接收目標，產出計畫：範圍、步驟順序、每步的驗收條件、已知風險
2. builder 依計畫逐步產出，每步留下自檢紀錄，遇到計畫未涵蓋的問題先回報 planner，不自行擴大範圍
3. checker 對照驗收條件逐項檢查，只回報通過、退回與理由，不代替 builder 修改
4. 退回項目由 builder 修正後重新送檢，直到全部通過或明確標示無法通過的原因
5. 全部通過後整理交件包，附上 room 紀錄與 usage 數據，進入交件檢查清單

## 交接規則

- 交接物必須自包含：接收方不需要回頭猜測前一階段的意圖
- 交接時註明輸入、輸出、已驗證項目與未驗證項目
- 未完成或未驗證的項目必須明說，不得以完成的外觀包裝
- 數字只寫實際量測或實際匯出的值，並註明來源與時間

## 階段劃分（stage-1 至 stage-4）

| 階段 | 內容 | 狀態 |
| --- | --- | --- |
| stage-1 | Exposure 第一段，Builder 產出，Checker 獨立探測 | accepted 2026-12-20 15:43，commit cf49625，13/13 tests，Checker 14/14 |
| stage-2 | Exposure 第二段，stage-1 accepted 後才派 | accepted 16:12，commit 6b5a042，15/15 tests，Checker 9/9 |
| stage-3 | Exposure 第三段，stage-2 accepted 後才派 | accepted，commit cbcdd1a，12/12 tests，Checker 7/7 |
| stage-4 | Exposure 第四段，stage-3 accepted 後才派 | Checker PASS 17:14，commit ef1030a，13/13 tests，Checker 9/9，Quarter-Loss 4810 對 9530 |

## 驗證關卡

- harness check：三角色 Antigravity ACP、gemini-4-neon、Connected，紀錄在 verification/harness-check.txt，room full export 已入包
- isolated run：雲端 Stage 4 server health HTTP 200，紀錄在 verification/isolated-run.txt，live Docker 未驗證
- live Docker 結果見 verification/docker-live.txt

## 證據存放

- room 證據：`room.json`，BAND console Full transcript 原檔，scope full、3191 messages，台北 2026-12-20 17:33 匯出，credential scan 無命中
- usage 證據：`usage.json` 空 models 加註明，Antigravity seats 依官方說明不列入，非 harness 產生
- 簡報：`darkfactory-deck.md` 與 PDF 草稿已產出，待以真實結果重產
- 影片：`youtube-script.md` 為腳本，實際影片尚未拍攝

## Seat usage reporting

- Harness: Antigravity ACP for all three seats, Model: gemini-4-neon, Effort: default
- Per the participant guide, a seat on a harness other than Claude Code or Codex does not show up in usage.json, so seat model is reported here, token and spend figures were not exported by the harness and are not estimated
- Run window: 2026-12-20 10:32 to 17:14 Asia/Taipei including a quota pause, stage acceptances 15:43, 16:12, before 16:44, Checker PASS 17:14
