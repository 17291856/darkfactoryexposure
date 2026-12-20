# Three-Agent Dark Factory Builds Exposure in Four Stages

Planner, Builder and Checker seats in BAND (Antigravity ACP, gemini-4-neon) built the Exposure service through four gated stages. Each stage was dispatched only after the previous stage was accepted, with prior stages zero diff.

## Results (2026-12-20 Asia/Taipei)

- Stage 1 accepted 15:43, commit cf49625, Builder 13/13 tests, Checker 14/14 plus forced-kill
- Stage 2 accepted 16:12, commit 6b5a042, Builder 15/15, Checker 9/9
- Stage 3 accepted before 16:44, commit cbcdd1a, Builder 12/12, Checker 7/7
- Stage 4 Checker PASS 17:14, commit ef1030a, Builder 13/13, Checker 9/9, quarter loss 4810 vs 9530 starting policy

## Layout

- FACTORY.md factory design, mandates/ generic seat mandates
- room.json BAND room export, usage.json harness usage output
- stage-1/ to stage-4/ service per stage, each with Dockerfile and RUN.md, zero external dependencies
- verification/ Checker verdict, probes, isolated run record

Seats ran on Antigravity ACP, a harness other than Claude Code or Codex, so seat model and usage details are reported in FACTORY.md per the participant guide.

---
# Dark Factory 交件包（Stage 1-4 完成）

狀態：Stage 1 至 4 全 PASS，room.json 為 BAND full export 原檔，公開 repo https://github.com/17291856/darkfactoryexposure，usage、YouTube、live Docker 見 STATUS.md
截止：台北時間 2026-12-22 01:00（星期二）
目標交件：台北時間 2026-12-21 23:00（星期一），預留 2 小時緩衝

## 這個資料夾是什麼

- 這是 Dark Factory 交件包的工作骨架，整理工廠說明、角色 mandate、room 與 usage 證據、PDF 簡報草稿、YouTube 影片腳本與交件檢查清單
- BAND room 已建立且三個 agent Connected、Stage 1 已派工，尚無 stage 產出、room/usage 真檔、最終 PDF 與影片
- 所有標示「未完成」「待補」「待驗證」的項目，都必須在交件前以實際產出或實際紀錄補上，不得以推測數字代替

## 檔案清單

| 檔案 | 用途 | 狀態 |
| --- | --- | --- |
| `README.md` | 交件包總覽與狀態 | 骨架完成，待隨進度更新 |
| `FACTORY.md` | 工廠架構、工作流與交接規則說明 | 草稿，待對照實際運作修訂 |
| `mandates/planner.md` | planner 角色 mandate | generic 草稿，待實跑驗證 |
| `mandates/builder.md` | builder 角色 mandate | generic 草稿，待實跑驗證 |
| `mandates/checker.md` | checker 角色 mandate | generic 草稿，待實跑驗證 |
| `room.json` | BAND console full session 原檔，scope full、3191 messages | 已完成 |
| `usage.json` | 空 models，Antigravity seats 不列入，非 harness 產生 | 已完成，見 FACTORY.md |
| `darkfactory-deck.md` | PDF 簡報草稿，含標題、摘要與四軸內容 | 草稿，PDF 草稿已產出待以真實結果重產 |
| `darkfactory-deck.pdf` | PDF 簡報草稿 | 已產出 386,474 bytes，待重產 |
| `STATUS.md` | 目前狀態、證據與卡點 | 已更新至 2026-12-20 11:12 |
| `ASSEMBLY.md` | 最終組裝順序 | 已建立 |
| `verify_package.py` | 交件包靜態驗證器，--strict 為交件閘門 | 已建立，strict 實跑 FAIL 8 擋下未完成交件 |
| `youtube-script.md` | 5 分鐘 YouTube 影片腳本 | 草稿，尚未拍攝 |
| `submission-checklist.md` | 交件檢查清單 | 未完成，逐項待勾 |

## 未完成項（誠實清單）

- [x] BAND room 已建立、三個 agent Connected、Stage 1 已派工
- [ ] 官方 room 匯出紀錄尚未匯入 `room.json`
- [ ] 實際 usage 數據尚未匯入 `usage.json`，不得填入估算值冒充實測
- [ ] stage-1 至 stage-4 的實際產出與驗證結果尚未附上
- [ ] harness check 尚未實跑並留存結果
- [ ] isolated run 尚未實跑並留存結果
- [x] PDF 草稿已產出且低於 50MB 上限
- [ ] PDF 尚未以真實 stage 結果重產
- [ ] YouTube 影片尚未拍攝與上傳，尚無影片連結
- [ ] 公開 repo 尚未確認，尚無公開連結可填
- [ ] 最終交件動作尚未執行，需由 Ivan 本人確認後送出

## 使用方式

- 先依 `submission-checklist.md` 逐項推進，每完成一項就附上可核對的證據（檔案、連結或紀錄），再勾選
- `room.json` 與 `usage.json` 只填實際匯出或實際量測的數據，來源與取得時間一併註明
- 簡報與影片內容必須與實際運作一致，若實際結果與草稿敘述不符，以實際結果為準並修訂草稿
