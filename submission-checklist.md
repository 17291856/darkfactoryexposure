# Dark Factory 交件檢查清單

截止：台北時間 2026-12-22 01:00（星期二）
目標交件：台北時間 2026-12-21 23:00（星期一），預留 2 小時緩衝
狀態：Stage 1 至 4 全 PASS（台北 2026-12-20 17:14），剩 room/usage、影片、公開 repo、live Docker 與 Ivan 送出

## 時間

- [ ] 2026-12-21 23:00（台北）前完成全部交件材料並做最終確認
- [ ] 2026-12-22 01:00（台北）截止前由 Ivan 本人確認並送出，未經確認不送出

## 工廠與角色

- [ ] `FACTORY.md` 已對照實際運作修訂，敘述與實際一致
- [ ] `mandates/planner.md` 設定確認：Harness Antigravity ACP、Model gemini-4-neon、Effort default
- [ ] `mandates/builder.md` 設定確認：Harness Antigravity ACP、Model gemini-4-neon、Effort default
- [ ] `mandates/checker.md` 設定確認：Harness Antigravity ACP、Model gemini-4-neon、Effort default

## 階段產出（stage-1 至 stage-4）

- [x] stage-1 產出完成，含 RUN.md、Builder revision、Checker Docker 探測與 accepted 紀錄
- [x] stage-2 僅在 stage-1 accepted 後派工，完成才附產出與探測紀錄
- [x] stage-3 僅在 stage-2 accepted 後派工，完成才附產出與探測紀錄
- [x] stage-4 僅在 stage-3 accepted 後派工，未完成階段不放假產出

## 驗證關卡

- [x] harness check 已實跑（verification/harness-check.txt，官方匯出仍缺），確認三個角色實際以 mandate 所載設定運行，結果留存
- [x] isolated run 已實跑（verification/isolated-run.txt，live Docker 未驗證），確認工作流可在隔離環境完整重跑，結果留存

## 證據檔案

- [ ] `room.json` 已填入實際 BAND room 數據並註明來源與時間，無推測值
- [ ] `usage.json` 已填入實際 usage 數據並註明來源與時間，無估算冒充實測

## 簡報 PDF

- [ ] `darkfactory-deck.md` 標題在 80 字內、摘要在 280 字內
- [ ] 四軸內容齊全：Factory、Exposure、Teamwork、App
- [x] PDF 草稿已產出，待以真實結果重產後逐頁檢查文字、圖表與連結
- [x] PDF 草稿大小確認不超過 50MB 上限

## 影片

- [ ] YouTube 影片已依 `youtube-script.md` 拍攝，內容為 BAND room 實際運作與交接，非純投影片
- [ ] 影片長度約 5 分鐘，旁白與畫面對應
- [ ] 影片已上傳，連結可開啟並回填至交件材料

## 公開 repo

- [ ] repo 已設為公開，未登入狀態下可開啟確認
- [ ] repo 內容不含金鑰、憑證或個人敏感資訊
- [ ] 公開 repo 連結已回填至簡報與交件材料

## 最終確認

- [ ] 全部勾選項目均有可核對證據（檔案、連結或紀錄），無口頭宣稱
- [ ] 未完成項已誠實明列，沒有以示意或推測內容填補
- [ ] 交件材料與實際運作一致，數字來源可回溯
- [ ] Ivan 本人確認後送出，並留存送出時間與確認畫面
