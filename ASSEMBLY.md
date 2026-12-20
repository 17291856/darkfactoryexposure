# Dark Factory 最終組裝順序

用途：Stage 1 accepted 後照此組裝，不跳步、不以佔位內容交件

## 1 階段產出

- 從 Ivan 電腦 band-work/result 取回 factory 實際產出
- stage-1/ 必備，stage-2/ 至 stage-4/ 只放實際完成的階段
- 每個 stage folder 確認有 RUN.md，且能在無 outbound network 的 clean container 建置與執行
- 記錄每段 Builder 完整 revision 與 Checker 探測結果，寫入 STATUS.md 與簡報

## 2 證據檔

- room.json 用官方匯出的 full session 原檔覆蓋佔位檔，不改內容
- 覆蓋前先掃 credential、key、token、password 字樣，命中先停手查清
- usage.json 用 harness 產生結果覆蓋佔位檔，註明來源與取得時間
- 確認 room log 有兩個自己的 seats 以 @handle 雙向互傳並有 reply

## 3 驗證

- fresh clone 公開 repo 候選內容到乾淨目錄
- 跑 harness check，結果存 verification/harness-check.txt
- 以 isolated mode 跑 final checks，結果存 verification/isolated-run.txt
- 跑 python3 verify_package.py，全部 PASS 才進下一步，WARN 逐項處理或明列

## 4 簡報與影片

- 以真實 stage 結果、成本、抓到的 bad result 與到達階段修訂 darkfactory-deck.md
- 重產 PDF，確認不超過 50 MB，逐頁檢查文字與連結
- 依 youtube-script.md 拍 BAND room 實際運作與 seat handoff，上限 5 分鐘
- 影片先給 Ivan 看，核准後上傳並回填連結

## 5 公開與送出

- 公開 GitHub repo 必備 README.md、FACTORY.md、mandates/、room.json、usage.json、stage-1/
- 未登入狀態開啟 repo 確認可見，內容不含 credential
- 標題不超過 80 字元、摘要不超過 280 字元
- 台北時間 2026-12-21 23:00 前由 Ivan 本人確認送出，留存送出時間與確認畫面
