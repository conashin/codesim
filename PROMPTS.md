# Claude Code 提示指引

把整個資料夾放進你的 repo 後，在 repo 根目錄開啟 Claude Code。`CLAUDE.md` 會自動載入。
以下提示依序貼上，一次一段；每段結束時都有可驗證的完成條件。上一段沒過就不要進下一段。

## 0. 接上 repo（只做一次）
```
這個資料夾是 codesim 的 Rust 重寫，尚未有 git 歷史。
請先讀 CLAUDE.md 與 HANDOVER.md，然後：
1. 檢查整個資料夾有沒有任何密鑰、權杖、個人路徑或不該公開的東西，列出你檢查了什麼。
2. git init，分支 main，遠端設為 <owner>/<repo>（public）。
3. 只提交目前的檔案作為第一個 commit，訊息說明這是 WIP 交接。
先不要推送，把 git status 與將要推送的檔案清單給我看。
```

## 1. 串接流程與 CLI
```
讀 HANDOVER.md 第 3–5 節與 reference/python/codesim/engine.py。
實作 src/engine.rs 與 src/main.rs（clap），規格照 HANDOVER.md 第 5 節的 CLI、指標與判定。
先不要寫 Excel：加上 --json，把配對分數、判定、規則結果、lint 統計、沙箱攔截次數輸出成 JSON。
AST 解析只能在主執行緒做（見 CLAUDE.md）。
完成條件：
- cargo test、cargo clippy --all-targets -- -D warnings 通過
- `./target/release/codesim samples/submissions --tests samples/tests --static-only --json /tmp/s.json` 不用 root 能跑完
把 /tmp/s.json 裡 judy、dave、erin 的規則結果貼給我。
```

## 2. 實跑沙箱並修正
```
src/sandbox.rs、ast.rs、pdg.rs、rules.rs、lint.rs 都還沒實際執行過，預期有錯。
以 root 跑完整流程：
  sudo ./target/release/codesim samples/submissions --tests samples/tests --json /tmp/full.json
逐一修到 HANDOVER.md 第 6 節「jq 斷言」列的每一條都成立，並與第 7 節的 Python 基準比較。
每修一個錯，補一個會抓到它的測試。
若新權重讓基準表的判定改變，不要直接調門檻湊答案：先把各指標的數值列給我，說明原因，再提出調整建議。
```

## 3. Excel 報告
```
讀 reference/python/codesim/report.py 與 HANDOVER.md 第 5 節「Excel 工作表」。
用 rust_xlsxwriter 實作 src/report.rs。先用 context7 查 rust_xlsxwriter 目前版本的 API，不要憑記憶寫。
要求：分數與判定是讀『設定』工作表的公式，同時 set_result 寫入 Rust 算出的值；學生程式碼與 regex 一律 write_string。
完成條件：產生的 xlsx 用 LibreOffice headless 轉 PDF 不報錯，且沒有任何 #VALUE!/#NAME?/#REF!。
另外把『配對明細』前 5 列的靜態、行為、綜合分數，與 --json 的數值逐一比對，貼出比對結果。
```

## 4. 測試
```
在 tests/ 加整合測試：
- 不需 root 的：--static-only 跑 samples，斷言 HANDOVER.md 第 6 節中與規則、lint 有關的項目。
- 需要 root 的：標 #[ignore]，斷言沙箱攔截與判定。
另為 pdg.rs 與 ast.rs 各寫至少三個小型 C++ 片段的測試（語句重排後 PDG 分數仍高；改名後 AST 分數為 1；i[arr] 被 R01 抓到）。
libclang 不存在時測試要自動略過而不是失敗。
```

## 5. Workflow 與 ci-gate
```
依 HANDOVER.md 第 6 節寫 .github/workflows/ci.yml 與 release.yml，並遵守 CLAUDE.md「公開 repo 與密鑰」。
每個第三方 action 都上網查目前的版本與 commit SHA 再釘住，在該行註解標版本號；查不到就告訴我，不要猜。
加上 .github/dependabot.yml（github-actions 與 cargo，每週）。
寫完後用 actionlint 檢查；沒有就安裝。
最後列出：每個 job 的權限、有沒有用到任何 secret、ci-gate 的 needs 清單。
```

## 6. 文件與發佈前檢查
```
寫 README.md（繁體中文：用途、安裝相依套件、用法、規則檔寫法、報告怎麼讀、限制與安全說明）、
LICENSE（MIT）、SECURITY.md（如何回報問題；說明 samples/henry.cpp 是測試用樣本）。
然後做發佈前檢查：
1. 用 gitleaks 掃工作目錄與完整 git 歷史。
2. grep 找 token、password、secret、/home/、/Users/、電子郵件。
3. 確認 .gitignore 涵蓋 target、*.xlsx、.env、金鑰檔。
把結果給我看，等我確認後再推送並開 PR。
```

## 7. 推送後
```
推送到分支 wip/rust-port 並開 PR 到 main。
等 CI 跑完，把每個 job 的結果列出來。aarch64 是第一次實跑，預期會失敗：
讀失敗的 log，修正，重複直到 ci-gate 綠燈。每輪告訴我失敗原因與你改了什麼。
綠燈後告訴我該在 repo 設定哪一條分支保護規則（只要求 ci-gate）。
```

## 使用上的提醒
- 第 2、7 段最容易出問題，讓它一次只修一類錯誤，並要求貼出實際輸出而不是摘要。
- 任何時候它說「測試通過」，要求貼出指令與最後幾行輸出。
- 要它推送、開 PR、打 tag 之前，一律先看 `git diff --stat`。
- 若它想為了讓測試過而放寬斷言或改門檻，叫它停下來說明。
