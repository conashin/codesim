# codesim — 專案指引（給 Claude Code）

C++11 作業的程式碼相似度檢查器，Rust 實作，**只支援 Linux（x86_64、aarch64）**。
開始任何工作前先讀 `HANDOVER.md`（現況、設計決策、待辦）。

## 指令
- 建置：`cargo build --release`
- 測試：`cargo test`
- 檢查：`cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`
- 實跑（沙箱需要 root）：`sudo ./target/release/codesim samples/submissions --tests samples/tests --out report.xlsx`

## 不可違反的規則
- 受測程式是**不受信任的程式碼**：編譯、lint、執行一律經過 `sandbox.rs`（無網路 namespace、降權成 nobody、rlimit）。不得在沙箱外對學生檔案執行任何工具。
- `unsafe` 只允許出現在 `sandbox.rs`（pre_exec、kill）與 `ast.rs`（libclang FFI），每個區塊都要有 `// SAFETY:` 說明。
- libclang 以 `clang-sys` 的 `runtime` feature 在執行期載入，且**只在呼叫 `ast::init()` 的那條執行緒有效**：AST 解析一律在主執行緒循序做，不要丟進 rayon。
- libclang 只在沙箱內的子行程載入（`astworker.rs`），主行程不得解析學生檔案；子行程回傳的樹視為不可信資料。
- Excel 中寫入學生程式碼、regex、stderr 一律用 `write_string`，不可被當成公式。
- 分數與判定在 Excel 內必須是公式（權重、門檻讀『設定』工作表），同時用 `set_result` 寫入 Rust 算出的值。
- 行為要與 `reference/python/` 一致；有意的差異記在 `HANDOVER.md` 的「與 Python 版的差異」。

## 公開 repo 與密鑰
- 絕不提交權杖、金鑰、`.env`、個人路徑、真實學生資料。`samples/` 內全是虛構資料。
- Workflow 最上層設 `permissions: contents: read`，只有 release job 提高為 `contents: write`。
- 不使用 `pull_request_target`；`actions/checkout` 加 `persist-credentials: false`。
- 第三方 action 釘在完整 commit SHA（上網查證後填入，不可憑記憶寫 SHA）。
- CI 不需要任何自訂 secret；若將來需要，只能透過 `secrets.*` 讀取，且不可 echo。

## 風格
- 訊息與報告文字用繁體中文；程式碼註解用英文。
- 錯誤處理用 `anyhow`；不要在函式庫程式碼 `unwrap()` 外部輸入。
- 每個純函式模組附單元測試；沙箱相關的測試放 `tests/` 並標 `#[ignore]`（CI 用 sudo 另外跑）。
