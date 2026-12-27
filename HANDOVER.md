# Handover：codesim Rust 重寫

日期：2026-12-26。交接對象：在 Claude Code 中接手的工程師 / agent。

## 1. 目標
把 `reference/python/`（可運作的 Python 版）整套改寫成 Rust，並新增 AST 相似度、簡化 PDG、Lint，放在 GitHub public repo，附 CI。

## 2. 已定案的決策
| 項目 | 決定 | 原因 |
|---|---|---|
| 平台 | 只做 Linux x86_64 + aarch64，**不做 Windows** | 使用者決定；沙箱依賴 strace / unshare / valgrind |
| AST 引擎 | libclang（`clang-sys`，runtime 載入） | 使用者決定；巨集展開、`i[arr]`、`operator[]` 都要準 |
| 語言 | 以 C++11 為主（`g++ -std=c++11 -O2`），保留 C 與 Python 單檔 | 沿用 Python 版 |
| Excel | `rust_xlsxwriter` | 支援公式、條件格式、凍結窗格 |
| PDG | 簡化版：流向不敏感 def-use + 結構化控制相依，比對標記邊的多重集合 | 完整 PDG 需別名分析與子圖同構，成本過高 |
| Repo | 使用者自行在 Claude Code 設定遠端 | GitHub public repo |

## 3. 現況

CLI 可執行（`--json` 摘要與 Excel 報告）。`--static-only` 已以非 root 實跑 `samples/`；完整沙箱流程已以 root 在 x86_64 與 aarch64（CI）實跑。

| 檔案 | 狀態 | 說明 |
|---|---|---|
| `src/util.rs` | 完成，有測試 | FNV 雜湊、Jaccard、加權 Jaccard、cosine、LCS 比率 |
| `src/lang.rs` | 完成，有測試 | 提交與測資探索 |
| `src/static_sim.rs` | 完成，有測試 | regex 清理、tokenizer、5-gram、Winnowing、GST、regex 特徵 |
| `src/trace.rs` | 完成，有測試 | strace 解析、syscall 抽象化、起始標記切除 |
| `src/profile.rs` | 完成，有測試 | callgrind 解析（API 呼叫、指令數） |
| `src/binsim.rs` | 完成，有測試 | objdump opcode n-gram；已處理 arm64 的 `bl` |
| `src/sandbox.rs` | 已實跑 | 圍堵測試在 `tests/sandbox.rs`（`--ignored`，需 root）；樣本判定在 `tests/samples.rs`。缺 libclang 或 clang-tidy 時相關測試略過，CI 設 `CODESIM_REQUIRE_TOOLS` 使略過變成失敗 |
| `src/ast.rs`、`src/astworker.rs` | 已實跑（x86_64、LLVM 18），在沙箱子行程解析 | libclang FFI → Rust 樹；AST 路徑與子樹雜湊特徵 |
| `src/pdg.rs` | 完成，有測試 | 簡化 PDG |
| `src/rules.rs` | 已實跑 | ast / regex / syscall / lint 四種皆跑過；R01 有片段測試，其餘由 `tests/samples.rs` 涵蓋 |
| `src/clang_kinds.rs` | 由 libclang 18 匯出 | `rules.rs` 用來檢查 `ast` 規則的 `kind`；不含 C/C++ 解析不會產生的種類（ObjC、OpenMP、前置處理）。libclang 升版出現新種類時需更新 |
| `src/lint.rs` | 已實跑 | g++ 警告、clang-tidy、cppcheck |
| `src/engine.rs` | 已實跑 | 流程串接、變異測資、配對計分、判定 |
| `src/report.rs`、`src/methods.rs` | 完成，有測試 | Excel 輸出；`ci/check_report.py` 以 LibreOffice 重算驗證 |
| `src/main.rs`、`src/summary.rs` | 完成 | clap CLI 與 `--json` 摘要 |
| `.github/` | 完成，release 未實跑 | `ci.yml`（斷言在 `ci/assert.jq`）、`release.yml`、`dependabot.yml`。發佈前需有 `LICENSE`、tag 等於 `v<Cargo 版本>`，且打在 CI 已通過的 commit；執行檔需 glibc 2.39 以上 |
| `README.md`、`LICENSE`、`SECURITY.md` | 完成 | repo 的私密漏洞回報需由擁有者在設定中開啟 |

「未實際執行過」的意思是：能編譯，但沒有任何一次真的呼叫過，預期會有錯。

## 4. 待辦
- `release.yml` 尚未以 tag 實跑。

## 5. 規格補充

### CLI
```
codesim <submissions> [--tests DIR] [--rules FILE] [--out report.xlsx] [--json summary.json]
        [--jobs N] [--cpu 2] [--wall 6] [--mem 512] [--mutate 3]
        [--no-valgrind] [--no-lint] [--static-only] [--allow-threads] [--allow-unprivileged]
```
`--static-only`：只編譯（沙箱內）、AST、PDG、lint、靜態相似度，不執行學生程式。

無法降權時（非 root，或缺 `nobody` / `setpriv`）預設拒絕執行；`--allow-unprivileged` 放行，僅限可信任的提交。

### 指標與預設權重
靜態（加權平均，缺項自動略過）：`text` 0.05、`token_ngram` 0.10、`winnow` 0.15、`gst` 0.20、`feature` 0.05、`asm` 0.15、`ast_path` 0.10、`ast_subtree` 0.05、`pdg` 0.15。
行為：`sys_ngram` 0.15、`sys_hist` 0.10、`sys_seq` 0.15、`io_equiv` 0.10、`quirk` 0.20、`api` 0.15、`ir` 0.15。
綜合：靜態 0.65、行為 0.35；沒有行為分數時綜合 = 靜態。
資訊欄（不計分）：`winnow_contain`、共同錯誤數、共有罕見字串數、**共有罕見 lint 警告數**。

新指標的算法：
- `ast_path` = `weighted_jaccard(a.ast.paths, b.ast.paths)`
- `ast_subtree` = `weighted_jaccard(a.ast.subtrees, b.ast.subtrees)`
- `pdg` = `weighted_jaccard(a.pdg.edges, b.pdg.edges)`
- 共有罕見 lint：兩份都有、且全班只有這兩份出現的 check id

這組權重是**未經驗證的初值**。Python 版（沒有 AST/PDG）在樣本上的結果見第 7 節，改完後要重新確認並視情況調整。

### 判定（門檻放『設定』工作表）
- 高度可疑：綜合 ≥ 0.80，或（靜態 ≥ 0.50 且共同錯誤 > 0）
- 需人工複查：綜合 ≥ 0.60，或靜態 z ≥ 2.0，或（共同錯誤 > 0 且靜態 ≥ 0.30）
- 其餘：正常

### Excel 工作表
摘要、配對明細、相似度矩陣、規則總覽、規則違規明細、**Lint**（每人每個 check 的次數 + 明細）、沙箱攔截、執行紀錄、Syscall直方圖、API呼叫、靜態特徵（加 AST 節點數、PDG 節點/邊數）、比對區段、設定、方法說明（把 AST、PDG、Lint 改標為已實作）。

### 規則檔
`rules.default.json` 沿用 Python 版格式。`kind` 同時接受 `ARRAY_SUBSCRIPT_EXPR` 與 `ArraySubscriptExpr`（`rules.rs` 的 `norm_kind`）。新增 `type: "lint"`，以 `pattern` 比對 check id。載入時嚴格檢查（見第 8 節）。

## 6. Workflow 需求

`ci.yml`（push 到 main、pull_request）：
| Job | 內容 |
|---|---|
| `lint-rust` | `cargo fmt --check`、`cargo clippy --all-targets -- -D warnings` |
| `secrets` | gitleaks 掃描完整歷史（`fetch-depth: 0`） |
| `build-test`（matrix） | `ubuntu-24.04`（x86_64）與 `ubuntu-24.04-arm`（aarch64）：安裝 `g++ strace valgrind binutils clang-tidy cppcheck libclang-dev`，`cargo test`，`cargo build --release`，上傳執行檔 artifact |
| `selfcheck-static` | 同 matrix：不用 sudo 跑 `--static-only --allow-unprivileged --json`，用 `jq` 斷言 AST 規則與 lint 結果 |
| `selfcheck-sandbox` | 同 matrix：`sudo` 跑完整流程，用 `jq` 斷言沙箱攔截與判定，上傳 `report.xlsx` |
| `ci-gate` | `needs` 以上全部、`if: always()`；任何一個不是 `success` 就失敗。分支保護只需要求這一個 check |

`release.yml`（tag `v*`）：兩個架構各自建置，產生 `codesim-<ver>-linux-<arch>.tar.gz` 與 `SHA256SUMS`，以 `contents: write` 建立 release。

`jq` 斷言（樣本的預期行為）：
- `judy` 違反 R01（巨集 `GET(a,i)` 與 `i[a]` 都要抓到），`dave` 違反 R01 與 R02
- `erin` 違反 R03（`std::sort`）與 R07（`bits/stdc++.h`）
- `henry` 違反 R08、R09，且沙箱攔截次數 > 0（socket、clone3、unlink）
- `alice`–`bob` 判定不是「正常」；`alice`、`bob`、`carol`、`frank`、`grace` 沒有 error 級違規

GitHub runner 注意事項：Ubuntu 24.04 以 AppArmor 限制非特權 user namespace，沙箱那個 job 必須用 `sudo`；`sudo` 會重設 PATH，用絕對路徑執行執行檔。

## 7. Python 版在樣本上的結果（比對基準）
| 配對 | 改寫手法 | 靜態 | 行為 | 綜合 | 判定 |
|---|---|---|---|---|---|
| alice–bob | 全部改名、改排版 | 0.74 | 1.00 | 0.83 | 高度可疑 |
| alice–carol | for→while、加死碼 | 0.58 | 1.00 | 0.73 | 需人工複查 |
| bob–carol | 同上 | 0.57 | 1.00 | 0.72 | 需人工複查 |
| frank–grace | 拆函式、共同 int 溢位錯誤 | 0.33 | 1.00 | 0.56 | 需人工複查 |

沙箱攔截 63 次（全部來自 henry：21 次執行 × socket / clone3 / unlink）。

## 8. 與 Python 版的差異（有意的）
- 文字行相似度：Python 用 `difflib` 比率，Rust 用 `2·LCS/(n+m)`；數值會略有不同。
- 雜湊：Python 用 blake2b，Rust 用 FNV-1a。Jaccard 類指標不受影響；Winnowing 取每個視窗中雜湊值最小者，選到的指紋不同，所以 `winnow`、`winnow_contain` 與指紋數和 Python 版不同（樣本上最大差 0.056／0.082）。
- 剖析時 Rust 版另把 `call_weak_fn`（aarch64 啟動碼）排除在學生函式之外。
- strace 的攔截清單每項加 `?` 前綴，容忍該架構不存在的 syscall（arm64 沒有 `fork`、`unlink` 等）。已在 x86_64 確認 strace 6.8 接受此語法；aarch64 已由 CI 實跑通過。
- 攔截清單多了 `io_uring_setup` / `io_uring_enter` / `io_uring_register`：ring 能不經清單上的系統呼叫做檔案與網路 I/O，Python 版未攔截。

- 系統呼叫序列相似度：Python 用 `difflib` 比率（上限 4000），Rust 用 LCS 比率（上限 3000）。
- `objdump` 改在沙箱內執行（Python 版在沙箱外）。
- Excel 的指標值不四捨五入（Python 版取 4 位），公式重算值與程式算出的快取值一致，門檻邊緣不會翻轉。
- Excel 多了 `Lint` 工作表、AST / PDG 欄位與權重；`--out` 在未指定 `--json` 時預設 `report.xlsx`（Python 版為 `similarity_report.xlsx`）。
- `rust_xlsxwriter` 0.107 與其相依的 `zip` 使 `rust-version` 為 1.89。
- 無法降權時預設拒絕執行（`--allow-unprivileged` 放行）；Python 版照常執行，提交可用 `#include` 讀到執行者的檔案。
- **execve 攔截**：`strace` 的 `when=` 不計啟動受測程式的那次，Python 版的 `when=2+` 實際上放行第一次 exec。Rust 版執行時用 `1+`，valgrind 剖析的起點於啟動時實測（`/usr/bin/valgrind` 在部分發行版是 shell script）。
- `strace --kill-on-exit`：追蹤器因任何原因結束時連同受測程式一起結束（含 `setsid` 脫離群組者）。
- 嘗試 exec 的程式在 valgrind 下無法剖析（valgrind 不能從失敗的 execve 復原），沒有 `api` / `ir` 指標。
- AST 沒有任何函式定義、PDG 沒有任何節點時視為缺項，不以空集合給 1.0。
- AST 診斷訊息只保留提交自身檔案的內容。
- libclang 改在沙箱內的子行程執行（`codesim __ast-worker`，無網路、`nobody`、rlimit），主行程不載入 libclang；Python 版在主行程內解析。樹超過 2000 層或整份解析失敗時，AST 規則回報「無法分析」。
- libclang 解析的是 g++ 預處理後的副本（`preprocess.rs`），Python 版直接解析原始檔：第一段由 `g++ -E` 決定條件分支，第二段展開提交自身的巨集；系統標頭的巨集仍交給 libclang。行號與原始檔一致，欄號可能略有出入。
- 提交含 `#line` 或行標記指示詞、原始字串內含行標記樣式、或同一行在多次引入間展開不同時，只有「禁止且已發現」的 AST 違規照常回報，其餘一律「無法分析」。
- AST 的 `CallExpr` 名稱比對：引數型別相依於樣板參數時（`std::sort(a, a + n)`），名稱取自 `OverloadedDeclRef`；Python 版比對空字串而漏判。
- R03 加上 `ignore_own`：呼叫只可能落在提交自己定義的函式時不算違規；Python 版只看名稱，學生自己寫的 `sort` 也判違規。C 連結的 `inline` 定義（`gnu_inline`、C99 `inline`）可能不產生符號、呼叫落到 libc，不算提交自己的定義。
- 規則檔載入時嚴格檢查，下列情況直接報錯（含停用的規則）：最外層或規則內的未知欄位（`_` 開頭者視為註解）、`id` 重複、`ast` 規則缺 `kind` 或 `kind` 不存在、`regex` 規則缺 `pattern`。Python 版忽略未知欄位且不查 `id` 與 `pattern`。
- `kind` 只認 clang 名稱（不分大小寫與底線）：`COMPOUND_ASSIGNMENT_OPERATOR`、`CONSTRUCTOR`、`DESTRUCTOR` 等與 clang 名稱不同的 Python 綁定名稱，Python 版可用，Rust 版報錯並提示正確名稱。

## 9. 已知風險
- `ignore_own` 只能依樣板定義處查得到的候選判斷：定義一個自己的 `sort` 樣板或函式後，在另一個樣板內以相依引數呼叫不加限定的 `sort(v.begin(), v.end())`，實例化時 ADL 仍可能選到 `std::sort`，R03 不會回報。
- 物件型別相依的成員呼叫（樣板參數 `T &l` 的 `l.sort()`）libclang 不給名稱，名稱類規則抓不到；樣板內相依的遞迴呼叫，`RECURSION` 也認不出。兩者 Python 版亦然。
- 用 `##` / `#` 把系統標頭巨集組成名稱（如 `XCAT(SEL_, INT_MAX)`），g++ 與 libclang 的展開仍會不同，可藏住程式碼（已實測）。
- lint（clang-tidy、cppcheck）仍以各自的預處理器讀原始檔。
- glibc 的 C 巨集會帶進下標：只呼叫 `isdigit(c)` 的 C 程式被 R01 判違規（未與 Python 版比對）。
- CPU 上限只設在受測程式上（父行程以受測程式的使用者身分執行 `prlimit --pid`，不需 `CAP_SYS_RESOURCE`），但追蹤造成的停頓本身仍計入受測程式（每次系統呼叫約 20 µs），牆鐘上限也照算：系統呼叫極多的程式（預設上限下約十幾萬次）仍會超時。無法這樣設定時退回舊行為並在報告註明。不可改用 `prlimit` 指令啟動：多出的 `execve` 會讓 `when=` 計數放行新執行緒的第一次 exec。
- 追蹤檔受 `fsize` 上限（64 MB）約束：帶大型參數的系統呼叫極多時 `strace` 被 `SIGXFSZ` 終止，判為 RE。
- `--allow-threads` 放行 `clone`，等同也放行 `fork`。
- aarch64 只在 CI（`ubuntu-24.04-arm`）實跑過。
- libclang 版本：開發環境為 LLVM 18。運算子符號靠 `clang_tokenize` 取得，巨集內的運算子可能取到 `?`。
- 沙箱不是 VM 等級的隔離；README 要寫明建議在容器內執行。
- `samples/submissions/henry.cpp` 是刻意寫的「惡意」測試樣本（連網、寫 /tmp、`system()`），用來驗證沙箱；README 要說明，以免被誤會。
- 權重與門檻不是由標記資料訓練而來。
