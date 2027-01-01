# 使用手冊

本文以 v2.2.1 為準。相依套件與沙箱限制見 [README](../README.md)，作業規則見 [規則檔參考](rules.md)。

> 提交是**不受信任的程式碼**。建議在專用虛擬機或用完即丟的環境執行。

## 1. 取得程式

先安裝相依套件（[README「相依套件」](../README.md#相依套件)），再擇一。

**預建執行檔**（需 glibc 2.39 以上，例如 Ubuntu 24.04；aarch64 把檔名中的 `x86_64` 換掉）：

```bash
curl -LO https://github.com/conashin/codesim/releases/download/v2.2.1/codesim-2.2.1-linux-x86_64.tar.gz
```

```bash
curl -LO https://github.com/conashin/codesim/releases/download/v2.2.1/SHA256SUMS
```

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

```bash
tar -xzf codesim-2.2.1-linux-x86_64.tar.gz
```

**自行建置**（Rust 1.89 以上），執行檔在 `target/release/codesim`：

```bash
cargo build --release
```

以下以 `./codesim` 代表執行檔路徑。

## 2. 準備輸入

```
submissions/
  alice.cpp          單一檔案 = 一份提交，名稱為 alice
  bob/               一個資料夾 = 一份提交，名稱為 bob
    main.cpp
    util.h
tests/
  01.in  01.out
  02.in  02.ans
```

**提交**

- 原始檔 `.cpp` `.cc` `.cxx` `.c++`（C++11）、`.c`（C11）、`.py`；大寫的 `.C` 比照 g++ 視為 C++。標頭 `.h` `.hpp` `.hh` `.hxx`。
- 資料夾內的原始檔一起編譯；只要含一個 C++ 檔，整份視為 C++。Python 只支援單一檔案。
- 最上層以 `.` 開頭的項目略過，符號連結不跟隨。
- 名稱不可重複（`alice.cpp` 與 `alice/` 不能並存），至少要兩份。

**測資**

- 輸入為 `*.in`，預期輸出為同名 `.out`（其次 `.ans`），可省略。
- 有預期輸出才能判斷 AC / WA 與「共同錯誤」。
- 比對輸出時忽略行尾空白與結尾空行。
- 不給 `--tests` 時，以空輸入執行一次。

沙箱內看不到這兩個目錄（需要 mount namespace），但仍請在執行前收緊權限，避免提交讀到其他副本（root 仍可讀取）：

```bash
chmod -R go-rwx submissions tests
```

## 3. 執行

```bash
sudo ./codesim submissions --tests tests --out report.xlsx
```

常見情境：

| 需求 | 加上的參數 |
|---|---|
| 只要靜態比對，不執行學生程式 | `--static-only` |
| 人數多，想快一點 | `--no-valgrind`（少兩項行為指標）；提交可信任時再加 `--run-jobs 4` |
| 題目運算量大 | `--cpu 5 --wall 15` |
| 多執行緒作業 | `--allow-threads` |
| 題目附了骨架程式 | `--base skeleton.cpp` |
| 自訂作業規則 | `--rules my-rules.json` |
| 同時要給腳本讀 | `--json report.json --out report.xlsx` |

受測程式預設一次執行一個，第 5 步開始前會印出總執行次數。

進度分六步：探索、建立沙箱、編譯、lint 與 AST、執行、比對。第 2 步若出現「注意：」，代表有防護或指標缺項，請先讀完再採信結果。

## 4. 參數

`./codesim [參數] <提交資料夾>`

| 參數 | 預設 | 範圍與說明 |
|---|---|---|
| `--tests DIR` | 無 | 測資資料夾，須至少有一個 `*.in` |
| `--rules FILE` | 內建規則 | 整份取代內建規則 |
| `--base PATH` | 無 | 2.2.0 起。共用程式碼，單一檔案或資料夾；見下方說明 |
| `--out XLSX` | `report.xlsx` | 有給 `--json` 時，需明確指定才輸出 Excel |
| `--json FILE` | 無 | JSON 摘要 |
| `--jobs N` | CPU 數 | 平行的編譯與 lint 數；無法建立 PID namespace 時固定為 1 |
| `--run-jobs N` | `1` | 2.1.0 起。同時執行的受測程式數，不超過 `--jobs`；大於 1 時提交之間仍有通道；`--allow-threads`、沒有 `strace` 或隔離不完整時固定為 1 |
| `--cpu 秒` | `2` | 整數 1–3600，每次執行的 CPU 上限（以實際用量判定） |
| `--wall 秒` | `6` | 大於 0、至多 3600，每次執行的實際時間上限 |
| `--mem MB` | `512` | 1–1048576，每個行程的位址空間 |
| `--mutate N` | `3` | 用前 N 組測資產生變異輸入（空輸入、截半、首數 +3 或歸零、正負反轉、夾雜字元）；`0` 關閉 |
| `--no-valgrind` | | 不做 callgrind 剖析 |
| `--no-lint` | | 不執行 lint |
| `--static-only` | | 只編譯與靜態分析 |
| `--allow-threads` | | 放行 `clone`（也會放行行程複製）；`clone3` 回報不支援，讓 glibc 改用 `clone`；帶 `CLONE_UNTRACED` 的呼叫一律拒絕 |
| `--allow-unprivileged` | | 無法降權時仍執行；提交能讀你能讀的任何檔案，**僅限可信任的提交** |
| `--help`、`--version` | | |

固定上限（不可調整）：輸出檔 64 MB、開啟檔案數 64、比對用的標準輸出取前 1 MB、編譯 60 秒、每個拋棄式可寫目錄 32 MB 與 4096 個檔案。

正式開始前會先各編譯一個空白程式；失敗（工具鏈損壞、沒有可寫的暫存目錄）時直接停止，結束碼非零。`/tmp` 不是沙箱私有時，codesim 會把 `TMPDIR` 指到自己的工作目錄。

暫存目錄：以 root 執行為 `/var/lib/codesim`，否則為 `~/.cache/codesim`。libclang 不在預設路徑時，用環境變數 `LIBCLANG_PATH` 指定目錄。

### 共用程式碼

`--base` 指定的程式碼從每份同語言的提交扣除（C 與 C++ 視為相同；Python 只扣 Python）：

- **文字與 token 類指標**：與骨架逐行相同且順序未變的行，或連續 8 個以上拼寫相同的 token，不參與比對。改過名稱的骨架不會扣除；學生自己寫的迴圈即使結構與骨架相似也會保留。
- **機器碼、AST、PDG**：扣掉骨架本身具有的特徵。骨架無法單獨編譯，或 libclang 無法完整解析時，這些指標對所有配對停用，並在執行訊息、「設定」工作表與 JSON 的 `base.note` 註明。需要學生補完的函式，請在骨架中保留可編譯的空殼。
- 扣除後原始碼剩下不到 8 個 token 的提交，所屬配對的靜態分數為 0，配對備註會註明。若雙方編譯結果仍有自己的內容（AST 路徑 10 條以上；沒有 AST 時為 24 個以上的 opcode 片段），備註另標「請人工確認」；分數與判定不因此改變。
- 使用 `--base` 時，C / C++ 原始碼按編譯器的讀法切詞（三字元組、續行、註解、raw string），並納入**有被使用**的 `#define` 本體；沒用到的巨集不計。例外：用到的巨集含 `##` 拼接（`, ##__VA_ARGS__` 不算）或用到 `__CONCAT`、`INT64_C` 一類系統拼接巨集時，全部巨集本體都納入；其他系統標頭的拼接巨集不認得。與變數同名的函式型巨集視為有使用。有用到的共同樣板巨集若不在共用程式碼內，會提高彼此的相似度。
- 使用 `--base` 時，AST 無法確認與 g++ 編譯內容一致的提交（例如含 `#line`，或系統巨集引出自己的巨集），其 AST 與 PDG 只在會提高分數時計入。
- 不在 `--base` 檢查範圍：以 `#include` 引入、副檔名不是原始檔或標頭檔的檔案。
- 改過名稱的骨架不會扣除：抄襲者把骨架改名時，扣除可能讓該配對的分數**下降**（Python 尤其明顯），可疑時請對照不加 `--base` 的結果。
- 共用程式碼至少要有一個原始檔（`.c` / `.cpp` / `.py`）；標頭檔請與原始檔放在同一資料夾。路徑不能與提交資料夾重疊。
- 行為分數、規則與 lint 仍以完整的提交計算。

## 5. 結果

### Excel

工作表說明與判讀方式見 [README「報告怎麼讀」](../README.md#報告怎麼讀)。「設定」的權重與門檻可直接修改，分數與判定會重算。

「沙箱攔截」中，同一提交的同一種系統呼叫最多列 50 種參數（依字串排序），其餘合併成一列並註明種數與次數；JSON 的 `sandbox_blocked_total`、`blocked` 與「執行紀錄」的被攔截數仍是完整值。

某項指標缺項時（配對備註會註明原因），靜態分數以其餘指標加權：

- 提交很長且高度重複時，GST 可能超過運算上限，該組不計 GST。
- PDG 超過運算上限時，不計該提交的 PDG。
- libclang 無法完整解析某份提交時，含它的配對只有在 AST / PDG 會提高靜態分數時才計入。

每次執行的狀態：

| 狀態 | 意義 |
|---|---|
| AC / WA | 與預期輸出相同 / 不同 |
| OK | 正常結束，但沒有預期輸出可比 |
| RE | 非零結束碼或收到訊號 |
| TLE | 超過 CPU 或實際時間上限（忽略、攔下或封鎖 `SIGXCPU` 一樣算超時） |

系統呼叫極多的程式（預設上限下約十幾萬次）可能因追蹤耗時而 TLE，可調高 `--cpu`、`--wall`。

碰觸其他行程或在各次執行間留下資料的系統呼叫一律回傳 `EPERM`，包括 `pidfd_*`、`process_vm_*`、SysV 共享記憶體／號誌／訊息佇列、POSIX 訊息佇列，以及 CPU 親和性、排程與優先權設定（含多執行緒程式對自己的設定）。另外也拒絕 `memfd`、`MAP_SHARED` 對映（唯讀的檔案對映除外）、`vmsplice` / `splice`、檔案鎖、`inotify` / `fanotify`、修改檔案時間；清單與影響見 [README「限制與安全」](../README.md#限制與安全)。

### JSON

主要欄位：

| 路徑 | 內容 |
|---|---|
| `submissions.<名稱>.build_ok`、`build_log` | 編譯結果 |
| `submissions.<名稱>.tests.<測資>.status` | 上表狀態 |
| `submissions.<名稱>.rules.<ID>` | `status`、`count`、`hits`、`note` |
| `submissions.<名稱>.error_violations`、`warning_violations` | 違反的規則數 |
| `pairs[]` | `a`、`b`、`static`、`behaviour`、`overall`、`static_z`、`verdict`、`regions` |
| `submissions.<名稱>.tokens`、`common_tokens` | token 總數，以及屬於共用程式碼的數量 |
| `base` | 共用程式碼的語言、token 數、機器碼與 AST 是否可扣除（`asm`、`ast`）及說明 `note`；沒有 `--base` 時為 `null` |
| `sandbox` | 本次實際啟用的防護（含 `pid_ns`、平行數 `jobs`、同時執行的受測程式數 `run_jobs`）與注意事項 |

列出需要注意的配對（需安裝 `jq`）：

```bash
jq -r '.pairs[] | select(.verdict != "正常") | [.a, .b, .overall, .verdict] | @tsv' report.json
```

列出有 error 級違規的提交與規則：

```bash
jq -r '.submissions | to_entries[] | select(.value.error_violations > 0) | [.key, ([.value.rules | to_entries[] | select(.value.status == "違規" and .value.severity == "error") | .key] | join(","))] | @tsv' report.json
```

**結束碼**只反映程式本身有沒有跑完：有違規或高度可疑的配對時仍為 0，需要自動判斷請讀 JSON。

`report.xlsx` 與 JSON 含學生的程式碼與執行訊息，屬個人資料：限制存取，不要提交到版本庫。

## 6. 常見問題

| 訊息或現象 | 處理 |
|---|---|
| `無法降權執行…` | 以 `sudo` 執行，並確認有 `nobody` 帳號與 `setpriv` |
| `至少需要 2 份提交才能比對` | 檢查資料夾層次與副檔名 |
| `重複的提交名稱` | 改名，單檔與資料夾不可同名 |
| `內找不到任何 *.in 測資` | 測資副檔名須為 `.in` |
| `無法載入 libclang` | 安裝 `libclang-dev` 或設定 `LIBCLANG_PATH`；否則 AST 規則為「無法分析」 |
| `找不到 strace` | 安裝後重跑；沒有它就**不攔截系統呼叫** |
| `…連空白程式都無法編譯` | 檢查 `g++` / `gcc` / `python3` 與暫存目錄；訊息後附編譯器輸出 |
| `無法建立 PID namespace` | 提交改為逐一處理且隔離較弱；在虛擬機或允許建立 namespace（需 `CAP_SYS_ADMIN`）的環境執行 |
| 多執行緒程式全部 RE | 加 `--allow-threads` |
