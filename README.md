# codesim：C++11 作業的程式碼相似度檢查器

把整班的提交放進沙箱編譯、執行，記錄系統呼叫與函式庫呼叫，再加上文字 / token / AST / PDG 靜態比對、作業規則與 lint，最後輸出一份 Excel 報告。只支援 Linux（x86_64、aarch64）。

> 分數只用來**排序與篩選**。認定抄襲前，請逐段比對原始碼。

## 安裝

### 相依套件

以下在 Ubuntu 24.04（LLVM 18）驗證過：

```bash
sudo apt-get update && sudo apt-get install -y g++ strace valgrind binutils util-linux clang-tidy cppcheck libclang-dev
```

| 工具 | 用途 | 沒有時 |
|---|---|---|
| `g++` / `gcc` | 編譯提交 | 無法使用 |
| `strace` | 攔截與記錄系統呼叫 | **不攔截系統呼叫**，行為比對只剩輸出結果。請務必安裝 |
| `unshare`（util-linux） | 切斷網路、隔離行程與暫存目錄 | 網路只靠系統呼叫攔截；提交之間隔離較弱，改為逐一處理 |
| `setpriv`（util-linux） | 降權成 `nobody` | 視為無法降權，預設拒絕執行 |
| `valgrind` | 函式庫呼叫與指令數 | 缺這兩項行為指標 |
| `objdump`（binutils） | 比對 `-O2` 機器碼 | 缺機器碼指標 |
| `libclang` | AST 規則、AST 與 PDG 相似度 | AST 規則顯示「無法分析」 |
| `clang-tidy`、`cppcheck` | lint | 只剩 `g++ -Wall -Wextra` 的警告 |
| `python3` | 執行 `.py` 提交 | `.py` 提交無法執行 |

libclang 不在預設路徑時，以 `LIBCLANG_PATH` 指定所在目錄。

### 建置

需要 Rust 1.89 以上：

```bash
cargo build --release
```

執行檔位於 `target/release/codesim`。Releases 頁的預建執行檔需要 glibc 2.39 以上（例如 Ubuntu 24.04）；下載後請以 `sha256sum -c SHA256SUMS --ignore-missing` 核對。

## 用法

完整的操作步驟、參數範圍、輸出格式與常見問題見 [使用手冊](docs/usage.md)。

```bash
sudo ./target/release/codesim samples/submissions --tests samples/tests --out report.xlsx
```

### 輸入格式

```
submissions/
  alice.cpp          單一檔案 = 一份提交，檔名即名稱
  bob/               一個資料夾 = 一份提交，多檔一起編譯
    main.cpp
    util.h
tests/
  01.in  01.out      .out（或 .ans）可省略；有才能判斷對錯與「共同錯誤」
  02.in  02.out
```

支援 `.cpp`（以 C++11 編譯）、`.c`（C11）與單檔 `.py`。至少要有兩份提交。

### 權限

需以 root 執行，受測程式才能降權成 `nobody`。無法降權時預設拒絕執行；`--allow-unprivileged` 可放行，但提交能讀取你能讀的任何檔案，**僅限完全可信任的提交**。

有 mount namespace 時，沙箱內看不到提交與測資目錄；其他 `nobody` 可讀的檔案（例如這兩個目錄的其他副本、先前的報告）提交仍讀得到，沒有 mount namespace 時也包括標準答案與其他人的作業。執行前請收緊權限（root 仍可讀取）：

```bash
chmod -R go-rwx submissions tests
```

### 參數

| 參數 | 預設 | 說明 |
|---|---|---|
| `--tests DIR` | 無（以空輸入執行一次） | 測資資料夾 |
| `--rules FILE` | 內建規則 | 規則 JSON |
| `--out XLSX` | `report.xlsx` | 有給 `--json` 時，需明確指定才輸出 Excel |
| `--json FILE` | 無 | JSON 摘要 |
| `--jobs N` | CPU 數 | 平行執行數；無法建立 PID namespace 時固定為 1 |
| `--cpu 秒`、`--wall 秒` | 2、6 | 每次執行的 CPU / 實際時間上限 |
| `--mem MB` | 512 | 記憶體上限 |
| `--mutate N` | 3 | 用前 N 組測資產生變異測資，0 為關閉 |
| `--no-valgrind` | | 不做 callgrind 剖析（作業多時較快） |
| `--no-lint` | | 不執行 lint |
| `--static-only` | | 只編譯與靜態分析，不執行受測程式 |
| `--allow-threads` | | 放行 `clone`（多執行緒作業才需要；也會放行行程複製，`CLONE_UNTRACED` 除外） |

## 規則檔

各欄位的完整說明、已知的漏判與誤判見 [規則檔參考](docs/rules.md)。

不指定 `--rules` 時使用內建的 [`rules.default.json`](rules.default.json)。建議複製一份再修改：

```json
{
  "rules": [
    { "id": "S01", "desc": "禁止以下標存取", "type": "ast",
      "kind": "ARRAY_SUBSCRIPT_EXPR", "action": "forbid" },
    { "id": "S02", "desc": "必須使用遞迴", "type": "ast",
      "kind": "RECURSION", "action": "require", "min": 1 },
    { "id": "S03", "desc": "禁止 bits/stdc++.h", "type": "regex", "on": "raw",
      "pattern": "#\\s*include\\s*<bits/stdc\\+\\+\\.h>", "severity": "warning" },
    { "id": "S04", "desc": "禁止開檔寫入", "type": "syscall",
      "token_regex": "^(open|openat|creat):", "args_regex": "O_WRONLY|O_RDWR|O_CREAT" },
    { "id": "S05", "desc": "不可有未使用的變數", "type": "lint",
      "pattern": "unused-variable" }
  ],
  "feature_regex": { "使用 STL vector": "\\bvector\\s*<" }
}
```

| 欄位 | 預設 | 說明 |
|---|---|---|
| `id`、`desc`、`type` | 必填 | `type` 為 `ast`、`regex`、`syscall` 或 `lint` |
| `action` | `forbid` | `forbid`：出現即違規；`require`：少於 `min` 處即違規 |
| `min` | 1 | 搭配 `require` |
| `severity` | `error` | `error` 或 `warning` |
| `langs` | `["cpp", "c"]` | 適用語言；要含 Python 需列出 `"python"` |
| `enabled` | `true` | `false` 即停用 |

各類型的比對欄位：

| `type` | 欄位 | 比對對象 |
|---|---|---|
| `ast` | `kind`，可加 `spelling`、`spelling_regex`、`operator`、`ignore_own` | clang 語法樹 |
| `regex` | `pattern`，`on` 為 `clean`（預設，去除註解與字串）或 `raw` | 原始碼 |
| `syscall` | `token_regex`（名稱與類別，如 `openat:…`）、`args_regex` | 執行期的系統呼叫 |
| `lint` | `pattern` | 診斷代號，如 `-Wunused-variable`、`performance-avoid-endl` |

- 正規表示式採 Rust `regex` 語法，**不支援前後查找與反向參照**。
- `feature_regex` 是「靜態特徵」的計數項目：同名覆蓋內建項目，新名稱則附加。
- 常用 `kind`：`ARRAY_SUBSCRIPT_EXPR`、`UNARY_OPERATOR`（配 `operator`）、`CALL_EXPR`（配 `spelling` / `spelling_regex`）、`GOTO_STMT`、`FOR_STMT`、`WHILE_STMT`、`CXX_FOR_RANGE_STMT`、`RECURSION`（本工具特有：函式直接呼叫自己）。
- `ignore_own: true`（搭配 `CALL_EXPR`，預設 `false`）：呼叫只可能落在提交自己**定義**的函式時不列入；只有宣告、沒有本體者照常列入。內建 R03 已開啟，自訂規則檔需自行加上。

禁止 `arr[i]` 請用 `ast` 而非 `regex`：regex 會誤判 `int a[10]`、`new int[n]`、lambda `[&]`，也抓不到 `3[arr]` 或 `#define AT(a,i) a[i]`。

## 報告怎麼讀

建議順序：**摘要 → 配對明細 → 比對區段 → 原始碼**。

| 工作表 | 內容 |
|---|---|
| 摘要 | 需注意的配對與違規人數 |
| 配對明細 | 每一組的各項指標、靜態 / 行為 / 綜合分數與判定 |
| 相似度矩陣 | 兩兩綜合分數 |
| 規則總覽、規則違規明細 | 每人各規則結果與出處 |
| Lint | 各診斷代號次數與明細 |
| 沙箱攔截、執行紀錄 | 被擋下的系統呼叫；每次執行的結果 |
| Syscall直方圖、API呼叫、靜態特徵 | 原始量測值 |
| 比對區段 | 相符的行號範圍 |
| 設定 | 權重與門檻（可修改），以及本次的沙箱狀態 |
| 方法說明 | 各指標的做法與限制 |

分數與判定都是公式，修改「設定」的權重或門檻即重新計算。

### 分數與判定

- **靜態**：文字、token、Winnowing、GST、regex 特徵、機器碼、AST、PDG 的加權平均。
- **行為**：系統呼叫、輸出一致率、變異測資行為、函式庫呼叫、指令數的加權平均。
- **綜合**：靜態 0.65 + 行為 0.35；沒有行為分數時等於靜態。

| 判定 | 預設條件 |
|---|---|
| 高度可疑 | 綜合 ≥ 0.80，或（靜態 ≥ 0.50 且有共同錯誤） |
| 需人工複查 | 綜合 ≥ 0.60，或靜態 z ≥ 2.0，或（靜態 ≥ 0.30 且有共同錯誤） |
| 正常 | 其他 |

### 判讀注意

- 小程式的系統呼叫幾乎相同，**行為分數普遍偏高**：樣本中判為「正常」的 `dave`–`judy` 行為分數為 0.82。
- 「共同錯誤」（同一測資輸出相同的錯誤答案）是較強的證據，但整數溢位之類的常見錯誤也可能巧合。
- 權重與門檻是預設值，**未經標記資料訓練**，請依班級分布調整。

## 限制與安全

提交一律視為不受信任的程式碼。沙箱包含資源上限、無網路 namespace、每次編譯與執行各自的 PID namespace、拋棄式可寫目錄、降權與系統呼叫攔截，但**不是虛擬機等級的隔離**，建議在專用虛擬機或用完即丟的環境執行。

無法建立 namespace 的環境（例如容器沒有 `CAP_SYS_ADMIN`）仍可執行，但提交之間的隔離較弱：啟動訊息與「設定」工作表的「注意」會列出缺了什麼。

已知限制：

- 用 `##` / `#` 搭配系統標頭巨集，仍可讓部分程式碼避開 AST 規則與 AST / PDG 比對；含 `#line` 的提交，AST 規則只回報「違規」或「無法分析」。
- 沒有 PID namespace 時，提交看得到主機上的行程；沒有 mount namespace 時，可寫目錄可在各次執行間傳遞資料。
- callgrind 與受測程式在同一個行程，提交仍可能干擾**自己的**函式庫呼叫與指令數量測。
- 追蹤系統呼叫本身會耗時，系統呼叫極多的程式（預設上限下約十幾萬次）仍可能超時。
- 無法取得 AST 時（解析失敗、沒有任何函式定義），相關指標缺項，不計入加權。

`report.xlsx` 與 JSON 摘要含有學生的程式碼片段與執行訊息，屬個人資料：請限制存取，不要提交到版本庫。

`samples/` 全是虛構資料。其中 [`samples/submissions/henry.cpp`](samples/submissions/henry.cpp) 是**刻意寫成惡意行為的測試樣本**（連網、寫檔、呼叫 `system()`、刪檔），用來驗證沙箱；請勿在沙箱外執行。

回報安全問題請見 [`SECURITY.md`](SECURITY.md)。

## 開發

```bash
cargo fmt --check
```

```bash
cargo clippy --all-targets -- -D warnings
```

```bash
cargo test
```

需要 root 的沙箱與樣本判定測試（先讓 `nobody` 能進入專案路徑上的各層目錄，例如 `chmod o+x "$HOME"`）：

```bash
sudo -E env "PATH=$PATH" cargo test --release --test sandbox --test samples -- --ignored
```

`reference/python/` 是改寫前的 Python 版。

## 授權

[BSD 3-Clause](LICENSE)
