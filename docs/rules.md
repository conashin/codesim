# 規則檔參考

作業規則檢查「有沒有照題目要求寫」，結果列在「規則總覽」「規則違規明細」兩個工作表，**不影響相似度分數與判定**。本文以 v2.2.1 為準；v2.0.0 不做下文的載入檢查（寫錯會靜默失效），也沒有 `ignore_own`，請先試跑確認。

## 使用方式

不指定 `--rules` 時使用內建的 [`rules.default.json`](../rules.default.json)。`--rules` 會**整份取代**內建規則，不是疊加，所以建議從複製開始：

```bash
cp rules.default.json my-rules.json
```

```bash
sudo ./target/release/codesim submissions --tests tests --rules my-rules.json --out report.xlsx
```

啟動後的 `[1/6]` 訊息會列出啟用中的規則數，請確認與預期相符。「規則總覽」下方的規則定義表只供查閱，修改它不會重新檢查；要改規則請改 JSON 後重跑。

### 寫新規則前先知道

下列情況載入時直接報錯（停用的規則也檢查）：

- 最外層或規則內的未知欄位（`_` 開頭者視為註解）
- `id` 重複
- `ast` 規則缺 `kind` 或 `kind` 不存在
- `regex` 規則缺 `pattern`

以下仍**不會有任何錯誤訊息**：

| 寫錯的地方 | 結果 |
|---|---|
| `spelling`、`operator` 或 regex 內容寫錯 | `forbid` 永遠通過、`require` 永遠違規 |
| `lint` 規則沒寫 `pattern` | 永遠比不到 |
| `syscall` 規則兩個 regex 都沒寫 | 比到所有系統呼叫 |
| `severity` 拼錯 | 當成 `warning` |
| `on` 拼錯 | 當成 `clean` |
| `langs` 拼錯（如 `C++`） | 該語言的提交一律「不適用」 |

因此新規則請先用一份**應該違規**與一份**應該通過**的程式試跑：

```bash
sudo ./target/release/codesim try --static-only --rules my-rules.json --json try.json
```

（`syscall` 規則需要實際執行，試跑時拿掉 `--static-only`。）

## 檢查題目的禁止事項

刪去用不到的條目，存成 `ban.json`：

```json
{
  "rules": [
    { "id": "B01", "desc": "禁止 for 迴圈", "type": "ast", "kind": "ForStmt" },
    { "id": "B02", "desc": "禁止 while / do 迴圈", "type": "regex", "pattern": "\\bwhile\\b" },
    { "id": "B03", "desc": "禁止 range-for", "type": "ast", "kind": "CXXForRangeStmt" },
    { "id": "B04", "desc": "必須使用遞迴", "type": "ast", "kind": "RECURSION", "action": "require" },
    { "id": "B05", "desc": "禁止 <algorithm>", "type": "regex", "on": "raw", "pattern": "#\\s*include\\s*<algorithm>" },
    { "id": "B06", "desc": "禁止 STL 容器", "type": "regex", "pattern": "\\b(vector|map|set|list|deque|stack|queue)\\b" },
    { "id": "B07", "desc": "禁止 C 字串函式", "type": "ast", "kind": "CallExpr", "spelling_regex": "^(strcpy|strlen|strcat|strcmp)$" }
  ]
}
```

只查規則、不執行學生程式：

```bash
sudo ./codesim submissions --static-only --rules ban.json --out report.xlsx
```

- 仍至少需要兩份提交。
- 要保留內建禁令，請併入同一個檔案。
- 禁止執行期行為（如開檔寫入）須用 `syscall` 規則，並拿掉 `--static-only`。
- 「禁止全域變數」、「函式行數上限」這類要求目前無法表達。
- 按名稱比對會誤判（例如變數命名為 `set`），樣板內的成員呼叫也可能漏掉。違規請回原始碼確認。

## 檔案格式

```json
{
  "rules": [
    { "id": "S01", "desc": "禁止以下標存取", "type": "ast", "kind": "ArraySubscriptExpr" },
    { "id": "S02", "desc": "必須使用遞迴", "type": "ast", "kind": "RECURSION", "action": "require" },
    { "id": "S03", "desc": "禁止 bits/stdc++.h", "type": "regex", "on": "raw",
      "pattern": "#\\s*include\\s*<bits/stdc\\+\\+\\.h>", "severity": "warning" },
    { "id": "S04", "desc": "禁止開檔寫入", "type": "syscall",
      "token_regex": "^(open|openat|creat):", "args_regex": "O_WRONLY|O_RDWR|O_CREAT" },
    { "id": "S05", "desc": "不可有未使用的變數", "type": "lint", "pattern": "unused" }
  ],
  "feature_regex": { "使用 STL vector": "\\bvector\\s*<" }
}
```

JSON 字串裡的反斜線要寫兩次（`\\s`、`\\b`）。`_` 開頭的欄位（如 `_說明`）可放在最外層或規則內當註解。

## 共用欄位

| 欄位 | 型別 | 預設 | 說明 |
|---|---|---|---|
| `id` | 字串 | 必填 | 規則代號，請勿重複 |
| `desc` | 字串 | 必填 | 顯示在報告中的說明 |
| `type` | 字串 | 必填 | `ast`、`regex`、`syscall`、`lint` |
| `action` | 字串 | `forbid` | `forbid`：出現即違規；`require`：少於 `min` 處即違規 |
| `min` | 非負整數 | `1` | 只對 `require` 有意義 |
| `severity` | 字串 | `error` | 只有 `error` 計入「error 級違規」，其他值一律算 `warning` |
| `langs` | 字串陣列 | `["cpp","c"]` | `cpp`、`c`、`python`。**`syscall` 規則不看此欄**，一律適用所有語言 |
| `enabled` | 布林 | `true` | `false` 即停用（仍會檢查格式） |

`type` 或 `action` 的值不認得、regex 語法錯誤、缺必填欄位時，程式直接結束並指出問題。

## `type: ast`：語法樹

用 clang 語法樹比對提交自身的檔案（系統標頭不算）。巨集展開的內容記在使用巨集的位置。

| 欄位 | 說明 |
|---|---|
| `kind` | 節點種類，必填 |
| `spelling` | 名稱完全相符 |
| `spelling_regex` | 名稱符合 regex；要整個名稱相符請加 `^…$` |
| `operator` | 運算子，只用於三種運算子節點 |
| `ignore_own` | 只用於 `CallExpr`，預設 `false`。`true` 時，呼叫只可能落在提交自己**定義**的函式便不列入 |

`kind` 不分大小寫與底線：`ArraySubscriptExpr` 與 `ARRAY_SUBSCRIPT_EXPR` 相同。**例外**：只認 clang 名稱，例如複合指定（`+=` 等）要寫 `CompoundAssignOperator`；寫 `COMPOUND_ASSIGNMENT_OPERATOR`、`CONSTRUCTOR` 這類 Python 綁定名稱會報錯並提示正確名稱。

| 類別 | 常用 `kind` |
|---|---|
| 運算 | `ArraySubscriptExpr`、`UnaryOperator`、`BinaryOperator`、`CompoundAssignOperator`、`ConditionalOperator` |
| 呼叫與參照 | `CallExpr`、`DeclRefExpr`、`MemberRefExpr` |
| 控制流程 | `IfStmt`、`SwitchStmt`、`CaseStmt`、`ForStmt`、`CXXForRangeStmt`、`WhileStmt`、`DoStmt`、`BreakStmt`、`ContinueStmt`、`GotoStmt` |
| C++ | `CXXNewExpr`、`CXXDeleteExpr`、`LambdaExpr`、`CXXTryStmt`、`CXXThrowExpr`、`UsingDirective` |
| 宣告 | `VarDecl`、`FunctionDecl`、`CXXMethod`、`FunctionTemplate`、`ClassDecl`、`StructDecl` |
| 本工具特有 | `RECURSION` |

**`spelling`（`CallExpr`）**：填不含命名空間的函式名，`sort` 可以，`std::sort` 永遠比不到。建構子呼叫的名稱是類別名（`vector`）；容器下標是 `operator[]`；呼叫 lambda 是 `operator()`。

**`operator`**：一元 `*` `&` `++` `--` `-` `!` `~` `+`（`++`、`--` 含前置與後置）；二元如 `=` `+` `*` `<`；複合指定如 `+=`。

**`RECURSION`**：函式定義中直接呼叫自己。`spelling`、`spelling_regex` 依函式名稱挑選要看的函式（不含命名空間與類別名），例如 `"spelling": "solve"` 加 `require` 表示 `solve` 必須遞迴；v2.0.1 及更早版本忽略這兩個欄位。`operator` 對它無效。

計數以「起始位置」為單位：同一行同一欄只算一次（例如 `a+b+c` 的兩個 `+` 算一處）。

### 抓不到的情形

- **樣板內的成員呼叫**：物件型別相依時沒有名稱，例如樣板參數 `T &l` 的 `l.sort()`。（`std::sort(a, a + n)` 這類呼叫抓得到。）
- **`ignore_own` 與 ADL**：自己定義了 `sort`，又在另一個樣板內以相依引數呼叫不加限定的 `sort(...)`，實例化時仍可能選到 `std::sort`，不會回報。
- **`ignore_own` 與 `inline`**：C 連結的 `inline` 定義可能不產生符號，一律不視為自己的定義。
- **遞迴**：互相遞迴（`f` → `g` → `f`）與樣板函式的自我呼叫不算。
- 下列情形 AST 可能與實際編譯的程式不同：「違規」照常回報（`require` 規則附註「請人工確認」），其餘為「無法分析」。
  - 含 `#line`。
  - 分析用的副本經 g++ 預處理後與提交本身不同。多檔提交中，標頭裡只有部分原始檔啟用的條件區塊（例如只在一個 `.cpp` 定義 `LIB_IMPL`）屬於此類。
  - 系統巨集或系統標頭展開時會用到提交自己的巨集（常數與關鍵字以外），例如以 `__CONCAT` 拼出自己的巨集名。
  - 自訂的常數之後被系統標頭重新定義（例如在 `#include` 之前 `#define NULL 0`）。
  - 使用 `__cdecl`、`_Nonnull`、`__名稱__` 形式的非 GNU 關鍵字、C++ 中的 `_Thread_local` 等 clang 另有意義的名稱、`#pragma clang module`，或 C 提交使用 `#pragma GCC target` / `optimize`。
- 編譯失敗的提交仍以解析到的部分判定，附註「AST 解析錯誤」，`require` 規則可能因此誤判。
- 編譯成功、但 libclang 無法完整解析時（例如 C 提交使用 GNU 巢狀函式等擴充），同樣處理。含該提交的配對只有在 AST / PDG 相似度會提高靜態分數時才計入。

## `type: regex`：原始碼文字

| 欄位 | 預設 | 說明 |
|---|---|---|
| `pattern` | 必填 | [Rust regex](https://docs.rs/regex/latest/regex/#syntax) 語法；不支援前後查找與反向參照 |
| `on` | `clean` | `raw` 比對原始檔；其他任何值都視為 `clean` |

`clean` 會先做三件事，寫 `pattern` 時要配合：

1. 移除註解。
2. 字串與字元常值都換成 `"S"`。
3. C / C++ 的前置處理行（`#include`、`#define` …）清空。**要比對 `#include` 必須用 `on: raw`**；藏在 `#define` 裡的呼叫在 `clean` 下看不到。

`^`、`$` 以行為單位；`.` 不跨行（需要時加 `(?s)`）。每個檔案（含標頭檔）各自比對，每個符合處算一次。位置**只有行號**，多檔提交請搭配同列的程式碼判斷是哪個檔案。

## `type: syscall`：執行期系統呼叫

| 欄位 | 比對對象 |
|---|---|
| `token_regex` | `名稱:類別`，例如 `openat:local`、`write:stdout` |
| `args_regex` | `strace` 的引數原文，含回傳值；字串超過 80 字元會截斷 |

兩者都給時須同時符合；**兩者都不給會比到所有系統呼叫**。

| 類別 | 意義 |
|---|---|
| `stdin` `stdout` `stderr` `fd` | 第一個引數是檔案描述元 |
| `local` | 相對路徑 |
| `lib` `sys` `dev` `proc` `other` | 函式庫路徑、`/usr` 與 `/etc`、`/dev`、`/proc` 與 `/sys`、其他絕對路徑 |
| `self`、`?` | 空路徑、引數沒有路徑 |

`mmap` 分為 `mmap:anon`、`mmap:file`；不帶類別的呼叫只有名稱。被沙箱攔截的呼叫結尾加 `:BLOCKED`。

注意事項：

- 比對的是**完整紀錄**，包含動態載入器開啟函式庫等動作。`token_regex: "^openat:"` 每支 C++ 程式都會中，請用 `args_regex` 或類別縮小範圍；`require` 規則尤其要扣掉這些。
- 次數是所有測資加總，**含變異測資**（位置欄如 `測資 01~截半`）。
- `--static-only` 或編譯失敗時為「無法分析」。

## `type: lint`：診斷代號

`pattern` 比對診斷代號（部分相符、區分大小寫）。來源：

| 工具 | 啟用範圍 | 代號範例 |
|---|---|---|
| `g++` / `gcc` | `-Wall -Wextra` | `-Wunused-variable`、`gcc:error` |
| `clang-tidy` | `bugprone-*`、`clang-analyzer-*`、`performance-*`、`misc-unused-*`、`misc-redundant-expression`、`cppcoreguidelines-init-variables`、`readability-misleading-indentation` | `bugprone-branch-clone` |
| `cppcheck` | `warning,style,performance,portability` | `unusedVariable` |

`clang-tidy` 另外排除 `bugprone-easily-swappable-parameters`、`bugprone-narrowing-conversions`、`clang-analyzer-security.insecureAPI.*`。上表以外的檢查不會執行，針對它們的規則永遠比不到。

同一個問題可能被多個工具各報一次，分別計數。`--no-lint` 或 Python 提交為「無法分析」。

## `feature_regex`：相似度的特徵計數

與作業規則無關，影響的是靜態分數中的「Regex 特徵」。格式為 `"名稱": "regex"`，在 `clean` 後的程式上計數；同名覆蓋內建項目，新名稱附加。

內建名稱：`for迴圈`、`while迴圈`、`do-while`、`if`、`else`、`switch/case`、`return`、`break/continue`、`函式定義`、`陣列下標`、`指標運算`、`遞增遞減`、`複合指定`、`比較運算`、`邏輯運算`、`標準輸入`、`標準輸出`、`endl`、`STL容器`、`排序`、`動態配置`、`struct/class`、`三元運算`。

## 結果狀態

| 狀態 | 意義 |
|---|---|
| 通過 | 未違反 |
| 違規 | 違反；`forbid` 顯示找到幾處 |
| 不適用 | 提交語言不在 `langs` 內 |
| 無法分析 | 缺少判定所需資料，原因寫在附註。**不代表通過** |

Excel 明細每人每規則最多列 50 處，JSON 最多 20 處；次數是完整值。

## 內建規則

| ID | 內容 | 類型 | 嚴重度 | 預設 |
|---|---|---|---|---|
| R01 | 禁止下標 `arr[i]`、`i[arr]` | ast | error | 開 |
| R02 | 必須使用指標解參考 `*p` | ast（require） | error | 開 |
| R03 | 禁止呼叫 `sort` / `qsort` / `stable_sort` | ast | error | 開 |
| R04 | 禁止容器的 `operator[]` | ast | warning | 關 |
| R05 | 禁止 `goto` | ast | error | 開 |
| R06 | 必須使用遞迴 | ast（require） | error | 關 |
| R07 | 不建議 `bits/stdc++.h` | regex（raw） | warning | 開 |
| R08 | 禁止呼叫 `system` / `popen` / `execl` / `execlp` / `execv` / `execvp` / `fork` | regex（clean） | error | 開 |
| R09 | 執行期禁止開檔寫入 | syscall | error | 開 |

使用前請留意：

- **R01** 不含容器的 `v[i]`，需要時啟用 R04。
- **R03** 開啟了 `ignore_own`，學生自己定義的 `sort` 不算違規；自訂規則檔要同樣效果須自行加上。`partial_sort` 等其他排序不在清單內。
- **R07** 用 `raw` 比對，註解掉的 `#include` 也算。
- **R08** 只看文字：`vfork`、`execve` 等不在清單，寫在 `#define` 裡也看不到。執行期沙箱仍會攔截，請一併查看「沙箱攔截」。
