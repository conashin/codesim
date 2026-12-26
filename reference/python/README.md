# codesim — 程式碼相似度檢查器（C++11 為主）

把一整班的作業丟進沙箱執行，攔截 syscall、記錄函式庫呼叫，再加上 regex / token 靜態比對與作業規則檢查，最後輸出一份 Excel。

```
python3 -m codesim 作業資料夾/ --tests 測資資料夾/ --out report.xlsx
```

## 需求

| 項目 | 用途 | 沒有時 |
|---|---|---|
| Linux、Python ≥ 3.10 | 必要 | — |
| `g++`（C++11）/ `gcc` | 編譯提交 | 必要 |
| `strace` | 攔截與記錄 syscall | 行為比對只剩輸出一致率 |
| `unshare`（util-linux） | 無網路、獨立 mount namespace | 網路只靠 syscall 攔截 |
| `valgrind` | callgrind：API 呼叫與指令數 | 少了這兩項行為指標（`--no-valgrind`） |
| `objdump`（binutils） | -O2 機器碼比對 | 少了機器碼指標 |
| `pip install libclang openpyxl` | AST 規則檢查、輸出 Excel | AST 規則顯示「無法分析」 |

建議在容器或 VM 內**以 root 啟動**：受測程式會被降權成 `nobody` 執行，工作目錄放在 `/var/lib/codesim`。

## 輸入格式

```
submissions/
  alice.cpp            ← 單一檔案 = 一份提交（檔名即學生 ID）
  bob/                 ← 或一個資料夾 = 一份提交（多檔 .cpp/.h 一起編譯）
    main.cpp
    util.h
tests/
  01.in  01.out        ← .out（或 .ans）可省略；有的話才能算 AC/WA 與「共同錯誤」
  02.in  02.out
```

## 會做哪些事

1. **沙箱執行**（每份提交 × 每組測資，另外自動產生變異測資）
   - `rlimit`：CPU、記憶體、輸出大小、開檔數、core dump 關閉；牆鐘逾時殺整個 process group
   - `unshare -n -i -m`：沒有網路；`/tmp`、`/var/tmp`、`/dev/shm` 換成拋棄式 tmpfs
   - `strace -u nobody`：受測程式以 nobody 執行，追蹤檔放在它碰不到的地方
   - **syscall 攔截**：`fork/clone`、所有網路、`kill/ptrace/mount`、刪檔改名改權限等 63 種 syscall 用 fault injection 直接回傳 `EPERM`，不會進入核心；第 2 次以後的 `execve` 回傳 `EACCES`
   - 連結一個 `constructor(101)` 起始標記，標記前的動態載入器 syscall 全部切掉，只留下程式本身的行為
2. **行為（邏輯）相似度**：syscall 3-gram / 直方圖 / 序列 LCS、輸出一致率、變異測資行為一致率、callgrind 的函式庫 API 呼叫 cosine、自身程式指令數相似度、**共同錯誤數**
3. **靜態相似度**：regex 去註解與字串 → token 正規化 → 5-gram Jaccard、Winnowing（MOSS，idf 加權）、Greedy String Tiling（JPlag，附相符行號）、regex 特徵向量、-O2 機器碼 opcode 比對
4. **作業規則檢查**（見下節）
5. **Excel 報告**：所有分數與判定都是公式，改『設定』工作表的權重或門檻會即時重算

## 作業規則（例如「禁止 arr[i]，必須用指標」）

規則寫在 JSON，預設檔在 `codesim/default_rules.json`。建議複製一份來改：

```
cp codesim/default_rules.json hw3_rules.json
python3 -m codesim subs/ --tests tests/ --rules hw3_rules.json --out hw3.xlsx
```

三種規則：

| type | 檢查對象 | 範例 |
|---|---|---|
| `ast` | clang 語法樹（`-std=c++11`），最精準 | `{"kind": "ARRAY_SUBSCRIPT_EXPR", "action": "forbid"}` |
| `regex` | 去註解/字串後的程式碼（`"on": "clean"`）或原始檔（`"raw"`） | `{"pattern": "#\\s*include\\s*<bits/stdc\\+\\+\\.h>", "on": "raw"}` |
| `syscall` | 沙箱執行時的 syscall | `{"token_regex": "^openat:", "args_regex": "O_WRONLY|O_CREAT"}` |

`action` 為 `forbid`（出現就違規）或 `require`（少於 `min` 處就違規）。`enabled: false` 可暫時關閉。

**為什麼「禁止 arr[i]」要用 AST 而不是 regex**：regex 會把 `int arr[10]`、`new int[n]`、`delete[] p`、lambda `[&]` 都誤判成違規，而且學生寫 `#define AT(a,i) a[i]` 或 `3[arr]` 就能繞過。AST 規則 `ARRAY_SUBSCRIPT_EXPR` 只抓真正的下標運算（含巨集展開與反寫），宣告與 `*(arr+i)` 不受影響。`std::vector` 的 `v[i]` 是 `operator[]` 呼叫，另有規則 R04（預設關閉）。

常用 AST kind：`ARRAY_SUBSCRIPT_EXPR`、`UNARY_OPERATOR`（配 `"operator": "*"` 或 `"&"`）、`CALL_EXPR`（配 `spelling` / `spelling_regex` 指定函式名）、`GOTO_STMT`、`WHILE_STMT`、`FOR_STMT`、`CXX_FOR_RANGE_STMT`、`TYPE_REF` / `TEMPLATE_REF`（配 `spelling_regex: "vector"`）、`RECURSION`（本工具特製：函式直接呼叫自己）。完整列表見 `clang.cindex.CursorKind`。

## 常用參數

```
--jobs N           平行數（預設 CPU 數）
--cpu 2 --wall 6   每次執行的 CPU / 牆鐘秒數上限
--mem 512          記憶體上限 MB
--mutate 3         用前 3 組測資產生變異測資（0 = 關閉）
--no-valgrind      跳過 callgrind（大量作業時較快）
--allow-threads    允許 clone（多執行緒作業才需要）
```

## 判讀注意

- 分數只用來**排序與篩選**，請到『比對區段』看相符行號、逐段比對原始碼後再下結論。
- 學生小程式的 syscall 軌跡幾乎都一樣（只有 read/write），所以 syscall 指標權重刻意偏低；真正有鑑別力的行為訊號是 API 呼叫、指令數、變異測資行為與共同錯誤。
- 共同錯誤（同一組測資輸出一模一樣的錯誤答案）是強證據，但 `int` 溢位這種常見錯誤也可能巧合，所以必須搭配靜態分數。
- 預設權重與門檻是工具預設值，不是用標記資料訓練出來的；請依班級實際分布在『設定』調整。
- 沙箱是多層防護但不是虛擬機器等級的隔離；在不受信任的環境請再包一層容器。
