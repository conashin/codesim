//! Survey of similarity methods shown in the '方法說明' sheet (ported from reference/python).
// (方法, 類別, 核心概念, 能抵抗的改寫, 弱點, 代表文獻/工具, 本工具)
pub const METHODS: &[[&str; 7]] = &[
    ["difflib / LCS 比率", "文字", "逐行或逐字找最長共同子序列，相似度 = 2×相符長度 ÷ 總長度。", "原封不動的複製；正規化後可抵抗空白、註解修改", "改名、重排、語法改寫就失效；O(n²)", "Ratcliff & Metzener 1988 (Python difflib)", "已實作：文字行相似（先用 regex 去註解、壓空白）"],
    ["Levenshtein 編輯距離", "文字", "把 A 改成 B 所需的最少插入、刪除、替換次數，再以長度正規化。", "小幅修改", "區塊搬移代價很高；大檔案慢", "Levenshtein 1966", "未實作（由 GST 取代）"],
    ["Regex 正規化", "文字（前處理）", "去註解、壓空白、識別字換成 ID、常數換成 N/S、去除 #include，再交給其他方法。", "改名、改註解、改常數", "regex 無法完整解析 C++ 模板與巨集", "—", "已實作：所有 token 類方法的前處理"],
    ["Token n-gram Jaccard / 包含率", "Token", "正規化 token 串切成 k-gram 集合，比 Jaccard 或包含率。", "改名、排版、部分複製（包含率）", "插入死碼稀釋 Jaccard；區塊內重排會打斷 n-gram", "—", "已實作：Token n-gram (k=5)"],
    ["Winnowing (MOSS)", "Token / 指紋", "對所有 k-gram 雜湊，每個視窗 w 取最小值當指紋；保證長度 ≥ w+k−1 的相符一定被找到。", "插入、刪除、區塊搬移；可擴展到大量作業", "沒有語意；細碎重排與死碼會降分", "Schleimer, Wilkerson, Aiken, SIGMOD 2003 — https://sschleimer.warwick.ac.uk/Maths/winnowing.pdf", "已實作：Winnowing (k=5, w=4)，並以全班出現頻率做 idf 加權壓低樣板碼"],
    ["Greedy String Tiling (JPlag)", "Token", "反覆找最長且未標記的共同 token 子字串（≥ 最小長度）當作 tile，相似度 = 2×覆蓋 ÷ 總長。", "區塊搬移、改名、整段重排", "區塊內插入 token 會切斷 tile", "Wise 1993; Prechelt et al., J.UCS 2002 (JPlag)", "已實作：GST (最小長度 8，雜湊索引加速；超過運算上限時不計)，並輸出相符行號區段"],
    ["Dolos", "Token / 指紋", "用 tree-sitter 依語法樹切 token，再做 winnowing 指紋與視覺化。", "同 Winnowing，且不受識別字與排版影響", "仍屬 token 指紋的限制", "Maertens et al., SoftwareX 2024 — https://github.com/dodona-edu/dolos", "未實作（可作為外部引擎）"],
    ["Sherlock", "Token / 文字", "去空白與註解後轉 token 串，找共同 token 段。", "原封複製與簡單修改", "無完整 parser，對結構改寫較弱", "Joy & Luck, IEEE Trans. Education 1999", "未實作"],
    ["AST 子樹雜湊 (CloneDR)", "樹", "由下而上雜湊每個子樹，同雜湊桶內再比對，向上擴展成最大 clone。", "改名、排版、表達式層級改寫", "語句重排與插入節點會改變雜湊；需要完整 parser", "Baxter et al., ICSM 1998", "已實作：AST 路徑與子樹雜湊的加權 Jaccard（libclang）"],
    ["樹編輯距離 (Zhang-Shasha / APTED)", "樹", "把一棵有序樹變成另一棵所需的最少節點操作。", "小型結構修改", "昂貴，只適合函式大小；對重排敏感", "Zhang & Shasha 1989; Pawlik & Augsten 2016", "未實作"],
    ["Deckard 特徵向量", "樹 / 向量", "每個子樹算 AST 節點種類計數向量，用 LSH 找近似重複。", "改名、子樹內部分重排", "忽略順序造成誤判；參數需調整", "Jiang et al., ICSE 2007", "近似：Regex 特徵向量（以 regex 計數迴圈、分支、指標運算等）"],
    ["CFG 比對", "圖", "每個函式建控制流程圖，比較圖結構。", "改名、不影響流程的語句重排、迴圈改寫（部分）", "需要編譯器前端；圖同構很昂貴", "—", "近似：-O2 機器碼 opcode 比對"],
    ["PDG 比對 (GPLAG)", "圖", "建程式相依圖（資料與控制相依），以子圖同構比對並用過濾器減少候選。", "語句重排、死碼插入、改名", "昂貴；C++ 指標別名使 PDG 不精確", "Liu et al., KDD 2006", "近似：相依邊多重集合的加權 Jaccard（不做子圖同構與別名分析）"],
    ["呼叫圖比對", "圖", "比較函式層級呼叫圖。", "函式內部修改", "太粗；小程式只有 main；拆分/內嵌函式會改變", "—", "未實作"],
    ["Halstead / McCabe 度量", "度量", "計算運算子/運算元、圈複雜度、行數等數值向量後比距離。", "很弱的整體相似", "鑑別力低、容易被操弄；同題目自然聚集", "Ottenstein 1976; Faidhi & Robinson 1987", "近似：Regex 特徵向量（權重低）"],
    ["Lint 警告比對", "度量", "以 g++ 警告、clang-tidy、cppcheck 找出程式缺陷，比較兩份共有的罕見警告。", "改名、排版（缺陷跟著程式碼走）", "樣本少、容易巧合；修掉警告即失效", "—", "已實作：共有罕見 lint 警告數（資訊欄，不計分）與 lint 規則"],
    ["System-call 軌跡胎記", "動態", "在相同輸入下執行並記錄 syscall 序列（含相依關係），比較序列或圖。", "與原始碼改寫無關：改名、重排、死碼、迴圈改寫、拆函式", "學生小程式的 syscall 幾乎都只有 read/write/brk，鑑別力很低", "Wang et al., ACSAC 2009 — https://pure.psu.edu/en/publications/detecting-software-theft-via-system-call-based-birthmarks/", "已實作：strace 攔截 + 3-gram Jaccard / 直方圖 cosine / 序列 LCS；以起始標記去除載入器雜訊"],
    ["API 呼叫胎記", "動態", "記錄執行期呼叫的函式庫 API 序列或集合並比較。", "同 syscall，但粒度更細（scanf、new[]、sort…）", "需要動態插樁", "Schuler, Dallmeier, Lindig, WSR 2006 / ASE 2007 — https://www.st.cs.uni-saarland.de/publications/files/schuler-wsr-2006.pdf", "已實作：valgrind callgrind 取得學生程式對函式庫的呼叫次數 (cosine) 與自身指令數"],
    ["動態相依圖 / 全程式路徑胎記", "動態", "插樁記錄執行指令間的資料與控制相依再比圖。", "大多數原始碼改寫", "需 Pin/Valgrind 重度插樁，很慢", "Wang et al., CCS 2009; Myles & Collberg, ISC 2004", "未實作"],
    ["輸入輸出等價測試", "動態", "相同測資下比較 stdout 與結束碼；相同的『錯誤』輸出才是強證據。", "與語言無關", "無法區分抄襲與兩份獨立的正確解", "—", "已實作：輸出一致率、共同錯誤數，以及自動產生的變異測資行為一致率"],
    ["程式碼嵌入 (code2vec / CodeBERT / UniXcoder)", "學習", "把程式碼轉成向量後比 cosine；在 clone benchmark 上 F1 很高。", "語意層級 clone、大幅改寫", "需 GPU；不透明，難向學生說明；可被對抗攻擊", "Alon 2019; Feng 2020; Guo 2022", "未實作"],
    ["LLM 判讀", "學習", "請大型語言模型判斷兩份程式是否抄襲並解釋。", "重度改寫", "成本高、不穩定、無校準分數；只適合複查少數名單", "—", "未實作（建議僅用於高分名單的人工複查輔助）"],
];

// 混淆手法 × 方法類別 (Y=能抵抗, P=部分, N=失效)；文獻判斷，非本工具實測
pub const OBFUSCATION_COLS: &[&str] = &[
    "文字/LCS",
    "正規化 token (n-gram/Winnowing/GST)",
    "AST 雜湊/TED",
    "Deckard 向量",
    "PDG/CFG",
    "度量",
    "Syscall/I-O 行為",
];
pub const OBFUSCATION: &[[&str; 8]] = &[
    ["改識別字名稱", "N (正規化後 Y)", "Y", "Y", "Y", "Y", "Y", "Y"],
    ["改註解/空白/排版", "正規化後 Y", "Y", "Y", "Y", "Y", "Y", "Y"],
    ["重排互不相依的語句", "N", "P", "P", "Y", "Y", "Y", "Y"],
    ["重排函式/區塊", "N", "Y (GST、Winnowing)", "P", "Y", "Y", "Y", "Y"],
    ["插入死碼", "N", "P (Jaccard 降；包含率與 GST 部分可)", "P", "P", "Y", "N", "Y"],
    ["改迴圈型態 (for/while/遞迴)", "N", "N", "P", "P", "P", "P", "Y"],
    ["拆分/合併/內嵌函式", "N", "P", "N", "P", "P", "P", "Y"],
    ["替換表達式、改型別/常數", "N", "P", "P", "P", "Y", "P", "Y"],
    ["換演算法 (語意改寫)", "N", "N", "N", "N", "N", "N", "P"],
];
