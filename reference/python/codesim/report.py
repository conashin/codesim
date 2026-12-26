"""Excel report. Raw measurements are values; every score / verdict is a live formula driven by
the weights and thresholds on the '設定' sheet."""
from __future__ import annotations

import re
import statistics
from collections import Counter, defaultdict
from pathlib import Path

from openpyxl import Workbook
from openpyxl.comments import Comment
from openpyxl.formatting.rule import CellIsRule, ColorScaleRule, FormulaRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from . import __version__
from .engine import DYN_W, OVERALL_W, STATIC_W, THRESH, Analysis
from .methods import METHODS, OBFUSCATION, OBFUSCATION_COLS
from .sandbox import CPP_STD, LINK_UNIFORM

FONT = "Arial"
F_BASE = Font(name=FONT, size=10)
F_BOLD = Font(name=FONT, size=10, bold=True)
F_HDR = Font(name=FONT, size=10, bold=True, color="FFFFFF")
F_TITLE = Font(name=FONT, size=16, bold=True, color="1F3864")
F_SUB = Font(name=FONT, size=10, italic=True, color="595959")
F_INPUT = Font(name=FONT, size=10, color="0000FF", bold=True)
F_LINK = Font(name=FONT, size=10, color="008000")
FILL_HDR = PatternFill("solid", fgColor="1F3864")
FILL_GRP_S = PatternFill("solid", fgColor="2E75B6")
FILL_GRP_D = PatternFill("solid", fgColor="548235")
FILL_GRP_R = PatternFill("solid", fgColor="7F6000")
FILL_INPUT = PatternFill("solid", fgColor="FFFF00")
FILL_SECTION = PatternFill("solid", fgColor="D9E1F2")
FILL_RED = PatternFill("solid", fgColor="F8CBAD")
FILL_AMBER = PatternFill("solid", fgColor="FFE699")
FILL_GREEN = PatternFill("solid", fgColor="C6EFCE")
THIN = Side(style="thin", color="BFBFBF")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
WRAP = Alignment(wrap_text=True, vertical="top")
CENTER = Alignment(horizontal="center", vertical="center", wrap_text=True)

S_PAIRS = "配對明細"
S_CFG = "設定"


def q(sheet: str) -> str:
    return f"'{sheet}'"


# ---------------------------------------------------------------- config layout
CFG_ROWS = [
    # key, group, label, value, explanation
    ("w_text", "靜態權重", "文字行相似 (difflib)", STATIC_W["text"], "去註解/壓空白後逐行 LCS 比率"),
    ("w_token", "靜態權重", "Token 5-gram Jaccard", STATIC_W["token_ngram"], "識別字→ID、常數→N/S 後的 5-gram 集合"),
    ("w_winnow", "靜態權重", "Winnowing 指紋 (idf 加權)", STATIC_W["winnow"], "MOSS 演算法；全班常見的樣板指紋權重較低"),
    ("w_gst", "靜態權重", "Greedy String Tiling", STATIC_W["gst"], "JPlag 演算法；最小相符長度 8 個 token"),
    ("w_feature", "靜態權重", "Regex 特徵向量 cosine", STATIC_W["feature"], "迴圈、分支、指標運算、I/O 等 regex 計數"),
    ("w_asm", "靜態權重", "-O2 機器碼 opcode 5-gram", STATIC_W["asm"], "編譯器把改名、死碼、迴圈型態都正規化掉"),
    ("w_sysng", "行為權重", "Syscall 3-gram Jaccard", DYN_W["sys_ngram"], "strace 攔截的 syscall（已去除載入器雜訊）"),
    ("w_syshist", "行為權重", "Syscall 直方圖 cosine", DYN_W["sys_hist"], "log 縮放後的 syscall 次數"),
    ("w_sysseq", "行為權重", "Syscall 序列 LCS 比率", DYN_W["sys_seq"], "各測資的壓縮序列平均"),
    ("w_io", "行為權重", "原始測資輸出一致率", DYN_W["io_equiv"], "正確解彼此本來就一致，故權重低"),
    ("w_quirk", "行為權重", "變異測資行為一致率", DYN_W["quirk"], "空輸入、截半、數量不符…時的輸出/崩潰型態"),
    ("w_api", "行為權重", "函式庫 API 呼叫 cosine", DYN_W["api"], "callgrind：學生程式呼叫 scanf/new[]/sort… 的次數"),
    ("w_ir", "行為權重", "自身程式指令數相似", DYN_W["ir"], "min/max，反映演算法與實作細節"),
    ("w_static", "綜合權重", "靜態分數權重", OVERALL_W["static"], ""),
    ("w_dyn", "綜合權重", "行為分數權重", OVERALL_W["dynamic"], "某配對沒有行為分數時，綜合分數 = 靜態分數"),
    ("t_high", "判定門檻", "高度可疑：綜合分數 ≥", THRESH["high"], ""),
    ("t_mid", "判定門檻", "需人工複查：綜合分數 ≥", THRESH["mid"], ""),
    ("t_sw_high", "判定門檻", "高度可疑：有共同錯誤且靜態 ≥", THRESH["sw_high"], "同一組測資輸出『一樣的錯誤答案』"),
    ("t_sw_review", "判定門檻", "需人工複查：有共同錯誤且靜態 ≥", THRESH["sw_review"], ""),
    ("t_z", "判定門檻", "需人工複查：靜態分數班級 z ≥", THRESH["z"], "相對全班配對的標準分數"),
]
CFG_FIRST_ROW = 5
CFG = {key: f"{q(S_CFG)}!$C${CFG_FIRST_ROW + i}" for i, (key, *_r) in enumerate(CFG_ROWS)}

# pairs sheet columns
PC = {
    "rank": "A", "a": "B", "b": "C", "lang": "D",
    "text": "E", "token_ngram": "F", "winnow": "G", "winnow_contain": "H", "gst": "I", "feature": "J", "asm": "K",
    "static": "L",
    "sys_ngram": "M", "sys_hist": "N", "sys_seq": "O", "io_equiv": "P", "quirk": "Q", "api": "R", "ir": "S",
    "dyn": "T", "shared_wrong": "U", "rare": "V", "overall": "W", "z": "X", "verdict": "Y",
    "regions": "Z", "rare_ex": "AA", "notes": "AB", "key": "AC",
}
STATIC_TERMS = [("text", "w_text"), ("token_ngram", "w_token"), ("winnow", "w_winnow"), ("gst", "w_gst"),
                ("feature", "w_feature"), ("asm", "w_asm")]
DYN_TERMS = [("sys_ngram", "w_sysng"), ("sys_hist", "w_syshist"), ("sys_seq", "w_sysseq"), ("io_equiv", "w_io"),
             ("quirk", "w_quirk"), ("api", "w_api"), ("ir", "w_ir")]


def _weighted(terms, r):
    num = "+".join(f"IF(ISNUMBER({PC[m]}{r}),{PC[m]}{r}*{CFG[w]},0)" for m, w in terms)
    den = "+".join(f"IF(ISNUMBER({PC[m]}{r}),{CFG[w]},0)" for m, w in terms)
    return f'=IF(({den})=0,"",({num})/({den}))'


def short_api(name: str) -> str:
    prev = None
    while prev != name:
        prev = name
        name = re.sub(r"<[^<>]*>", "", name)
    name = name.replace("std::", "").replace("__cxx11::", "")
    name = re.sub(r"\s+", " ", name)
    return name[:70]


# ---------------------------------------------------------------- helpers
def _hdr(ws, row, headers, fill=FILL_HDR, height=32):
    for c, h in enumerate(headers, 1):
        cell = ws.cell(row=row, column=c, value=h)
        cell.font, cell.fill, cell.alignment, cell.border = F_HDR, fill, CENTER, BORDER
    ws.row_dimensions[row].height = height


def _widths(ws, widths: dict[str, float]):
    for col, w in widths.items():
        ws.column_dimensions[col].width = w


def _style_range(ws, r1, r2, c1, c2, fmt=None, align=None):
    for r in range(r1, r2 + 1):
        for c in range(c1, c2 + 1):
            cell = ws.cell(row=r, column=c)
            f = cell.font
            plain = not f.bold and (f.color is None or f.color.rgb in (None, "FF000000"))
            if plain:
                cell.font = F_BASE
            cell.border = BORDER
            if fmt:
                cell.number_format = fmt
            if align:
                cell.alignment = align


_LITERAL_EQ: set[str] = set()


def _t(v):
    """Arbitrary text (code, regex, stderr) must never be interpreted as a formula."""
    if isinstance(v, str) and v.startswith("="):
        _LITERAL_EQ.add(v)
    return v


def _fix_text_cells(wb):
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for c in row:
                if c.data_type == "f" and c.value in _LITERAL_EQ:
                    c.data_type = "s"


def _title(ws, text, sub=None):
    ws["A1"] = text
    ws["A1"].font = F_TITLE
    if sub:
        ws["A2"] = sub
        ws["A2"].font = F_SUB


def _verdict_cf(ws, rng):
    ws.conditional_formatting.add(rng, CellIsRule(operator="equal", formula=['"高度可疑"'], fill=FILL_RED,
                                                  font=Font(name=FONT, bold=True, color="9C0006")))
    ws.conditional_formatting.add(rng, CellIsRule(operator="equal", formula=['"需人工複查"'], fill=FILL_AMBER,
                                                  font=Font(name=FONT, bold=True, color="7F6000")))
    ws.conditional_formatting.add(rng, CellIsRule(operator="equal", formula=['"正常"'], fill=FILL_GREEN))


def _score_scale(ws, rng):
    ws.conditional_formatting.add(rng, ColorScaleRule(start_type="num", start_value=0, start_color="FFFFFF",
                                                      mid_type="num", mid_value=0.5, mid_color="FFE699",
                                                      end_type="num", end_value=1, end_color="F8696B"))


# ---------------------------------------------------------------- sheets
def write_report(a: Analysis, out: Path):
    wb = Workbook()
    ws_sum = wb.active
    ws_sum.title = "摘要"
    ws_pairs = wb.create_sheet(S_PAIRS)
    ws_mat = wb.create_sheet("相似度矩陣")
    ws_rules = wb.create_sheet("規則總覽")
    ws_rdet = wb.create_sheet("規則違規明細")
    ws_sb = wb.create_sheet("沙箱攔截")
    ws_run = wb.create_sheet("執行紀錄")
    ws_hist = wb.create_sheet("Syscall直方圖")
    ws_api = wb.create_sheet("API呼叫")
    ws_feat = wb.create_sheet("靜態特徵")
    ws_reg = wb.create_sheet("比對區段")
    ws_cfg = wb.create_sheet(S_CFG)
    ws_m = wb.create_sheet("方法說明")

    names = [s.name for s in a.subs]
    n_pairs = len(a.pairs)
    last = 1 + n_pairs

    # static z (python mirror only for ordering & region export)
    st_scores = [p.static_score() for p in a.pairs]
    mu = statistics.mean(st_scores) if st_scores else 0
    sd = statistics.stdev(st_scores) if len(st_scores) > 1 else 0
    py_verdict = {(p.a, p.b): p.verdict((p.static_score() - mu) / sd if sd else 0) for p in a.pairs}

    _write_config(ws_cfg, a)
    _write_pairs(ws_pairs, a, last)
    _write_matrix(ws_mat, names, last)
    rule_cols = _write_rules(ws_rules, ws_rdet, a)
    blocked_total = _write_sandbox(ws_sb, a)
    _write_runs(ws_run, a)
    _write_hist(ws_hist, a)
    _write_api(ws_api, a)
    _write_features(ws_feat, a)
    _write_regions(ws_reg, a, py_verdict)
    _write_methods(ws_m)
    _write_summary(ws_sum, a, last, rule_cols, blocked_total)

    for ws in wb.worksheets:
        ws.sheet_view.showGridLines = False
    _fix_text_cells(wb)
    wb.save(out)


def _write_config(ws, a: Analysis):
    _title(ws, "設定：權重與判定門檻", "藍字黃底的儲存格可以直接修改，『配對明細』『相似度矩陣』『摘要』會即時重算。權重不必加總為 1（公式會自動正規化）。")
    _hdr(ws, 4, ["群組", "參數", "值", "說明"])
    for i, (key, grp, label, val, expl) in enumerate(CFG_ROWS):
        r = CFG_FIRST_ROW + i
        ws.cell(r, 1, grp)
        ws.cell(r, 2, label)
        c = ws.cell(r, 3, val)
        ws.cell(r, 4, expl)
        _style_range(ws, r, r, 1, 4, align=WRAP)
        c.font, c.fill, c.number_format = F_INPUT, FILL_INPUT, "0.00"
    r = CFG_FIRST_ROW + len(CFG_ROWS) + 1
    ws.cell(r, 1, "預設值來源").font = F_BOLD
    ws.cell(r, 2, "權重與門檻為工具預設（依研究調查的建議：靜態為主、行為為佐證；門檻偏保守），"
                  "不是由有標記的資料訓練而來。請依課程實際分布調整。").alignment = WRAP
    ws.merge_cells(start_row=r, start_column=2, end_row=r, end_column=4)
    ws.row_dimensions[r].height = 30

    r += 2
    ws.cell(r, 1, "沙箱與執行環境（本次實際使用，僅供參考）").font = F_BOLD
    ws.cell(r, 1).fill = FILL_SECTION
    ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=4)
    info = a.sandbox_info
    lim = a.limits
    rows = [
        ("編譯", f"g++ -std={CPP_STD} -O2 {' '.join(LINK_UNIFORM)}（C：gcc -std=c11 -O2）"),
        ("資源限制", f"CPU {lim.cpu_sec}s、牆鐘 {lim.wall_sec}s、記憶體 {lim.mem_mb} MB、輸出檔 {lim.fsize_mb} MB、"
                   f"開檔數 {lim.nofile}、core dump 關閉"),
        ("Namespace", "unshare：獨立 network（無網路）、IPC、mount；/tmp、/var/tmp、/dev/shm 換成拋棄式 tmpfs"
         if info.netns else "未啟用"),
        ("降權", "受測程式以 nobody 身分執行（strace -u），追蹤檔放在受測程式無法存取的目錄" if info.privdrop else "未降權"),
        ("Syscall 攔截", f"strace -f 追蹤全部 syscall；以 fault injection 讓下列 {len(info.blocked)} 種直接回傳 EPERM："
                        + ", ".join(info.blocked)),
        ("execve", "第 2 次以後的 execve/execveat 一律回傳 EACCES（只允許啟動受測程式本身）"),
        ("去雜訊", "連結一個 constructor(101) 起始標記；標記之前的動態載入器 syscall 全部切除"),
        ("callgrind", f"以 valgrind callgrind 在測資 {a.profile_test} 上剖析（同樣在沙箱內、同樣攔截）"
         if a.profile_test else "未啟用"),
        ("變異測資", f"自動產生 {len(a.mutants)} 組：" + "、".join(m.name for m in a.mutants[:20])),
    ] + [("注意", n) for n in info.notes]
    for k, v in rows:
        r += 1
        ws.cell(r, 1, k).font = F_BOLD
        ws.cell(r, 2, v).alignment = WRAP
        ws.merge_cells(start_row=r, start_column=2, end_row=r, end_column=4)
        ws.row_dimensions[r].height = max(18, 15 * (1 + len(v) // 75))
    _widths(ws, {"A": 16, "B": 34, "C": 10, "D": 62})
    ws.freeze_panes = "A5"


def _write_pairs(ws, a: Analysis, last: int):
    heads = ["#", "提交 A", "提交 B", "語言",
             "文字行相似", "Token 5-gram", "Winnowing (idf)", "Winnow 包含率", "GST", "Regex 特徵", "機器碼 opcode",
             "靜態分數",
             "Syscall 3-gram", "Syscall 直方圖", "Syscall 序列", "輸出一致率", "變異測資行為", "API 呼叫", "指令數相似",
             "行為分數", "共同錯誤數", "共有罕見字串", "綜合分數", "靜態 z", "判定",
             "主要相符區段 (A 行 ↔ B 行, token 數)", "共有罕見字串/註解", "備註", "配對鍵"]
    _hdr(ws, 1, heads, height=44)
    for c in range(5, 12):
        ws.cell(1, c).fill = FILL_GRP_S
    for c in range(13, 20):
        ws.cell(1, c).fill = FILL_GRP_D
    for c in (12, 20, 23):
        ws.cell(1, c).fill = FILL_GRP_R
    comments = {
        "H": "資訊欄：max(|A∩B|/|A|, |A∩B|/|B|)，抓『一份包含在另一份裡』；不計入分數",
        "U": "原始測資中，兩份都答錯且輸出完全相同的組數（強證據）",
        "V": "只有這兩份出現、長度 ≥ 6 的字串常數或註解數（資訊欄，不計分）",
        "X": "(靜態分數 − 全班配對平均) ÷ 標準差",
        "K": "-O2 編譯後學生自身函式的 opcode 5-gram Jaccard；Python 無此項",
        "Q": "空輸入、截半、首數+3、首數=0、正負反轉、夾雜字元 等變異輸入下，(狀態, 訊號, 輸出) 完全相同的比例",
    }
    for col, txt in comments.items():
        ws[f"{col}1"].comment = Comment(txt, "codesim")
    for i, p in enumerate(a.pairs):
        r = i + 2
        ws[f"A{r}"] = i + 1
        ws[f"B{r}"], ws[f"C{r}"] = p.a, p.b
        ws[f"D{r}"] = p.lang_a if p.lang_a == p.lang_b else f"{p.lang_a}/{p.lang_b}"
        for k in ("text", "token_ngram", "winnow", "winnow_contain", "gst", "feature", "asm"):
            v = p.s.get(k)
            ws[f"{PC[k]}{r}"] = None if v is None else round(v, 4)
        for k in ("sys_ngram", "sys_hist", "sys_seq", "io_equiv", "quirk", "api", "ir"):
            v = p.d.get(k)
            ws[f"{PC[k]}{r}"] = None if v is None else round(v, 4)
        ws[f"{PC['shared_wrong']}{r}"] = p.d.get("shared_wrong") if p.d else None
        ws[f"{PC['rare']}{r}"] = len(p.rare_shared)
        ws[f"{PC['static']}{r}"] = _weighted(STATIC_TERMS, r)
        ws[f"{PC['dyn']}{r}"] = _weighted(DYN_TERMS, r)
        L, T, U, W, X = (f"{PC[k]}{r}" for k in ("static", "dyn", "shared_wrong", "overall", "z"))
        ws[W] = f"=IF(ISNUMBER({T}),({L}*{CFG['w_static']}+{T}*{CFG['w_dyn']})/({CFG['w_static']}+{CFG['w_dyn']}),{L})"
        ws[X] = f"=IFERROR(({L}-AVERAGE($L$2:$L${last}))/STDEV($L$2:$L${last}),0)"
        ws[f"{PC['verdict']}{r}"] = (
            f'=IF(OR({W}>={CFG["t_high"]},AND({L}>={CFG["t_sw_high"]},N({U})>0)),"高度可疑",'
            f'IF(OR({W}>={CFG["t_mid"]},{X}>={CFG["t_z"]},AND(N({U})>0,{L}>={CFG["t_sw_review"]})),"需人工複查","正常"))')
        ws[f"{PC['regions']}{r}"] = "；".join(f"{la[0]}-{la[1]} ↔ {lb[0]}-{lb[1]} ({k})" for la, lb, k in p.regions[:3])
        ws[f"{PC['rare_ex']}{r}"] = _t("；".join(x.split(":", 1)[1][:40] for x in p.rare_shared[:3]))
        ws[f"{PC['notes']}{r}"] = p.notes
        ws[f"{PC['key']}{r}"] = f'={PC["a"]}{r}&"|"&{PC["b"]}{r}'
    if a.pairs:
        _style_range(ws, 2, last, 1, 29)
        for col in "EFGHIJKLMNOPQRSTWX":
            for r in range(2, last + 1):
                ws[f"{col}{r}"].number_format = "0.00"
        for col in ("L", "T", "W"):
            for r in range(2, last + 1):
                ws[f"{col}{r}"].font = F_BOLD
        _score_scale(ws, f"E2:T{last}")
        _score_scale(ws, f"W2:W{last}")
        _verdict_cf(ws, f"Y2:Y{last}")
        ws.conditional_formatting.add(f"U2:U{last}", CellIsRule(operator="greaterThan", formula=["0"], fill=FILL_RED))
    _widths(ws, {"A": 5, "B": 11, "C": 11, "D": 8, **{c: 9.5 for c in "EFGHIJKLMNOPQRSTUVWX"},
                 "Y": 12, "Z": 40, "AA": 34, "AB": 30, "AC": 14})
    ws.column_dimensions["AC"].hidden = True
    ws.freeze_panes = "E2"
    ws.auto_filter.ref = f"A1:AB{last}"


def _write_matrix(ws, names, last):
    _title(ws, "相似度矩陣", "數值取自『配對明細』（公式連動）。紅色越深越相似；空白表示無法計算（例如編譯失敗）。")
    n = len(names)
    blocks = [("綜合分數", "overall"), ("靜態分數", "static"), ("行為分數", "dyn")]
    row = 4
    pr = q(S_PAIRS)
    for title, key in blocks:
        ws.cell(row, 1, title).font = F_BOLD
        ws.cell(row, 1).fill = FILL_SECTION
        hr = row + 1
        ws.cell(hr, 1, "A \\ B")
        for j, nm in enumerate(names):
            ws.cell(hr, 2 + j, nm)
        _hdr(ws, hr, ["A \\ B"] + names, height=22)
        col = PC[key]
        for i, nm in enumerate(names):
            r = hr + 1 + i
            ws.cell(r, 1, nm).font = F_BOLD
            ws.cell(r, 1).fill = FILL_SECTION
            for j in range(n):
                cl = get_column_letter(2 + j)
                rng = f"{pr}!${col}$2:${col}${last}"
                keys = f"{pr}!$AC$2:$AC${last}"
                f = (f'=IF($A{r}={cl}${hr},"—",IFERROR(INDEX({rng},MATCH($A{r}&"|"&{cl}${hr},{keys},0)),'
                     f'IFERROR(INDEX({rng},MATCH({cl}${hr}&"|"&$A{r},{keys},0)),"")))')
                c = ws.cell(r, 2 + j, f)
                c.number_format = "0.00"
                c.font, c.border, c.alignment = F_BASE, BORDER, CENTER
        rng = f"B{hr + 1}:{get_column_letter(1 + n)}{hr + n}"
        _score_scale(ws, rng)
        row = hr + n + 2
    _widths(ws, {"A": 12, **{get_column_letter(2 + j): 9 for j in range(n)}})


def _write_rules(ws, ws_det, a: Analysis):
    _title(ws, "規則總覽", "每格為該學生在該規則的結果：『違規(n)』= 找到 n 處；require 規則為『違規(0)』表示完全沒有用到。")
    rules = a.rules
    heads = ["提交", "語言", "違規規則數 (error)", "違規規則數 (warning)"] + [f"{r.id}\n{r.desc}" for r in rules]
    _hdr(ws, 4, heads, height=72)
    by = {(rr.sub, rr.rule.id): rr for rr in a.rule_results}
    first_rule_col = 5
    for i, s in enumerate(a.subs):
        r = 5 + i
        ws.cell(r, 1, s.name).font = F_BOLD
        ws.cell(r, 2, s.lang)
        for j, rule in enumerate(rules):
            rr = by.get((s.name, rule.id))
            txt = "—" if rr is None else (f"違規({rr.count})" if rr.status == "違規" else rr.status)
            ws.cell(r, first_rule_col + j, txt).alignment = CENTER
        rng_err = []
        rng_warn = []
        for j, rule in enumerate(rules):
            cl = get_column_letter(first_rule_col + j)
            (rng_err if rule.severity == "error" else rng_warn).append(f'COUNTIF({cl}{r},"違規*")')
        ws.cell(r, 3, "=" + ("+".join(rng_err) if rng_err else "0"))
        ws.cell(r, 4, "=" + ("+".join(rng_warn) if rng_warn else "0"))
    last = 4 + len(a.subs)
    lastc = get_column_letter(first_rule_col + len(rules) - 1)
    _style_range(ws, 5, last, 1, first_rule_col + len(rules) - 1)
    for r in range(5, last + 1):
        for c in range(first_rule_col, first_rule_col + len(rules)):
            ws.cell(r, c).alignment = CENTER
    rng = f"{get_column_letter(first_rule_col)}5:{lastc}{last}"
    ws.conditional_formatting.add(rng, FormulaRule(formula=[f'LEFT({get_column_letter(first_rule_col)}5,2)="違規"'],
                                                   fill=FILL_RED, font=Font(name=FONT, bold=True, color="9C0006")))
    ws.conditional_formatting.add(rng, CellIsRule(operator="equal", formula=['"通過"'], fill=FILL_GREEN))
    ws.conditional_formatting.add(f"C5:C{last}", CellIsRule(operator="greaterThan", formula=["0"], fill=FILL_RED))
    ws.conditional_formatting.add(f"D5:D{last}", CellIsRule(operator="greaterThan", formula=["0"], fill=FILL_AMBER))
    _widths(ws, {"A": 12, "B": 8, "C": 11, "D": 11, **{get_column_letter(first_rule_col + j): 18 for j in range(len(rules))}})
    ws.freeze_panes = "E5"

    # rule definitions under the matrix
    r = last + 2
    ws.cell(r, 1, "規則定義（來自 rules JSON，可自行增修）").font = F_BOLD
    ws.cell(r, 1).fill = FILL_SECTION
    r += 1
    _hdr(ws, r, ["ID", "類型", "動作", "嚴重度", "條件", "說明"], height=22)
    for rule in rules:
        r += 1
        cond = {"ast": f"AST kind={rule.kind}" + (f", spelling={rule.spelling}" if rule.spelling else "")
                + (f", spelling~/{rule.spelling_regex}/" if rule.spelling_regex else "")
                + (f", operator={rule.operator}" if rule.operator else ""),
                "regex": f"/{rule.pattern}/ on {rule.on}",
                "syscall": f"token~/{rule.token_regex}/ args~/{rule.args_regex}/"}[rule.type]
        if rule.action == "require":
            cond += f"（至少 {rule.min} 處）"
        for c, v in enumerate([rule.id, rule.type, rule.action, rule.severity, cond, rule.desc], 1):
            ws.cell(r, c, _t(v)).alignment = WRAP
        _style_range(ws, r, r, 1, 6)

    # details
    _hdr(ws_det, 1, ["提交", "規則", "嚴重度", "結果", "規則說明", "位置 (行號 / 測資)", "程式碼 / syscall", "附註"])
    rr_row = 2
    for rr in a.rule_results:
        if rr.status not in ("違規", "無法分析"):
            continue
        hits = rr.hits or [None]
        for h in hits[:50]:
            vals = [rr.sub, rr.rule.id, rr.rule.severity, rr.status, rr.rule.desc,
                    "" if h is None else h.line, "" if h is None else h.text, rr.note]
            for c, v in enumerate(vals, 1):
                ws_det.cell(rr_row, c, _t(v))
            rr_row += 1
    if rr_row > 2:
        _style_range(ws_det, 2, rr_row - 1, 1, 8, align=WRAP)
        ws_det.conditional_formatting.add(f"C2:C{rr_row - 1}", CellIsRule(operator="equal", formula=['"error"'], fill=FILL_RED))
        ws_det.conditional_formatting.add(f"C2:C{rr_row - 1}", CellIsRule(operator="equal", formula=['"warning"'], fill=FILL_AMBER))
    _widths(ws_det, {"A": 11, "B": 7, "C": 9, "D": 9, "E": 40, "F": 14, "G": 60, "H": 36})
    ws_det.freeze_panes = "A2"
    ws_det.auto_filter.ref = f"A1:H{max(2, rr_row - 1)}"
    return (first_rule_col, len(rules), last)


def _write_sandbox(ws, a: Analysis) -> int:
    _title(ws, "沙箱攔截紀錄", "『已攔截』= syscall 被 strace fault injection 改成回傳 EPERM/EACCES，沒有真的進入核心；"
                         "『已隔離』= 開檔寫入被導向拋棄式 tmpfs 或受測程式自己的暫存目錄，執行後即丟棄。")
    _hdr(ws, 4, ["提交", "syscall", "參數 (節錄)", "處置", "發生的測資數", "測資 (節錄)"])
    agg: dict[tuple, list] = defaultdict(list)
    total = 0
    for run in a.runs:
        for ev in run.blocked:
            agg[(run.sub, ev.name, re.sub(r"0x[0-9a-f]+", "0x…", ev.args[:90]), "已攔截 (EPERM/EACCES)")].append(run.test)
            total += 1
        for fw in run.file_writes:
            agg[(run.sub, "openat (寫入)", fw[:90], "已隔離 (tmpfs / 暫存目錄)")].append(run.test)
    r = 5
    for (sub, name, args, act), tests in sorted(agg.items()):
        for c, v in enumerate([sub, name, args, act, len(tests), ", ".join(tests[:6])], 1):
            ws.cell(r, c, _t(v))
        r += 1
    if r == 5:
        ws.cell(5, 1, "沒有任何危險 syscall。")
    else:
        _style_range(ws, 5, r - 1, 1, 6, align=WRAP)
        ws.conditional_formatting.add(f"D5:D{r - 1}", FormulaRule(formula=['LEFT(D5,3)="已攔截"'], fill=FILL_RED))
        ws.conditional_formatting.add(f"D5:D{r - 1}", FormulaRule(formula=['LEFT(D5,3)="已隔離"'], fill=FILL_AMBER))
    _widths(ws, {"A": 11, "B": 16, "C": 60, "D": 24, "E": 12, "F": 40})
    ws.freeze_panes = "A5"
    return total


def _write_runs(ws, a: Analysis):
    heads = ["提交", "測資", "類型", "狀態", "結束碼", "訊號", "耗時 (ms)", "全部 syscall", "程式本身 syscall",
             "相異 syscall", "stdout SHA-1", "去雜訊方式", "最常見 syscall (程式本身)", "被攔截數", "stderr 節錄"]
    _hdr(ws, 1, heads)
    r = 2
    for run in a.runs:
        vals = [run.sub, run.test, run.kind, run.status, run.exit_code, run.signal, run.wall_ms, run.raw_count,
                run.core_count, run.distinct, run.stdout_sha, {"marker": "起始標記", "baseline": "基準程式前綴"}.get(run.cut_mode, run.cut_mode),
                run.top_tokens, len(run.blocked), run.stderr_tail.strip()[-160:]]
        for c, v in enumerate(vals, 1):
            ws.cell(r, c, _t(v))
        r += 1
    for (ok, log), s in ((a.builds[s.name], s) for s in a.subs):
        if not ok:
            for c, v in enumerate([s.name, "—", "編譯", "CE", None, None, None, None, None, None, None, None, None, 0,
                                   log.strip()[-300:]], 1):
                ws.cell(r, c, _t(v))
            r += 1
    if r > 2:
        _style_range(ws, 2, r - 1, 1, 15)
        rng = f"D2:D{r - 1}"
        ws.conditional_formatting.add(rng, CellIsRule(operator="equal", formula=['"AC"'], fill=FILL_GREEN))
        for st_, fill in (('"WA"', FILL_RED), ('"RE"', FILL_AMBER), ('"TLE"', FILL_AMBER), ('"CE"', FILL_RED)):
            ws.conditional_formatting.add(rng, CellIsRule(operator="equal", formula=[st_], fill=fill))
        ws.conditional_formatting.add(f"N2:N{r - 1}", CellIsRule(operator="greaterThan", formula=["0"], fill=FILL_RED))
    _widths(ws, {"A": 11, "B": 16, "C": 7, "D": 7, "E": 8, "F": 9, "G": 10, "H": 11, "I": 12, "J": 10, "K": 13,
                 "L": 12, "M": 60, "N": 9, "O": 50})
    ws.freeze_panes = "C2"
    ws.auto_filter.ref = f"A1:O{max(2, r - 1)}"


def _write_hist(ws, a: Analysis):
    _title(ws, "Syscall 直方圖（程式本身，所有測資加總）",
           "token = syscall 名稱 + 參數類別（stdin/stdout/fd/lib…），不含位址與大小。:BLOCKED = 被沙箱攔截。")
    tot = Counter()
    for b in a.behaviour.values():
        tot.update(b.hist)
    toks = [t for t, _ in tot.most_common()]
    _hdr(ws, 4, ["提交"] + toks + ["合計"], height=60)
    for i, s in enumerate(a.subs):
        r = 5 + i
        ws.cell(r, 1, s.name).font = F_BOLD
        h = a.behaviour[s.name].hist
        for j, t in enumerate(toks):
            ws.cell(r, 2 + j, h.get(t, 0) or None)
        ws.cell(r, 2 + len(toks), f"=SUM(B{r}:{get_column_letter(1 + len(toks))}{r})")
    last = 4 + len(a.subs)
    if toks:
        _style_range(ws, 5, last, 1, 2 + len(toks), fmt="#,##0")
        ws.conditional_formatting.add(f"B5:{get_column_letter(1 + len(toks))}{last}",
                                      ColorScaleRule(start_type="min", start_color="FFFFFF", end_type="max", end_color="5B9BD5"))
        for j in range(len(toks)):
            ws.column_dimensions[get_column_letter(2 + j)].width = 11
            ws.cell(4, 2 + j).alignment = Alignment(text_rotation=60, horizontal="center")
    ws.column_dimensions["A"].width = 12
    ws.freeze_panes = "B5"


def _write_api(ws, a: Analysis):
    _title(ws, f"函式庫 API 呼叫（valgrind callgrind，測資 {a.profile_test or '—'}）",
           "學生自己的函式直接呼叫函式庫的次數；名稱已去除樣板參數。指令數 = 學生程式自身函式執行的指令總數。")
    tot = Counter()
    per = {}
    for s in a.subs:
        cg = a.behaviour[s.name].cg
        c = Counter()
        if cg is not None and cg.ok:
            for k, v in cg.api.items():
                c[short_api(k)] += v
        per[s.name] = (cg, c)
        tot.update({k: 1 for k in c})
    apis = [k for k, _ in sorted(tot.items(), key=lambda kv: (-kv[1], kv[0]))][:40]
    _hdr(ws, 4, ["提交", "自身指令數", "全部指令數", "自身函式數"] + apis, height=90)
    for i, s in enumerate(a.subs):
        r = 5 + i
        cg, c = per[s.name]
        ws.cell(r, 1, s.name).font = F_BOLD
        if cg is None or not cg.ok:
            ws.cell(r, 2, "—（Python 或未剖析）")
            continue
        ws.cell(r, 2, cg.ir_user)
        ws.cell(r, 3, cg.ir_total)
        ws.cell(r, 4, cg.user_funcs)
        for j, k in enumerate(apis):
            ws.cell(r, 5 + j, c.get(k) or None)
    last = 4 + len(a.subs)
    _style_range(ws, 5, last, 1, 4 + len(apis), fmt="#,##0")
    for j in range(len(apis)):
        ws.cell(4, 5 + j).alignment = Alignment(text_rotation=75, horizontal="center", vertical="bottom")
        ws.column_dimensions[get_column_letter(5 + j)].width = 7
    if apis:
        ws.conditional_formatting.add(f"E5:{get_column_letter(4 + len(apis))}{last}",
                                      ColorScaleRule(start_type="min", start_color="FFFFFF", end_type="max", end_color="70AD47"))
    _widths(ws, {"A": 12, "B": 14, "C": 14, "D": 10})
    ws.freeze_panes = "E5"


def _write_features(ws, a: Analysis):
    _title(ws, "靜態特徵（regex 計數）", "在去除註解與字串後的程式碼上計數；可在 rules JSON 的 feature_regex 增修 pattern。")
    feats = list(a.feature_rules)
    _hdr(ws, 4, ["提交", "語言", "非空行數", "Token 數", "Winnowing 指紋數", "機器碼指令數"] + feats, height=48)
    for i, s in enumerate(a.subs):
        r = 5 + i
        p = a.profiles[s.name]
        vals = [s.name, s.lang, len(p.clean_lines), len(p.toks), len(p.fingerprints), a.opcodes.get(s.name)]
        vals += [p.features.get(f, 0) for f in feats]
        for c, v in enumerate(vals, 1):
            ws.cell(r, c, v)
    last = 4 + len(a.subs)
    _style_range(ws, 5, last, 1, 6 + len(feats))
    r = last + 2
    ws.cell(r, 1, "Regex 定義").font = F_BOLD
    ws.cell(r, 1).fill = FILL_SECTION
    for k, v in a.feature_rules.items():
        r += 1
        ws.cell(r, 1, k)
        ws.cell(r, 2, _t(v))
        ws.merge_cells(start_row=r, start_column=2, end_row=r, end_column=8)
    _widths(ws, {"A": 14, "B": 8, "C": 9, "D": 9, "E": 10, "F": 11, **{get_column_letter(7 + j): 9 for j in range(len(feats))}})
    ws.freeze_panes = "C5"


def _write_regions(ws, a: Analysis, verdict):
    _title(ws, "比對區段（GST 相符 tile）", "列出判定非『正常』的配對（依工具預設門檻）與綜合分數前 10 名；行號為原始檔行號，供人工逐段對照。")
    _hdr(ws, 4, ["配對", "預設判定", "Tile", "A 行號", "B 行號", "Token 數", "A 程式碼（首行）", "B 程式碼（首行）"])
    r = 5
    for idx, p in enumerate(a.pairs):
        v = verdict[(p.a, p.b)]
        if v == "正常" and idx >= 10:
            continue
        la_src = a.profiles[p.a].raw.splitlines()
        lb_src = a.profiles[p.b].raw.splitlines()
        for t, (la, lb, k) in enumerate(p.regions[:5], 1):
            vals = [f"{p.a} ↔ {p.b}", v, t, f"{la[0]}–{la[1]}", f"{lb[0]}–{lb[1]}", k,
                    la_src[la[0] - 1].strip()[:90] if la[0] <= len(la_src) else "",
                    lb_src[lb[0] - 1].strip()[:90] if lb[0] <= len(lb_src) else ""]
            for c, val in enumerate(vals, 1):
                ws.cell(r, c, _t(val))
            r += 1
    if r > 5:
        _style_range(ws, 5, r - 1, 1, 8)
        _verdict_cf(ws, f"B5:B{r - 1}")
    _widths(ws, {"A": 18, "B": 11, "C": 5, "D": 9, "E": 9, "F": 8, "G": 50, "H": 50})
    ws.freeze_panes = "A5"


def _write_methods(ws):
    _title(ws, "相似度檢查方法調查", "由研究子代理整理文獻與工具（2026-12），本表為改寫摘要；最右欄註明本工具是否實作及對應欄位。")
    _hdr(ws, 4, ["方法", "類別", "核心概念", "能抵抗的改寫", "弱點", "代表文獻 / 工具", "本工具"])
    r = 5
    for row in METHODS:
        for c, v in enumerate(row, 1):
            ws.cell(r, c, v)
        r += 1
    _style_range(ws, 5, r - 1, 1, 7, align=WRAP)
    ws.conditional_formatting.add(f"G5:G{r - 1}", FormulaRule(formula=['LEFT(G5,3)="已實作"'], fill=FILL_GREEN))
    ws.conditional_formatting.add(f"G5:G{r - 1}", FormulaRule(formula=['OR(LEFT(G5,2)="部分",LEFT(G5,2)="近似")'], fill=FILL_AMBER))
    r += 1
    ws.cell(r, 1, "混淆手法 × 方法類別（Y=能抵抗、P=部分、N=失效；文獻判斷，非本工具實測）").font = F_BOLD
    ws.cell(r, 1).fill = FILL_SECTION
    ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=8)
    r += 1
    _hdr(ws, r, ["混淆手法"] + OBFUSCATION_COLS, height=44)
    r0 = r + 1
    for row in OBFUSCATION:
        r += 1
        for c, v in enumerate(row, 1):
            ws.cell(r, c, v)
    _style_range(ws, r0, r, 1, 8, align=CENTER)
    for rr in range(r0, r + 1):
        ws.cell(rr, 1).alignment = WRAP
    rng = f"B{r0}:H{r}"
    ws.conditional_formatting.add(rng, FormulaRule(formula=[f'LEFT(B{r0},1)="Y"'], fill=FILL_GREEN))
    ws.conditional_formatting.add(rng, FormulaRule(formula=[f'LEFT(B{r0},1)="P"'], fill=FILL_AMBER))
    ws.conditional_formatting.add(rng, FormulaRule(formula=[f'LEFT(B{r0},1)="N"'], fill=FILL_RED))
    r += 2
    notes = [
        "重要限制：任何方法都無法區分『抄襲』與『小題目的常見寫法』；分數只是排序與篩選，請務必人工複查原始碼後再下結論。",
        "Syscall 胎記在學生小程式上鑑別力很低（大家都只有 read/write）；本工具因此補上 callgrind API 呼叫、指令數與變異測資行為。",
        "-O2 機器碼比對把編譯器當作正規化器：改名、死碼、for/while 互換、拆小函式常被最佳化抹平，是對 token 方法的重要補強。",
        "LLM 產生或大幅改寫的程式碼不在本工具能力範圍內。",
    ]
    for t in notes:
        ws.cell(r, 1, "• " + t).alignment = WRAP
        ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=8)
        ws.row_dimensions[r].height = 30
        r += 1
    _widths(ws, {"A": 26, "B": 14, "C": 44, "D": 30, "E": 34, "F": 40, "G": 34, "H": 14})
    ws.freeze_panes = "B5"


def _write_summary(ws, a: Analysis, last: int, rule_cols, blocked_total: int):
    _title(ws, "程式碼相似度檢查報告", f"codesim {__version__} · 產生時間 {a.started} · 耗時 {a.elapsed:.1f} 秒 · "
                                     f"C++ 標準 {CPP_STD}")
    pr = q(S_PAIRS)
    kpi = [
        ("提交份數", len(a.subs), None),
        ("原始測資 / 變異測資", f"{len(a.tests)} / {len(a.mutants)}", None),
        ("比對配對數", len(a.pairs), None),
        ("高度可疑", f'=COUNTIF({pr}!$Y$2:$Y${last},"高度可疑")', FILL_RED),
        ("需人工複查", f'=COUNTIF({pr}!$Y$2:$Y${last},"需人工複查")', FILL_AMBER),
        ("正常", f'=COUNTIF({pr}!$Y$2:$Y${last},"正常")', FILL_GREEN),
        ("編譯失敗", sum(1 for ok, _ in a.builds.values() if not ok), None),
        ("沙箱攔截的危險 syscall 次數", blocked_total, FILL_RED if blocked_total else None),
    ]
    first_rule_col, n_rules, rlast = rule_cols
    kpi.append(("有 error 級規則違規的學生數", f"=COUNTIF('規則總覽'!$C$5:$C${rlast},\">0\")", FILL_RED))
    ws.cell(4, 1, "總覽").font = F_BOLD
    ws.cell(4, 1).fill = FILL_SECTION
    ws.merge_cells("A4:C4")
    for i, (k, v, fill) in enumerate(kpi):
        r = 5 + i
        ws.cell(r, 1, k).font = F_BOLD
        c = ws.cell(r, 2, v)
        c.font = Font(name=FONT, size=11, bold=True)
        c.alignment = Alignment(horizontal="right")
        if isinstance(v, str) and v.startswith("="):
            c.font = Font(name=FONT, size=11, bold=True, color="008000")
        if fill:
            c.fill = fill
        _style_range(ws, r, r, 1, 2)
    r = 5 + len(kpi) + 1
    ws.cell(r, 1, "綜合分數前 10 名配對（連動『配對明細』）").font = F_BOLD
    ws.cell(r, 1).fill = FILL_SECTION
    ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=8)
    r += 1
    _hdr(ws, r, ["#", "提交 A", "提交 B", "靜態分數", "行為分數", "共同錯誤", "綜合分數", "判定"], height=24)
    top0 = r + 1
    for i in range(min(10, len(a.pairs))):
        r += 1
        src = i + 2
        for c, col in enumerate(["A", "B", "C", "L", "T", "U", "W", "Y"], 1):
            cell = ws.cell(r, c, f"={pr}!{col}{src}")
            cell.font = F_LINK
            if col in "LTW":
                cell.number_format = "0.00"
        _style_range(ws, r, r, 1, 8)
        for c in range(1, 9):
            ws.cell(r, c).font = F_LINK
    if len(a.pairs):
        _verdict_cf(ws, f"H{top0}:H{r}")
        _score_scale(ws, f"G{top0}:G{r}")
    r += 2
    ws.cell(r, 1, "如何閱讀").font = F_BOLD
    ws.cell(r, 1).fill = FILL_SECTION
    ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=8)
    guide = [
        "靜態分數：regex 去註解/字串 → token 正規化後的 n-gram、Winnowing、GST，加上 regex 特徵與 -O2 機器碼比對。抓『改名、改排版、搬區塊』。",
        "行為分數：在沙箱中用 strace 攔截所有 syscall、用 callgrind 記錄函式庫呼叫與指令數、並以自動變異測資比較崩潰/輸出型態。抓『大幅改寫原始碼但邏輯相同』。",
        "共同錯誤數 > 0：兩份程式在同一組測資給出一模一樣的錯誤答案，是很強的證據；但 int 溢位這類常見錯誤也可能巧合，需搭配靜態分數。",
        "判定規則（門檻在『設定』可改）：綜合 ≥ 高門檻，或 共同錯誤且靜態 ≥ 門檻 → 高度可疑；綜合 ≥ 中門檻、靜態 z ≥ 門檻、或 共同錯誤且靜態 ≥ 較低門檻 → 需人工複查。",
        "所有判定都只是篩選，請到『比對區段』看相符行號、到原始碼逐段確認後再做決定。",
        "『規則總覽』是作業規定檢查（例如禁止 arr[i]、必須用指標），與相似度無關；『沙箱攔截』列出連網、開子行程、刪檔等被擋下的行為。",
    ]
    for t in guide:
        r += 1
        ws.cell(r, 1, "• " + t).alignment = WRAP
        ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=8)
        ws.row_dimensions[r].height = 44
    _widths(ws, {"A": 30, "B": 14, "C": 12, "D": 10, "E": 10, "F": 9, "G": 10, "H": 12})
