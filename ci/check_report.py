"""Check an Excel report with LibreOffice. Usage: python3 -I ci/check_report.py report.xlsx summary.json

1. converts to PDF without error values
2. recalculates every formula from scratch and compares it with the cached value computed in Rust
3. edits the settings sheet to prove that scores and verdicts follow it
"""
import json, math, pathlib, subprocess, sys, tempfile

import openpyxl

ERRORS = ("#VALUE!", "#NAME?", "#REF!", "#DIV/0!", "#N/A", "#NUM!", "Err:")
FORMULA_SHEETS = {"摘要", "配對明細", "相似度矩陣", "規則總覽", "Lint", "Syscall直方圖"}
# recalculate on load instead of trusting cached values
RECALC = """<?xml version="1.0" encoding="UTF-8"?>
<oor:items xmlns:oor="http://openoffice.org/2001/registry">
<item oor:path="/org.openoffice.Office.Calc/Formula/Load"><prop oor:name="OOXMLRecalcMode" oor:op="fuse"><value>0</value></prop></item>
</oor:items>
"""

report, summary = sys.argv[1], json.loads(pathlib.Path(sys.argv[2]).read_text())
tmp = pathlib.Path(tempfile.mkdtemp())
(tmp / "profile/user").mkdir(parents=True)
(tmp / "profile/user/registrymodifications.xcu").write_text(RECALC)


def convert(source, kind):
    out = tmp / f"{pathlib.Path(source).stem}-{kind}"
    subprocess.run(["soffice", f"-env:UserInstallation=file://{tmp}/profile", "--headless", "--convert-to", kind,
                    "--outdir", str(out), str(source)], check=True, capture_output=True, timeout=600)
    result = out / f"{pathlib.Path(source).stem}.{kind}"
    assert result.stat().st_size > 0, f"{result} 是空的"
    return result


def recalculated(name, settings=()):
    """openpyxl drops all cached values, so LibreOffice has to compute everything."""
    book = openpyxl.load_workbook(report)
    for cell, value in settings:
        book["設定"][cell] = value
    book.save(tmp / f"{name}.xlsx")
    return openpyxl.load_workbook(convert(tmp / f"{name}.xlsx", "xlsx"), data_only=True)


def same(x, y):
    x, y = ("" if x is None else x), ("" if y is None else y)
    if isinstance(x, (int, float)) and isinstance(y, (int, float)):
        return math.isclose(x, y, abs_tol=1e-9)
    return x == y


pdf = convert(report, "pdf")
text = subprocess.run(["pdftotext", str(pdf), "-"], check=True, capture_output=True, text=True).stdout
for error in ERRORS:
    assert error not in text, f"PDF 內出現 {error}"

formulas = openpyxl.load_workbook(report)
cached = openpyxl.load_workbook(report, data_only=True)
fresh = recalculated("fresh")
checked, bad = 0, []
for sheet in formulas:
    for row in sheet.iter_rows():
        for cell in row:
            value = fresh[sheet.title][cell.coordinate].value
            if isinstance(value, str) and value.startswith(ERRORS):
                bad.append((sheet.title, cell.coordinate, value))
            assert "codesim/run_" not in str(cell.value), f"沙箱路徑外洩：{sheet.title}!{cell.coordinate}"
            if cell.data_type != "f":
                continue
            assert sheet.title in FORMULA_SHEETS, f"證據工作表出現公式：{sheet.title}!{cell.coordinate}"
            checked += 1
            if not same(value, cached[sheet.title][cell.coordinate].value):
                bad.append((sheet.title, cell.coordinate, cached[sheet.title][cell.coordinate].value, value))
assert not bad, f"重算結果與快取值不一致（前 10 筆）：{bad[:10]}"


def pair_table(book):
    rows = list(book["配對明細"].iter_rows(values_only=True))
    return [dict(zip(rows[0], row)) for row in rows[1:]]


rows = pair_table(fresh)
assert len(rows) == len(summary["pairs"])
print(f"{'配對':<14}{'靜態 xlsx / json':<22}{'行為 xlsx / json':<22}{'綜合 xlsx / json':<22}判定")
for i, (row, pair) in enumerate(zip(rows, summary["pairs"])):
    assert (row["提交 A"], row["提交 B"], row["判定"]) == (pair["a"], pair["b"], pair["verdict"])
    cols = [(row["靜態分數"], pair["static"]), (row["行為分數"], pair["behaviour"]), (row["綜合分數"], pair["overall"])]
    assert all(same(x, y) for x, y in cols), (pair["a"], pair["b"], cols)
    if i < 5:
        show = "".join(f"{'—' if x in (None, '') else format(x, '.6f'):>8} / {'—' if y is None else format(y, '.6f'):<11}" for x, y in cols)
        print(f"{pair['a'] + '-' + pair['b']:<14}{show}{row['判定']}")

# linkage: only the text weight left -> static score equals the text metric; threshold -1 -> all flagged
settings = formulas["設定"]
weights = {settings.cell(r, 2).value: r for r in range(5, settings.max_row + 1) if settings.cell(r, 1).value == "靜態權重"}
change = [(f"C{r}", 1 if name == "文字行相似" else 0) for name, r in weights.items()]
high = next(r for r in range(5, settings.max_row + 1) if settings.cell(r, 2).value == "高度可疑：綜合分數 ≥")
changed = recalculated("changed", change + [(f"C{high}", -1)])
for row in pair_table(changed):
    assert same(row["靜態分數"], row["文字行相似"]) and row["判定"] == "高度可疑", row
summary_cells = {r[0]: r[1] for r in changed["摘要"].iter_rows(values_only=True) if r[0]}
assert summary_cells["高度可疑"] == len(rows), summary_cells["高度可疑"]
print(f"通過：PDF 無錯誤值；{checked} 個公式重算後與 Rust 一致；改『設定』後分數與判定隨之改變")
