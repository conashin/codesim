//! Excel report. Raw measurements are values; every score and verdict is a live formula driven by
//! the weights and thresholds on the '設定' sheet, with the value computed in Rust as cached result.
//! Text that comes from submissions or rule files is only ever written with `write_string`.
use crate::engine::{
    Analysis, PairResult, RunRecord, Verdict, DYN_W, STATIC_W, T_HIGH, T_MID, T_SW_HIGH, T_SW_REVIEW, T_Z,
};
use crate::engine::{W_DYNAMIC, W_STATIC};
use crate::lang::Lang;
use crate::methods::{METHODS, OBFUSCATION, OBFUSCATION_COLS};
use crate::profile::short_api;
use crate::sandbox::{CPP_STD, C_STD, LINK_UNIFORM};
use crate::util::fnv;
use anyhow::{Context, Result};
use regex::Regex;
use rust_xlsxwriter::utility::column_number_to_name as col_name;
use rust_xlsxwriter::{
    Color, ConditionalFormat2ColorScale, ConditionalFormat3ColorScale, ConditionalFormatCell,
    ConditionalFormatCellRule, ConditionalFormatFormula, ConditionalFormatType, Format, FormatAlign, FormatBorder,
    Formula, Note, Workbook, Worksheet,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

const S_PAIRS: &str = "配對明細";
const S_RULES: &str = "規則總覽";
const S_CFG: &str = "設定";

/// First data row (0-based) of the settings table.
const CFG_FIRST_ROW: u32 = 4;

struct CfgRow {
    key: &'static str,
    group: &'static str,
    label: &'static str,
    value: f64,
    note: &'static str,
}

/// label and explanation of every scored metric, in column order
const METRICS: &[(&str, &str, &str)] = &[
    ("text", "文字行相似", "去註解/壓空白後逐行 LCS 比率"),
    ("token_ngram", "Token 5-gram", "識別字→ID、常數→N/S 後的 5-gram 集合 Jaccard"),
    ("winnow", "Winnowing (idf)", "MOSS 演算法；全班常見的樣板指紋權重較低"),
    ("gst", "GST", "JPlag 演算法；最小相符長度 8 個 token"),
    ("feature", "Regex 特徵", "迴圈、分支、指標運算、I/O 等 regex 計數的 cosine"),
    ("asm", "機器碼 opcode", "-O2 opcode 5-gram；改名、死碼、迴圈型態多被編譯器正規化"),
    ("ast_path", "AST 路徑", "根到節點的短路徑加權 Jaccard，不看兄弟順序"),
    ("ast_subtree", "AST 子樹", "整棵子樹雜湊的加權 Jaccard"),
    ("pdg", "PDG 相依邊", "資料與控制相依邊的加權 Jaccard"),
    ("sys_ngram", "Syscall 3-gram", "strace 攔截的 syscall（已去除載入器雜訊）"),
    ("sys_hist", "Syscall 直方圖", "log 縮放後的 syscall 次數 cosine"),
    ("sys_seq", "Syscall 序列", "各測資壓縮序列的 LCS 比率平均"),
    ("io_equiv", "輸出一致率", "正確解彼此本來就一致，故權重低"),
    ("quirk", "變異測資行為", "空輸入、截半、數量不符…時的輸出/崩潰型態"),
    ("api", "API 呼叫", "callgrind：學生程式呼叫函式庫的次數 cosine"),
    ("ir", "指令數相似", "自身函式指令數 min/max，反映演算法與實作細節"),
];

fn metric(key: &str) -> (&'static str, &'static str) {
    METRICS.iter().find(|m| m.0 == key).map_or(("?", ""), |m| (m.1, m.2))
}

fn cfg_rows() -> Vec<CfgRow> {
    let row = |key, group, label, value, note| CfgRow { key, group, label, value, note };
    let mut rows = Vec::new();
    for (group, weights) in [("靜態權重", STATIC_W), ("行為權重", DYN_W)] {
        rows.extend(weights.iter().map(|&(k, w)| row(k, group, metric(k).0, w, metric(k).1)));
    }
    rows.extend([
        row("w_static", "綜合權重", "靜態分數權重", W_STATIC, ""),
        row("w_dyn", "綜合權重", "行為分數權重", W_DYNAMIC, "某配對沒有行為分數時，綜合分數 = 靜態分數"),
        row("t_high", "判定門檻", "高度可疑：綜合分數 ≥", T_HIGH, ""),
        row("t_mid", "判定門檻", "需人工複查：綜合分數 ≥", T_MID, ""),
        row("t_sw_high", "判定門檻", "高度可疑：有共同錯誤且靜態 ≥", T_SW_HIGH, "同一組測資輸出『一樣的錯誤答案』"),
        row("t_sw_review", "判定門檻", "需人工複查：有共同錯誤且靜態 ≥", T_SW_REVIEW, ""),
        row("t_z", "判定門檻", "需人工複查：靜態分數班級 z ≥", T_Z, "相對全班配對的標準分數"),
    ]);
    rows
}

/// key -> absolute reference of its value on the settings sheet
fn cfg_refs() -> HashMap<&'static str, String> {
    let at = |i: usize| format!("'{S_CFG}'!$C${}", CFG_FIRST_ROW + 1 + i as u32);
    cfg_rows().iter().enumerate().map(|(i, r)| (r.key, at(i))).collect()
}

/// Columns of the pair sheet as (key, header, width).
fn pair_columns() -> Vec<(&'static str, &'static str, f64)> {
    let mut c = vec![("rank", "#", 5.0), ("a", "提交 A", 11.0), ("b", "提交 B", 11.0), ("lang", "語言", 8.0)];
    for &(k, _) in STATIC_W {
        c.push((k, metric(k).0, 9.5));
        if k == "winnow" {
            c.push(("winnow_contain", "Winnow 包含率", 9.5));
        }
    }
    c.push(("static", "靜態分數", 9.5));
    c.extend(DYN_W.iter().map(|&(k, _)| (k, metric(k).0, 9.5)));
    c.extend([
        ("dyn", "行為分數", 9.5),
        ("shared_wrong", "共同錯誤數", 9.5),
        ("rare", "共有罕見字串", 9.5),
        ("rare_lint", "共有罕見 lint", 9.5),
        ("overall", "綜合分數", 9.5),
        ("z", "靜態 z", 9.5),
        ("verdict", "判定", 12.0),
        ("regions", "主要相符區段 (A 行 ↔ B 行, token 數)", 40.0),
        ("rare_ex", "共有罕見字串/註解", 34.0),
        ("rare_lint_ex", "共有罕見 lint 警告", 28.0),
        ("notes", "備註", 30.0),
        ("key", "配對鍵", 14.0),
    ]);
    c
}

fn pair_col(key: &str) -> u16 {
    pair_columns().iter().position(|c| c.0 == key).unwrap_or_else(|| panic!("unknown column {key}")) as u16
}

/// Weighted mean over the numeric cells of one row, the same as `engine::weighted_score`.
fn weighted_formula(weights: &[(&str, f64)], row: u32, cfg: &HashMap<&str, String>) -> String {
    let cell = |k: &str| format!("{}{row}", col_name(pair_col(k)));
    let num: Vec<String> =
        weights.iter().map(|&(k, _)| format!("IF(ISNUMBER({0}),{0}*{1},0)", cell(k), cfg[k])).collect();
    let den: Vec<String> = weights.iter().map(|&(k, _)| format!("IF(ISNUMBER({}),{},0)", cell(k), cfg[k])).collect();
    let (num, den) = (num.join("+"), den.join("+"));
    format!("=IF(({den})=0,\"\",({num})/({den}))")
}

/// Text for a cell: XML cannot carry most control characters and Excel caps a cell at 32767 characters.
fn clean(s: &str) -> String {
    s.chars().take(8000).map(|c| if c.is_control() && c != '\n' && c != '\t' { '\u{fffd}' } else { c }).collect()
}

/// `YYYY-MM-DD HH:MM UTC` (civil-from-days, proleptic Gregorian)
fn utc_time(unix: u64) -> String {
    let (days, secs) = ((unix / 86_400) as i64, unix % 86_400);
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (day, month) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02} UTC", secs / 3600, secs % 3600 / 60)
}

// ---------------------------------------------------------------- styles

const HDR: u32 = 0x1F3864;
const GRP_STATIC: u32 = 0x2E75B6;
const GRP_DYN: u32 = 0x548235;
const GRP_SCORE: u32 = 0x7F6000;
const SECTION: u32 = 0xD9E1F2;
const RED: u32 = 0xF8CBAD;
const AMBER: u32 = 0xFFE699;
const GREEN: u32 = 0xC6EFCE;

fn base() -> Format {
    Format::new().set_font_name("Arial").set_font_size(10)
}

fn boxed() -> Format {
    base().set_border(FormatBorder::Thin).set_border_color(Color::RGB(0xBFBFBF))
}

fn wrap() -> Format {
    boxed().set_text_wrap().set_align(FormatAlign::Top)
}

fn center() -> Format {
    boxed().set_align(FormatAlign::Center)
}

fn num() -> Format {
    boxed().set_num_format("0.00")
}

fn int() -> Format {
    boxed().set_num_format("#,##0")
}

fn header(fill: u32) -> Format {
    boxed()
        .set_bold()
        .set_font_color(Color::White)
        .set_background_color(Color::RGB(fill))
        .set_text_wrap()
        .set_align(FormatAlign::Center)
        .set_align(FormatAlign::VerticalCenter)
}

fn section() -> Format {
    base().set_bold().set_background_color(Color::RGB(SECTION))
}

fn fill(color: u32) -> Format {
    Format::new().set_background_color(Color::RGB(color))
}

// ---------------------------------------------------------------- helpers

enum Val {
    Text(String),
    Num(f64),
    Empty,
}

fn text(s: impl AsRef<str>) -> Val {
    Val::Text(clean(s.as_ref()))
}

fn number(n: impl Into<f64>) -> Val {
    Val::Num(n.into())
}

fn count(n: usize) -> Val {
    Val::Num(n as f64)
}

fn put(ws: &mut Worksheet, r: u32, c: u16, v: &Val, f: &Format) -> Result<()> {
    match v {
        Val::Text(s) => ws.write_string_with_format(r, c, s, f)?,
        Val::Num(n) => ws.write_number_with_format(r, c, *n, f)?,
        Val::Empty => ws.write_blank(r, c, f)?,
    };
    Ok(())
}

fn row_of(ws: &mut Worksheet, r: u32, values: &[Val], f: &Format) -> Result<()> {
    for (c, v) in values.iter().enumerate() {
        put(ws, r, c as u16, v, f)?;
    }
    Ok(())
}

fn formula(ws: &mut Worksheet, r: u32, c: u16, expr: &str, result: impl ToString, f: &Format) -> Result<()> {
    ws.write_formula_with_format(r, c, Formula::new(expr).set_result(result.to_string()), f)?;
    Ok(())
}

fn headers<S: AsRef<str>>(ws: &mut Worksheet, r: u32, titles: &[S], height: f64) -> Result<()> {
    let f = header(HDR);
    for (c, t) in titles.iter().enumerate() {
        ws.write_string_with_format(r, c as u16, clean(t.as_ref()), &f)?;
    }
    ws.set_row_height(r, height)?;
    Ok(())
}

fn widths(ws: &mut Worksheet, list: &[f64]) -> Result<()> {
    for (c, w) in list.iter().enumerate() {
        ws.set_column_width(c as u16, *w)?;
    }
    Ok(())
}

fn new_sheet<'a>(wb: &'a mut Workbook, name: &str) -> Result<&'a mut Worksheet> {
    let ws = wb.add_worksheet();
    ws.set_name(name)?;
    ws.set_screen_gridlines(false);
    // formulas whose value is "" must be cached as such, not as the library's default 0
    ws.set_formula_result_default("");
    Ok(ws)
}

fn title(ws: &mut Worksheet, heading: &str, sub: &str) -> Result<()> {
    let big = base().set_font_size(16).set_bold().set_font_color(Color::RGB(HDR));
    ws.write_string_with_format(0, 0, heading, &big)?;
    let small = base().set_italic().set_font_color(Color::RGB(0x595959));
    ws.write_string_with_format(1, 0, clean(sub), &small)?;
    Ok(())
}

/// Highlight cells equal to `value` (a string or a number).
fn when_equal(ws: &mut Worksheet, range: [u32; 4], value: &str, format: Format) -> Result<()> {
    let [r1, c1, r2, c2] = range;
    let cf =
        ConditionalFormatCell::new().set_rule(ConditionalFormatCellRule::EqualTo(value.to_string())).set_format(format);
    ws.add_conditional_format(r1, c1 as u16, r2, c2 as u16, &cf)?;
    Ok(())
}

fn when_positive(ws: &mut Worksheet, range: [u32; 4], color: u32) -> Result<()> {
    let [r1, c1, r2, c2] = range;
    let cf = ConditionalFormatCell::new().set_rule(ConditionalFormatCellRule::GreaterThan(0)).set_format(fill(color));
    ws.add_conditional_format(r1, c1 as u16, r2, c2 as u16, &cf)?;
    Ok(())
}

/// Highlight by a formula written relative to the top-left cell of the range.
fn when(ws: &mut Worksheet, range: [u32; 4], rule: &str, color: u32) -> Result<()> {
    let [r1, c1, r2, c2] = range;
    let cf = ConditionalFormatFormula::new().set_rule(rule).set_format(fill(color));
    ws.add_conditional_format(r1, c1 as u16, r2, c2 as u16, &cf)?;
    Ok(())
}

fn verdict_colors(ws: &mut Worksheet, range: [u32; 4]) -> Result<()> {
    let strong = |bg, fg| fill(bg).set_bold().set_font_color(Color::RGB(fg));
    when_equal(ws, range, Verdict::High.label(), strong(RED, 0x9C0006))?;
    when_equal(ws, range, Verdict::Review.label(), strong(AMBER, GRP_SCORE))?;
    when_equal(ws, range, Verdict::Normal.label(), fill(GREEN))
}

fn score_scale(ws: &mut Worksheet, range: [u32; 4]) -> Result<()> {
    let [r1, c1, r2, c2] = range;
    let cf = ConditionalFormat3ColorScale::new()
        .set_minimum(ConditionalFormatType::Number, 0)
        .set_minimum_color("FFFFFF")
        .set_midpoint(ConditionalFormatType::Number, 0.5)
        .set_midpoint_color("FFE699")
        .set_maximum(ConditionalFormatType::Number, 1)
        .set_maximum_color("F8696B");
    ws.add_conditional_format(r1, c1 as u16, r2, c2 as u16, &cf)?;
    Ok(())
}

fn count_scale(ws: &mut Worksheet, range: [u32; 4], color: &str) -> Result<()> {
    let [r1, c1, r2, c2] = range;
    let cf = ConditionalFormat2ColorScale::new().set_minimum_color("FFFFFF").set_maximum_color(color);
    ws.add_conditional_format(r1, c1 as u16, r2, c2 as u16, &cf)?;
    Ok(())
}

// ---------------------------------------------------------------- sheets

pub fn write_report(a: &Analysis, out: &Path) -> Result<()> {
    let mut wb = Workbook::new();
    summary_sheet(&mut wb, a)?;
    pairs_sheet(&mut wb, a)?;
    matrix_sheet(&mut wb, a)?;
    rules_sheet(&mut wb, a)?;
    rule_detail_sheet(&mut wb, a)?;
    lint_sheet(&mut wb, a)?;
    sandbox_sheet(&mut wb, a)?;
    runs_sheet(&mut wb, a)?;
    histogram_sheet(&mut wb, a)?;
    api_sheet(&mut wb, a)?;
    feature_sheet(&mut wb, a)?;
    region_sheet(&mut wb, a)?;
    settings_sheet(&mut wb, a)?;
    methods_sheet(&mut wb)?;
    wb.save(out).with_context(|| format!("無法寫入 {}", out.display()))
}

fn settings_sheet(wb: &mut Workbook, a: &Analysis) -> Result<()> {
    let ws = new_sheet(wb, S_CFG)?;
    title(
        ws,
        "設定：權重與判定門檻",
        "藍字黃底的儲存格可以直接修改，『配對明細』『相似度矩陣』『摘要』會即時重算。權重不必加總為 1（公式會自動正規化）。",
    )?;
    headers(ws, CFG_FIRST_ROW - 1, &["群組", "參數", "值", "說明"], 22.0)?;
    let input =
        boxed().set_bold().set_font_color(Color::Blue).set_background_color(Color::Yellow).set_num_format("0.00");
    let mut r = CFG_FIRST_ROW;
    for row in cfg_rows() {
        put(ws, r, 0, &text(row.group), &wrap())?;
        put(ws, r, 1, &text(row.label), &wrap())?;
        put(ws, r, 2, &number(row.value), &input)?;
        put(ws, r, 3, &text(row.note), &wrap())?;
        r += 1;
    }
    r += 1;
    ws.write_string_with_format(r, 0, "預設值來源", &base().set_bold())?;
    ws.merge_range(
        r,
        1,
        r,
        3,
        "權重與門檻為工具預設（靜態為主、行為為佐證；門檻偏保守），不是由有標記的資料訓練而來。請依課程實際分布調整。",
        &base().set_text_wrap(),
    )?;
    ws.set_row_height(r, 30)?;
    r += 2;
    ws.merge_range(r, 0, r, 3, "沙箱與執行環境（本次實際使用，僅供參考）", &section())?;

    let (sb, lim) = (&a.sandbox, &a.limits);
    let yes = |b: bool, on: &str, off: &str| if b { on.to_string() } else { off.to_string() };
    let mut info: Vec<(&str, String)> = vec![
        ("編譯", format!("g++ -std={CPP_STD} -O2 {}（C：gcc -std={C_STD} -O2）", LINK_UNIFORM.join(" "))),
        (
            "資源限制",
            format!(
                "CPU {}s、牆鐘 {}s、記憶體 {} MB、輸出檔 {} MB、開檔數 {}、core dump 關閉",
                lim.cpu_sec, lim.wall_sec, lim.mem_mb, lim.fsize_mb, lim.nofile
            ),
        ),
        (
            "Namespace",
            yes(sb.namespaces, "unshare：獨立 network（無網路）、IPC", "未啟用")
                + &yes(sb.mount_ns, "、mount；/tmp 等可寫目錄換成拋棄式 tmpfs，提交與測資目錄遮蔽", "")
                + &yes(sb.pid_ns, "；每次編譯與執行各有獨立的 PID namespace 與 /proc", ""),
        ),
        (
            "共用程式碼",
            a.base.as_ref().map_or_else(
                || "未提供".into(),
                |b| {
                    let note = b.note.as_ref().map(|n| format!("；{n}")).unwrap_or_default();
                    format!("比對前扣除 {} 個 token 的共用程式碼（{}）{note}", b.profile.toks.len(), b.lang.name())
                },
            ),
        ),
        ("平行執行數", sb.jobs.to_string()),
        ("同時執行的受測程式數", sb.run_jobs.to_string()),
        ("降權", yes(sb.privdrop, "受測程式以 nobody 身分執行，追蹤檔放在其無法存取的目錄", "未降權")),
        (
            "Syscall 攔截",
            yes(
                sb.strace,
                &format!(
                    "strace -f 追蹤全部 syscall；以 fault injection 讓下列 {} 種直接回傳 EPERM：{}",
                    sb.blocked.len(),
                    sb.blocked.join(", ")
                ),
                "未啟用",
            ),
        ),
        ("execve", "只允許啟動受測程式本身，之後的 execve/execveat 一律回傳 EACCES".into()),
        ("去雜訊", "連結一個 constructor(101) 起始標記；標記之前的動態載入器 syscall 全部切除".into()),
        (
            "callgrind",
            a.profile_test.as_ref().map_or_else(
                || "未啟用".into(),
                |t| format!("以 valgrind callgrind 在測資 {t} 上剖析（同樣在沙箱內、同樣攔截）"),
            ),
        ),
        ("libclang", a.libclang.as_ref().err().map_or_else(|| "已載入（在沙箱子行程解析）".into(), Clone::clone)),
        ("lint 工具", a.lint_tools.clone().unwrap_or_else(|| "未執行".into())),
        (
            "變異測資",
            format!(
                "自動產生 {} 組：{}",
                a.mutants.len(),
                a.mutants.iter().take(20).map(|m| m.name.as_str()).collect::<Vec<_>>().join("、")
            ),
        ),
    ];
    info.extend(sb.notes.iter().map(|n| ("注意", n.clone())));
    for (k, v) in info {
        r += 1;
        ws.write_string_with_format(r, 0, k, &base().set_bold())?;
        let v = clean(&v);
        ws.merge_range(r, 1, r, 3, &v, &base().set_text_wrap().set_align(FormatAlign::Top))?;
        ws.set_row_height(r, f64::max(18.0, 15.0 * (1 + v.chars().count() / 55) as f64))?;
    }
    widths(ws, &[16.0, 34.0, 10.0, 62.0])?;
    ws.set_freeze_panes(CFG_FIRST_ROW, 0)?;
    Ok(())
}

fn region_text(p: &PairResult) -> String {
    p.regions
        .iter()
        .take(3)
        .map(|(a, b, k)| format!("{}-{} ↔ {}-{} ({k})", a.0, a.1, b.0, b.1))
        .collect::<Vec<_>>()
        .join("；")
}

fn pairs_sheet(wb: &mut Workbook, a: &Analysis) -> Result<()> {
    let ws = new_sheet(wb, S_PAIRS)?;
    let cols = pair_columns();
    let cfg = cfg_refs();
    for (c, (key, label, width)) in cols.iter().enumerate() {
        let color = if STATIC_W.iter().any(|w| w.0 == *key) || *key == "winnow_contain" {
            GRP_STATIC
        } else if DYN_W.iter().any(|w| w.0 == *key) {
            GRP_DYN
        } else if matches!(*key, "static" | "dyn" | "overall") {
            GRP_SCORE
        } else {
            HDR
        };
        ws.write_string_with_format(0, c as u16, *label, &header(color))?;
        ws.set_column_width(c as u16, *width)?;
    }
    ws.set_row_height(0, 44)?;
    for (key, note) in [
        ("winnow_contain", "資訊欄：max(|A∩B|/|A|, |A∩B|/|B|)，抓『一份包含在另一份裡』；不計入分數"),
        ("shared_wrong", "原始測資中，兩份都答錯且輸出完全相同的組數（強證據）"),
        ("rare", "只有這兩份出現、長度 ≥ 6 的字串常數或註解數（資訊欄，不計分）"),
        ("rare_lint", "只有這兩份出現的 lint check 數（資訊欄，不計分）"),
        ("z", "(靜態分數 − 全班配對平均) ÷ 標準差"),
        ("asm", "-O2 編譯後學生自身函式的 opcode 5-gram Jaccard；Python 無此項"),
        ("quirk", "空輸入、截半、首數+3、首數=0、正負反轉、夾雜字元等變異輸入下，(狀態, 訊號, 輸出) 完全相同的比例"),
    ] {
        ws.insert_note(0, pair_col(key), &Note::new(note).set_author("codesim"))?;
    }

    let last = a.pairs.len() as u32 + 1; // 1-based number of the last data row
    let col = |k: &str| col_name(pair_col(k));
    let (l, z_col) = (col("static"), pair_col("z"));
    let bold_num = num().set_bold();
    for (i, p) in a.pairs.iter().enumerate() {
        let (r, n) = (i as u32 + 1, i as u32 + 2);
        let at = |k: &str| format!("{}{n}", col(k));
        let lang = if p.lang_a == p.lang_b {
            p.lang_a.name().to_string()
        } else {
            format!("{}/{}", p.lang_a.name(), p.lang_b.name())
        };
        put(ws, r, pair_col("rank"), &count(i + 1), &boxed())?;
        put(ws, r, pair_col("a"), &text(&p.a), &boxed())?;
        put(ws, r, pair_col("b"), &text(&p.b), &boxed())?;
        put(ws, r, pair_col("lang"), &text(lang), &boxed())?;
        // unrounded, so that recalculated scores equal the cached ones even next to a threshold
        for (weights, values) in [(STATIC_W, &p.stat), (DYN_W, &p.dynamic)] {
            for (k, _) in weights {
                put(ws, r, pair_col(k), &values.get(k).map_or(Val::Empty, |&v| number(v)), &num())?;
            }
        }
        put(ws, r, pair_col("winnow_contain"), &number(p.winnow_contain), &num())?;
        put(ws, r, pair_col("shared_wrong"), &p.shared_wrong.map_or(Val::Empty, count), &boxed())?;
        put(ws, r, pair_col("rare"), &count(p.rare_literals.len()), &boxed())?;
        put(ws, r, pair_col("rare_lint"), &count(p.rare_lint.len()), &boxed())?;

        let static_f = weighted_formula(STATIC_W, n, &cfg);
        formula(ws, r, pair_col("static"), &static_f, p.static_score, &bold_num)?;
        let dyn_result = p.dynamic_score.map(|d| d.to_string()).unwrap_or_default();
        formula(ws, r, pair_col("dyn"), &weighted_formula(DYN_W, n, &cfg), dyn_result, &bold_num)?;
        let (s, d, ws_w, wd) = (at("static"), at("dyn"), &cfg["w_static"], &cfg["w_dyn"]);
        let overall = format!("=IF(ISNUMBER({d}),({s}*{ws_w}+{d}*{wd})/({ws_w}+{wd}),{s})");
        formula(ws, r, pair_col("overall"), &overall, p.overall, &bold_num)?;
        let z = format!("=IFERROR(({s}-AVERAGE(${l}$2:${l}${last}))/STDEV(${l}$2:${l}${last}),0)");
        formula(ws, r, z_col, &z, p.static_z, &num())?;
        let (w, zc, u) = (at("overall"), at("z"), at("shared_wrong"));
        let verdict = format!(
            "=IF(OR({w}>={},AND({s}>={},N({u})>0)),\"{}\",IF(OR({w}>={},{zc}>={},AND(N({u})>0,{s}>={})),\"{}\",\"{}\"))",
            cfg["t_high"],
            cfg["t_sw_high"],
            Verdict::High.label(),
            cfg["t_mid"],
            cfg["t_z"],
            cfg["t_sw_review"],
            Verdict::Review.label(),
            Verdict::Normal.label(),
        );
        formula(ws, r, pair_col("verdict"), &verdict, p.verdict.label(), &center())?;

        put(ws, r, pair_col("regions"), &text(region_text(p)), &boxed())?;
        let quotes: Vec<String> = p
            .rare_literals
            .iter()
            .take(3)
            .map(|x| x.split_once(':').map_or(x.as_str(), |s| s.1).chars().take(40).collect())
            .collect();
        put(ws, r, pair_col("rare_ex"), &text(quotes.join("；")), &boxed())?;
        put(ws, r, pair_col("rare_lint_ex"), &text(p.rare_lint.join("；")), &boxed())?;
        put(ws, r, pair_col("notes"), &text(p.notes.join("；")), &boxed())?;
        let key = format!("={}&\"|\"&{}", at("a"), at("b"));
        formula(ws, r, pair_col("key"), &key, clean(&format!("{}|{}", p.a, p.b)), &boxed())?;
    }
    if !a.pairs.is_empty() {
        let end = a.pairs.len() as u32;
        let span = |k1: &str, k2: &str| [1, u32::from(pair_col(k1)), end, u32::from(pair_col(k2))];
        score_scale(ws, span(STATIC_W[0].0, "static"))?;
        score_scale(ws, span(DYN_W[0].0, "dyn"))?;
        score_scale(ws, span("overall", "overall"))?;
        verdict_colors(ws, span("verdict", "verdict"))?;
        when_positive(ws, span("shared_wrong", "shared_wrong"), RED)?;
    }
    ws.set_column_hidden(pair_col("key"))?;
    ws.set_freeze_panes(1, pair_col("lang") + 1)?;
    ws.autofilter(0, 0, a.pairs.len() as u32, pair_col("notes"))?;
    Ok(())
}

fn matrix_sheet(wb: &mut Workbook, a: &Analysis) -> Result<()> {
    let ws = new_sheet(wb, "相似度矩陣")?;
    title(ws, "相似度矩陣", "數值取自『配對明細』（公式連動）。紅色越深越相似；空白表示無法計算（例如編譯失敗）。")?;
    let names: Vec<&str> = a.subs.iter().map(|s| s.sub.name.as_str()).collect();
    let n = names.len() as u32;
    let by: HashMap<(&str, &str), &PairResult> = a.pairs.iter().map(|p| ((p.a.as_str(), p.b.as_str()), p)).collect();
    let last = a.pairs.len() + 1;
    let range = |k: &str| {
        let c = col_name(pair_col(k));
        format!("'{S_PAIRS}'!${c}$2:${c}${last}")
    };
    let keys = range("key");
    let cell_format = center().set_num_format("0.00");
    let mut row = 3;
    for (heading, key) in [("綜合分數", "overall"), ("靜態分數", "static"), ("行為分數", "dyn")] {
        ws.write_string_with_format(row, 0, heading, &section())?;
        let hr = row + 1;
        let mut head = vec!["A \\ B"];
        head.extend(&names);
        headers(ws, hr, &head, 22.0)?;
        let rng = range(key);
        for (i, name) in names.iter().enumerate() {
            let r = hr + 1 + i as u32;
            put(ws, r, 0, &text(name), &section())?;
            for (j, other) in names.iter().enumerate() {
                let c = j as u16 + 1;
                let (mine, theirs) = (format!("$A{}", r + 1), format!("{}${}", col_name(c), hr + 1));
                let lookup = |x: &str, y: &str| format!("INDEX({rng},MATCH({x}&\"|\"&{y},{keys},0))");
                let expr = format!(
                    "=IF({mine}={theirs},\"—\",IFERROR({},IFERROR({},\"\")))",
                    lookup(&mine, &theirs),
                    lookup(&theirs, &mine)
                );
                let result = if i == j {
                    "—".to_string()
                } else {
                    let pair = by.get(&(*name, *other)).or_else(|| by.get(&(*other, *name)));
                    let value = pair.and_then(|p| match key {
                        "overall" => Some(p.overall),
                        "static" => Some(p.static_score),
                        _ => p.dynamic_score,
                    });
                    value.map(|v| v.to_string()).unwrap_or_default()
                };
                formula(ws, r, c, &expr, result, &cell_format)?;
            }
        }
        score_scale(ws, [hr + 1, 1, hr + n, n])?;
        row = hr + n + 2;
    }
    ws.set_column_width(0, 12)?;
    for c in 1..=names.len() as u16 {
        ws.set_column_width(c, 9)?;
    }
    Ok(())
}

/// Sheet row (0-based) of the first submission on the rule overview.
const RULE_FIRST_ROW: u32 = 4;

fn rules_sheet(wb: &mut Workbook, a: &Analysis) -> Result<()> {
    let ws = new_sheet(wb, S_RULES)?;
    title(
        ws,
        "規則總覽",
        "每格為該學生在該規則的結果：『違規(n)』= 找到 n 處；require 規則為『違規(0)』表示完全沒有用到。",
    )?;
    let mut head: Vec<String> =
        ["提交", "語言", "違規規則數 (error)", "違規規則數 (warning)"].map(String::from).to_vec();
    head.extend(a.rules.iter().map(|r| format!("{}\n{}", r.id, r.desc)));
    headers(ws, RULE_FIRST_ROW - 1, &head, 90.0)?;
    let by: HashMap<(&str, &str), (&str, usize)> =
        a.rule_results.iter().map(|x| ((x.sub.as_str(), x.rule_id.as_str()), (x.status.as_str(), x.count))).collect();
    const FIRST: u16 = 4;
    for (i, s) in a.subs.iter().enumerate() {
        let r = RULE_FIRST_ROW + i as u32;
        let name = s.sub.name.as_str();
        put(ws, r, 0, &text(name), &boxed().set_bold())?;
        put(ws, r, 1, &text(s.sub.lang.name()), &boxed())?;
        let mut totals = [(Vec::new(), 0), (Vec::new(), 0)]; // error, warning
        for (j, rule) in a.rules.iter().enumerate() {
            let c = FIRST + j as u16;
            let found = by.get(&(name, rule.id.as_str()));
            let shown = match found {
                None => "—".to_string(),
                Some(("違規", n)) => format!("違規({n})"),
                Some((status, _)) => status.to_string(),
            };
            let t = &mut totals[usize::from(rule.severity != "error")];
            t.0.push(format!("COUNTIF({}{},\"違規*\")", col_name(c), r + 1));
            t.1 += usize::from(matches!(found, Some(("違規", _))));
            put(ws, r, c, &text(shown), &center())?;
        }
        for (k, (terms, total)) in totals.iter().enumerate() {
            let expr = if terms.is_empty() { "=0".to_string() } else { format!("={}", terms.join("+")) };
            formula(ws, r, 2 + k as u16, &expr, total, &boxed())?;
        }
    }
    let end = RULE_FIRST_ROW + a.subs.len() as u32 - 1;
    if !a.rules.is_empty() {
        let last_col = u32::from(FIRST) + a.rules.len() as u32 - 1;
        let range = [RULE_FIRST_ROW, u32::from(FIRST), end, last_col];
        let top_left = format!("{}{}", col_name(FIRST), RULE_FIRST_ROW + 1);
        when(ws, range, &format!("=LEFT({top_left},2)=\"違規\""), RED)?;
        when_equal(ws, range, "通過", fill(GREEN))?;
    }
    when_positive(ws, [RULE_FIRST_ROW, 2, end, 2], RED)?;
    when_positive(ws, [RULE_FIRST_ROW, 3, end, 3], AMBER)?;
    widths(ws, &[12.0, 8.0, 11.0, 11.0])?;
    for j in 0..a.rules.len() as u16 {
        ws.set_column_width(FIRST + j, 18)?;
    }
    ws.set_freeze_panes(RULE_FIRST_ROW, FIRST)?;

    let mut r = end + 2;
    ws.write_string_with_format(r, 0, "規則定義（來自 rules JSON，可自行增修）", &section())?;
    r += 1;
    headers(ws, r, &["ID", "類型", "動作", "嚴重度", "條件", "說明"], 22.0)?;
    for rule in &a.rules {
        r += 1;
        let part = |label: &str, v: &Option<String>| v.as_ref().map_or(String::new(), |v| format!("{label}{v}"));
        let mut cond = match rule.kind_of.as_str() {
            "ast" => format!(
                "AST kind={}{}{}{}",
                rule.kind,
                part(", spelling=", &rule.spelling),
                part(", spelling~", &rule.spelling_regex),
                part(", operator=", &rule.operator)
            ),
            "syscall" => format!("{}{}", part("token~", &rule.token_regex), part(" args~", &rule.args_regex)),
            "lint" => format!("lint check~{}", rule.pattern.as_deref().unwrap_or("")),
            _ => format!("/{}/ on {}", rule.pattern.as_deref().unwrap_or(""), rule.on),
        };
        if rule.action == "require" {
            cond += &format!("（至少 {} 處）", rule.min);
        }
        let cells = [&rule.id, &rule.kind_of, &rule.action, &rule.severity, &cond, &rule.desc].map(text);
        row_of(ws, r, &cells, &wrap())?;
    }
    Ok(())
}

fn rule_detail_sheet(wb: &mut Workbook, a: &Analysis) -> Result<()> {
    const HITS_MAX: usize = 50;
    let ws = new_sheet(wb, "規則違規明細")?;
    let head = ["提交", "規則", "嚴重度", "結果", "規則說明", "位置 (行號 / 測資)", "程式碼 / syscall", "附註"];
    headers(ws, 0, &head, 22.0)?;
    let mut r = 1;
    for x in a.rule_results.iter().filter(|x| matches!(x.status.as_str(), "違規" | "無法分析")) {
        let rule = a.rules.iter().find(|y| y.id == x.rule_id);
        let (severity, desc) = rule.map_or(("", ""), |y| (y.severity.as_str(), y.desc.as_str()));
        let hits: Vec<(&str, &str)> = if x.hits.is_empty() {
            vec![("", "")]
        } else {
            x.hits.iter().take(HITS_MAX).map(|h| (h.loc.as_str(), h.text.as_str())).collect()
        };
        for (loc, code) in hits {
            let cells = [&x.sub, &x.rule_id, severity, &x.status, desc, loc, code, &x.note].map(text);
            row_of(ws, r, &cells, &wrap())?;
            r += 1;
        }
    }
    if r > 1 {
        when_equal(ws, [1, 2, r - 1, 2], "error", fill(RED))?;
        when_equal(ws, [1, 2, r - 1, 2], "warning", fill(AMBER))?;
    }
    widths(ws, &[11.0, 7.0, 9.0, 9.0, 40.0, 14.0, 60.0, 36.0])?;
    ws.set_freeze_panes(1, 0)?;
    ws.autofilter(0, 0, r.max(2) - 1, 7)?;
    Ok(())
}

fn lint_sheet(wb: &mut Workbook, a: &Analysis) -> Result<()> {
    const PER_SUB_MAX: usize = 200;
    let ws = new_sheet(wb, "Lint")?;
    let tools = a.lint_tools.clone().unwrap_or_else(|| "未執行 lint".into());
    title(
        ws,
        "Lint 警告",
        &format!("{tools}。上表為每人每個 check 的次數，下表為明細（每人最多 {PER_SUB_MAX} 筆）。"),
    )?;
    let checks: BTreeSet<&str> =
        a.subs.iter().flat_map(|s| s.diags.iter().flatten()).map(|d| d.check.as_str()).collect();
    let checks: Vec<&str> = checks.into_iter().take(1000).collect();
    let mut head = vec!["提交", "合計"];
    head.extend(&checks);
    headers(ws, 3, &head, 72.0)?;
    let mut r = 4;
    for s in &a.subs {
        put(ws, r, 0, &text(&s.sub.name), &boxed().set_bold())?;
        match &s.diags {
            None => put(ws, r, 1, &text("未執行"), &boxed())?,
            Some(diags) => {
                let mut per: BTreeMap<&str, usize> = BTreeMap::new();
                for d in diags {
                    *per.entry(d.check.as_str()).or_default() += 1;
                }
                for (j, check) in checks.iter().enumerate() {
                    put(ws, r, j as u16 + 2, &per.get(check).map_or(Val::Empty, |&n| count(n)), &int())?;
                }
                if checks.is_empty() {
                    put(ws, r, 1, &count(0), &int())?;
                } else {
                    let span = format!("C{0}:{1}{0}", r + 1, col_name(checks.len() as u16 + 1));
                    formula(ws, r, 1, &format!("=SUM({span})"), diags.len(), &int())?;
                }
            }
        }
        r += 1;
    }
    if !checks.is_empty() {
        count_scale(ws, [4, 2, r - 1, checks.len() as u32 + 1], "F4B183")?;
    }
    r += 1;
    ws.write_string_with_format(r, 0, "明細", &section())?;
    r += 1;
    headers(ws, r, &["提交", "工具", "檔案", "行", "欄", "嚴重度", "check", "訊息"], 22.0)?;
    for s in &a.subs {
        for d in s.diags.iter().flatten().take(PER_SUB_MAX) {
            r += 1;
            let cells = [
                text(&s.sub.name),
                text(d.tool),
                text(&d.file),
                number(d.line),
                number(d.col),
                text(&d.severity),
                text(&d.check),
                text(&d.message),
            ];
            row_of(ws, r, &cells, &wrap())?;
        }
    }
    widths(ws, &[14.0, 11.0, 16.0, 9.0, 9.0, 11.0, 36.0, 60.0])?;
    for c in 8..checks.len() as u16 + 2 {
        ws.set_column_width(c, 14)?;
    }
    ws.set_freeze_panes(4, 1)?;
    Ok(())
}

/// Argument variants listed per submission and syscall; the rest share one row.
const SANDBOX_VARIANTS: usize = 50;
/// Rows the sandbox sheet may hold. A worksheet ends at 1,048,576.
const SANDBOX_MAX_ROWS: usize = 1_000_000;

struct BlockedRow<'a> {
    sub: &'a str,
    name: &'a str,
    args: String,
    action: &'static str,
    count: usize,
    tests: String,
}

/// What one submission did with one syscall.
#[derive(Default)]
struct Variants<'a> {
    /// the first `SANDBOX_VARIANTS` arguments in sort order -> the test of every call
    listed: BTreeMap<String, Vec<&'a str>>,
    /// hashes of the other arguments, their calls and tests
    unlisted: HashSet<u64>,
    unlisted_calls: usize,
    unlisted_tests: BTreeSet<&'a str>,
}

impl<'a> Variants<'a> {
    fn add(&mut self, args: String, test: &'a str) {
        if let Some(tests) = self.listed.get_mut(&args) {
            tests.push(test);
            return;
        }
        self.listed.insert(args, vec![test]);
        if self.listed.len() > SANDBOX_VARIANTS {
            // what drops out here is larger than everything kept, so it cannot come back
            if let Some((args, tests)) = self.listed.pop_last() {
                self.unlisted.insert(fnv([&args]));
                self.unlisted_calls += tests.len();
                self.unlisted_tests.extend(tests);
            }
        }
    }
}

fn join_first<'a>(tests: impl IntoIterator<Item = &'a str>) -> String {
    tests.into_iter().take(6).collect::<Vec<_>>().join(", ")
}

/// Rows of the sandbox sheet. A program chooses the arguments of its calls, so the number of
/// distinct ones must not decide the number of rows: a sheet that overflows loses the whole report.
fn blocked_rows(runs: &[RunRecord], max_rows: usize) -> Vec<BlockedRow<'_>> {
    let hex = Regex::new("0x[0-9a-f]+").expect("constant pattern");
    let short = |s: &str| s.chars().take(90).collect::<String>();
    let mut agg: BTreeMap<(&str, &str, &str), Variants> = BTreeMap::new();
    for run in runs {
        for ev in &run.blocked {
            let args = hex.replace_all(&short(&ev.args), "0x…").into_owned();
            let key = (run.sub.as_str(), ev.name.as_str(), "已攔截 (EPERM/EACCES)");
            agg.entry(key).or_default().add(args, &run.test);
        }
        for path in &run.file_writes {
            let key = (run.sub.as_str(), "openat (寫入)", "已隔離 (tmpfs / 暫存目錄)");
            agg.entry(key).or_default().add(short(path), &run.test);
        }
    }
    let mut rows = Vec::new();
    for ((sub, name, action), v) in agg {
        for (args, tests) in v.listed {
            rows.push(BlockedRow { sub, name, args, action, count: tests.len(), tests: join_first(tests) });
        }
        if v.unlisted_calls > 0 {
            let args = format!("（另有 {} 種參數、共 {} 次未列出）", v.unlisted.len(), v.unlisted_calls);
            let tests = join_first(v.unlisted_tests);
            rows.push(BlockedRow { sub, name, args, action, count: v.unlisted_calls, tests });
        }
    }
    if rows.len() > max_rows {
        let dropped = rows.len() - (max_rows - 1);
        rows.truncate(max_rows - 1);
        let args = format!("（超過列數上限，另有 {dropped} 列未列出）");
        rows.push(BlockedRow { sub: "", name: "", args, action: "", count: 0, tests: String::new() });
    }
    rows
}

fn sandbox_sheet(wb: &mut Workbook, a: &Analysis) -> Result<()> {
    let ws = new_sheet(wb, "沙箱攔截")?;
    title(
        ws,
        "沙箱攔截紀錄",
        &format!(
            "『已攔截』= syscall 被 strace fault injection 改成回傳 EPERM/EACCES，沒有真的進入核心；\
             『已隔離』= 開檔寫入被導向拋棄式 tmpfs 或受測程式自己的暫存目錄，執行後即丟棄。\
             同一提交的同一種 syscall 最多列 {SANDBOX_VARIANTS} 種參數，其餘合併成一列。"
        ),
    )?;
    headers(ws, 3, &["提交", "syscall", "參數 (節錄)", "處置", "發生的測資數", "測資 (節錄)"], 22.0)?;
    let rows = blocked_rows(&a.runs, SANDBOX_MAX_ROWS);
    let mut r = 4;
    for row in &rows {
        let cells =
            [text(row.sub), text(row.name), text(&row.args), text(row.action), count(row.count), text(&row.tests)];
        row_of(ws, r, &cells, &wrap())?;
        r += 1;
    }
    if rows.is_empty() {
        let message =
            if a.static_only { "--static-only：沒有執行受測程式。" } else { "沒有任何危險 syscall。" };
        ws.write_string_with_format(4, 0, message, &base())?;
    } else {
        when(ws, [4, 3, r - 1, 3], "=LEFT(D5,3)=\"已攔截\"", RED)?;
        when(ws, [4, 3, r - 1, 3], "=LEFT(D5,3)=\"已隔離\"", AMBER)?;
    }
    widths(ws, &[11.0, 16.0, 60.0, 24.0, 12.0, 40.0])?;
    ws.set_freeze_panes(4, 0)?;
    Ok(())
}

fn runs_sheet(wb: &mut Workbook, a: &Analysis) -> Result<()> {
    let ws = new_sheet(wb, "執行紀錄")?;
    let head = [
        "提交",
        "測資",
        "類型",
        "狀態",
        "結束碼",
        "訊號",
        "耗時 (ms)",
        "全部 syscall",
        "程式本身 syscall",
        "相異 syscall",
        "stdout 雜湊",
        "去雜訊方式",
        "最常見 syscall (程式本身)",
        "被攔截數",
        "stderr 節錄",
    ];
    headers(ws, 0, &head, 32.0)?;
    let mut r = 1;
    for run in &a.runs {
        let cut = match run.cut_mode {
            "marker" => "起始標記",
            "baseline" => "基準程式前綴",
            other => other,
        };
        let tail: Vec<char> = run.stderr_tail.trim().chars().collect();
        let tail: String = tail[tail.len().saturating_sub(160)..].iter().collect();
        let cells = [
            text(&run.sub),
            text(&run.test),
            text(if run.mutant { "變異" } else { "原始" }),
            text(run.status),
            run.exit_code.map_or(Val::Empty, number),
            run.signal.as_ref().map_or(Val::Empty, text),
            number(run.wall_ms.round()),
            count(run.raw_count),
            count(run.core_count),
            count(run.distinct),
            text(&format!("{:016x}", run.stdout_hash)[..12]),
            text(cut),
            text(&run.top_tokens),
            count(run.blocked.len()),
            text(tail),
        ];
        row_of(ws, r, &cells, &boxed())?;
        r += 1;
    }
    for s in a.subs.iter().filter(|s| !s.build_ok) {
        let log: Vec<char> = s.build_log.trim().chars().collect();
        let log: String = log[log.len().saturating_sub(300)..].iter().collect();
        for c in 0..15 {
            put(ws, r, c, &Val::Empty, &boxed())?;
        }
        for (c, v) in [(0, text(&s.sub.name)), (1, text("—")), (2, text("編譯")), (3, text("CE")), (14, text(log))]
        {
            put(ws, r, c, &v, &boxed())?;
        }
        r += 1;
    }
    if r > 1 {
        let status = [1, 3, r - 1, 3];
        for (value, color) in [("AC", GREEN), ("WA", RED), ("RE", AMBER), ("TLE", AMBER), ("CE", RED)] {
            when_equal(ws, status, value, fill(color))?;
        }
        when_positive(ws, [1, 13, r - 1, 13], RED)?;
    }
    widths(ws, &[11.0, 16.0, 7.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 10.0, 14.0, 12.0, 60.0, 9.0, 50.0])?;
    ws.set_freeze_panes(1, 2)?;
    ws.autofilter(0, 0, r.max(2) - 1, 14)?;
    Ok(())
}

fn histogram_sheet(wb: &mut Workbook, a: &Analysis) -> Result<()> {
    let ws = new_sheet(wb, "Syscall直方圖")?;
    title(
        ws,
        "Syscall 直方圖（程式本身，所有測資加總）",
        "token = syscall 名稱 + 參數類別（stdin/stdout/fd/lib…），不含位址與大小。:BLOCKED = 被沙箱攔截。",
    )?;
    let mut total: HashMap<&str, f64> = HashMap::new();
    for s in &a.subs {
        for (k, v) in &s.behaviour.hist {
            *total.entry(k.as_str()).or_default() += v;
        }
    }
    let mut tokens: Vec<(&str, f64)> = total.into_iter().collect();
    tokens.sort_by(|x, y| y.1.total_cmp(&x.1).then(x.0.cmp(y.0)));
    let tokens: Vec<&str> = tokens.into_iter().take(1000).map(|t| t.0).collect();
    let mut head = vec!["提交"];
    head.extend(&tokens);
    head.push("合計");
    headers(ws, 3, &head, 90.0)?;
    let tilted = header(HDR).set_rotation(60);
    for (j, t) in tokens.iter().enumerate() {
        ws.write_string_with_format(3, j as u16 + 1, clean(t), &tilted)?;
    }
    let sum_col = tokens.len() as u16 + 1;
    for (i, s) in a.subs.iter().enumerate() {
        let r = 4 + i as u32;
        put(ws, r, 0, &text(&s.sub.name), &boxed().set_bold())?;
        let mut sum = 0.0;
        for (j, t) in tokens.iter().enumerate() {
            let v = s.behaviour.hist.get(*t).copied();
            sum += v.unwrap_or(0.0);
            put(ws, r, j as u16 + 1, &v.map_or(Val::Empty, number), &int())?;
        }
        if tokens.is_empty() {
            put(ws, r, sum_col, &count(0), &int())?;
        } else {
            let expr = format!("=SUM(B{0}:{1}{0})", r + 1, col_name(sum_col - 1));
            formula(ws, r, sum_col, &expr, sum, &int())?;
        }
    }
    if !tokens.is_empty() {
        count_scale(ws, [4, 1, 3 + a.subs.len() as u32, tokens.len() as u32], "5B9BD5")?;
    }
    ws.set_column_width(0, 12)?;
    for c in 1..=sum_col {
        ws.set_column_width(c, 11)?;
    }
    ws.set_freeze_panes(4, 1)?;
    Ok(())
}

fn api_sheet(wb: &mut Workbook, a: &Analysis) -> Result<()> {
    let ws = new_sheet(wb, "API呼叫")?;
    title(
        ws,
        &format!("函式庫 API 呼叫（valgrind callgrind，測資 {}）", a.profile_test.as_deref().unwrap_or("—")),
        "學生自己的函式直接呼叫函式庫的次數；名稱已去除樣板參數。指令數 = 學生程式自身函式執行的指令總數。",
    )?;
    let per: Vec<BTreeMap<String, f64>> = a
        .subs
        .iter()
        .map(|s| {
            let mut m = BTreeMap::new();
            for (k, v) in s.behaviour.cg.iter().filter(|c| c.ok).flat_map(|c| &c.api) {
                *m.entry(short_api(k)).or_insert(0.0) += v;
            }
            m
        })
        .collect();
    // the most widely used first
    let mut users: BTreeMap<&str, usize> = BTreeMap::new();
    for k in per.iter().flat_map(BTreeMap::keys) {
        *users.entry(k.as_str()).or_default() += 1;
    }
    let mut apis: Vec<(&str, usize)> = users.into_iter().collect();
    apis.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(y.0)));
    let apis: Vec<&str> = apis.into_iter().take(40).map(|x| x.0).collect();
    let mut head = vec!["提交", "自身指令數", "全部指令數", "自身函式數"];
    head.extend(&apis);
    headers(ws, 3, &head, 120.0)?;
    let tilted = header(HDR).set_rotation(75);
    for (j, k) in apis.iter().enumerate() {
        ws.write_string_with_format(3, j as u16 + 4, clean(k), &tilted)?;
        ws.set_column_width(j as u16 + 4, 7)?;
    }
    for (i, s) in a.subs.iter().enumerate() {
        let r = 4 + i as u32;
        put(ws, r, 0, &text(&s.sub.name), &boxed().set_bold())?;
        match s.behaviour.cg.as_ref().filter(|c| c.ok) {
            None => put(ws, r, 1, &text("—（未剖析）"), &boxed())?,
            Some(cg) => {
                put(ws, r, 1, &number(cg.ir_user as f64), &int())?;
                put(ws, r, 2, &number(cg.ir_total as f64), &int())?;
                put(ws, r, 3, &count(cg.user_funcs), &int())?;
                for (j, k) in apis.iter().enumerate() {
                    put(ws, r, j as u16 + 4, &per[i].get(*k).map_or(Val::Empty, |&v| number(v)), &int())?;
                }
            }
        }
    }
    if !apis.is_empty() {
        count_scale(ws, [4, 4, 3 + a.subs.len() as u32, apis.len() as u32 + 3], "70AD47")?;
    }
    widths(ws, &[12.0, 14.0, 14.0, 10.0])?;
    ws.set_freeze_panes(4, 4)?;
    Ok(())
}

fn feature_sheet(wb: &mut Workbook, a: &Analysis) -> Result<()> {
    let ws = new_sheet(wb, "靜態特徵")?;
    title(
        ws,
        "靜態特徵",
        "regex 計數是在去除註解與字串後的程式碼上做的；可在 rules JSON 的 feature_regex 增修 pattern。",
    )?;
    let mut head = vec![
        "提交",
        "語言",
        "非空行數",
        "Token 數",
        "Winnowing 指紋數",
        "機器碼指令數",
        "AST 節點數",
        "函式數",
        "PDG 節點數",
        "PDG 資料邊",
        "PDG 控制邊",
    ];
    let fixed = head.len() as u16;
    head.extend(a.feature_rules.iter().map(|f| f.0.as_str()));
    headers(ws, 3, &head, 48.0)?;
    for (i, s) in a.subs.iter().enumerate() {
        let p = &s.profile;
        let (ast, pdg) = (s.ast.as_ref(), s.pdg.as_ref());
        let opt = |v: Option<usize>| v.map_or(Val::Empty, count);
        let mut cells = vec![
            text(&s.sub.name),
            text(s.sub.lang.name()),
            count(p.clean_lines.len()),
            count(p.toks.len()),
            count(p.fingerprints.len()),
            opt(s.opcode_count),
            opt(ast.map(|x| x.n_nodes)),
            opt(ast.map(|x| x.n_funcs)),
            opt(pdg.map(|x| x.n_nodes)),
            opt(pdg.map(|x| x.n_data)),
            opt(pdg.map(|x| x.n_ctrl)),
        ];
        let found: HashMap<&str, f64> = p.features.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        cells.extend(a.feature_rules.iter().map(|f| number(found.get(f.0.as_str()).copied().unwrap_or(0.0))));
        row_of(ws, 4 + i as u32, &cells, &boxed())?;
    }
    let mut r = 5 + a.subs.len() as u32;
    ws.write_string_with_format(r, 0, "Regex 定義", &section())?;
    for (name, pattern) in &a.feature_rules {
        r += 1;
        put(ws, r, 0, &text(name), &base())?;
        ws.merge_range(r, 1, r, 7, &clean(pattern), &base())?;
    }
    widths(ws, &[14.0, 8.0, 9.0, 9.0, 11.0, 11.0, 10.0, 8.0, 10.0, 10.0, 10.0])?;
    for c in fixed..head.len() as u16 {
        ws.set_column_width(c, 9)?;
    }
    ws.set_freeze_panes(4, 2)?;
    Ok(())
}

fn region_sheet(wb: &mut Workbook, a: &Analysis) -> Result<()> {
    let ws = new_sheet(wb, "比對區段")?;
    title(
        ws,
        "比對區段（GST 相符 tile）",
        "列出判定非『正常』的配對（依工具預設門檻）與綜合分數前 10 名；行號供人工逐段對照。",
    )?;
    headers(
        ws,
        3,
        &["配對", "預設判定", "Tile", "A 行號", "B 行號", "Token 數", "A 程式碼（首行）", "B 程式碼（首行）"],
        22.0,
    )?;
    let lines: HashMap<&str, Vec<&str>> =
        a.subs.iter().map(|s| (s.sub.name.as_str(), s.profile.raw.lines().collect())).collect();
    let first_line = |name: &str, n: usize| {
        let line = lines.get(name).and_then(|l| l.get(n.wrapping_sub(1))).copied().unwrap_or("");
        text(line.trim().chars().take(90).collect::<String>())
    };
    let mut r = 4;
    for (idx, p) in a.pairs.iter().enumerate() {
        if p.verdict == Verdict::Normal && idx >= 10 {
            continue;
        }
        for (t, (la, lb, k)) in p.regions.iter().take(5).enumerate() {
            let cells = [
                text(format!("{} ↔ {}", p.a, p.b)),
                text(p.verdict.label()),
                count(t + 1),
                text(format!("{}–{}", la.0, la.1)),
                text(format!("{}–{}", lb.0, lb.1)),
                count(*k),
                first_line(&p.a, la.0),
                first_line(&p.b, lb.0),
            ];
            row_of(ws, r, &cells, &boxed())?;
            r += 1;
        }
    }
    if r > 4 {
        verdict_colors(ws, [4, 1, r - 1, 1])?;
    }
    widths(ws, &[18.0, 11.0, 5.0, 9.0, 9.0, 8.0, 50.0, 50.0])?;
    ws.set_freeze_panes(4, 0)?;
    Ok(())
}

fn methods_sheet(wb: &mut Workbook) -> Result<()> {
    let ws = new_sheet(wb, "方法說明")?;
    title(ws, "相似度檢查方法調查", "文獻與工具整理（2026-12），本表為改寫摘要；最右欄註明本工具是否實作及對應欄位。")?;
    headers(ws, 3, &["方法", "類別", "核心概念", "能抵抗的改寫", "弱點", "代表文獻 / 工具", "本工具"], 22.0)?;
    let mut r = 4;
    for row in METHODS {
        row_of(ws, r, &row.map(text), &wrap())?;
        r += 1;
    }
    when(ws, [4, 6, r - 1, 6], "=LEFT(G5,3)=\"已實作\"", GREEN)?;
    when(ws, [4, 6, r - 1, 6], "=OR(LEFT(G5,2)=\"部分\",LEFT(G5,2)=\"近似\")", AMBER)?;
    r += 1;
    ws.merge_range(r, 0, r, 7, "混淆手法 × 方法類別（Y=能抵抗、P=部分、N=失效；文獻判斷，非本工具實測）", &section())?;
    r += 1;
    let mut head = vec!["混淆手法"];
    head.extend(OBFUSCATION_COLS);
    headers(ws, r, &head, 44.0)?;
    let first = r + 1;
    for row in OBFUSCATION {
        r += 1;
        row_of(ws, r, &row.map(text), &center().set_text_wrap())?;
    }
    for (mark, color) in [("Y", GREEN), ("P", AMBER), ("N", RED)] {
        when(ws, [first, 1, r, 7], &format!("=LEFT(B{},1)=\"{mark}\"", first + 1), color)?;
    }
    r += 2;
    for note in [
        "重要限制：任何方法都無法區分『抄襲』與『小題目的常見寫法』；分數只是排序與篩選，請務必人工複查原始碼後再下結論。",
        "Syscall 胎記在學生小程式上鑑別力很低（大家都只有 read/write）；本工具因此補上 callgrind API 呼叫、指令數與變異測資行為。",
        "-O2 機器碼比對把編譯器當作正規化器：改名、死碼、for/while 互換、拆小函式常被最佳化抹平，是對 token 方法的重要補強。",
        "LLM 產生或大幅改寫的程式碼不在本工具能力範圍內。",
    ] {
        ws.merge_range(r, 0, r, 7, &format!("• {note}"), &base().set_text_wrap().set_align(FormatAlign::Top))?;
        ws.set_row_height(r, 30)?;
        r += 1;
    }
    widths(ws, &[26.0, 14.0, 44.0, 30.0, 34.0, 40.0, 34.0, 14.0])?;
    ws.set_freeze_panes(4, 1)?;
    Ok(())
}

fn summary_sheet(wb: &mut Workbook, a: &Analysis) -> Result<()> {
    let ws = new_sheet(wb, "摘要")?;
    ws.set_landscape();
    ws.set_print_fit_to_pages(1, 0);
    title(
        ws,
        "程式碼相似度檢查報告",
        &format!(
            "codesim {} · 產生時間 {} · 耗時 {:.1} 秒 · C++ 標準 {CPP_STD}",
            env!("CARGO_PKG_VERSION"),
            utc_time(a.started_unix),
            a.elapsed_sec
        ),
    )?;
    ws.merge_range(3, 0, 3, 2, "總覽", &section())?;
    let value = boxed().set_bold().set_font_size(11).set_align(FormatAlign::Right);
    let linked = value.clone().set_font_color(Color::Green);
    let mut r = 4;
    let label = |ws: &mut Worksheet, r: u32, k: &str| put(ws, r, 0, &text(k), &boxed().set_bold());

    let tests = format!("{} / {}", a.tests.len(), a.mutants.len());
    for (k, v) in
        [("提交份數", count(a.subs.len())), ("原始測資 / 變異測資", text(tests)), ("比對配對數", count(a.pairs.len()))]
    {
        label(ws, r, k)?;
        put(ws, r, 1, &v, &value)?;
        r += 1;
    }
    let verdict_col = col_name(pair_col("verdict"));
    let last = a.pairs.len() + 1;
    for (verdict, color) in [(Verdict::High, RED), (Verdict::Review, AMBER), (Verdict::Normal, GREEN)] {
        label(ws, r, verdict.label())?;
        let expr = format!("=COUNTIF('{S_PAIRS}'!${verdict_col}$2:${verdict_col}${last},\"{}\")", verdict.label());
        let n = a.pairs.iter().filter(|p| p.verdict == verdict).count();
        formula(ws, r, 1, &expr, n, &linked.clone().set_background_color(Color::RGB(color)))?;
        r += 1;
    }
    let failed = a.subs.iter().filter(|s| !s.build_ok).count();
    let blocked: usize = a.runs.iter().map(|x| x.blocked.len()).sum();
    for (k, n) in [("編譯失敗", failed), ("沙箱攔截的危險 syscall 次數", blocked)] {
        label(ws, r, k)?;
        let f = if n > 0 && k != "編譯失敗" {
            value.clone().set_background_color(Color::RGB(RED))
        } else {
            value.clone()
        };
        put(ws, r, 1, &count(n), &f)?;
        r += 1;
    }
    label(ws, r, "有 error 級規則違規的學生數")?;
    let errored: BTreeSet<&str> = a
        .rule_results
        .iter()
        .filter(|x| x.status == "違規" && a.rules.iter().any(|y| y.id == x.rule_id && y.severity == "error"))
        .map(|x| x.sub.as_str())
        .collect();
    let end = RULE_FIRST_ROW as usize + a.subs.len();
    let expr = format!("=COUNTIF('{S_RULES}'!$C${}:$C${end},\">0\")", RULE_FIRST_ROW + 1);
    formula(ws, r, 1, &expr, errored.len(), &linked.clone().set_background_color(Color::RGB(RED)))?;
    r += 2;

    ws.merge_range(r, 0, r, 7, "綜合分數前 10 名配對（連動『配對明細』）", &section())?;
    r += 1;
    headers(ws, r, &["#", "提交 A", "提交 B", "靜態分數", "行為分數", "共同錯誤", "綜合分數", "判定"], 24.0)?;
    let top = r + 1;
    let link = boxed().set_font_color(Color::Green);
    let link_num = link.clone().set_num_format("0.00");
    for (i, p) in a.pairs.iter().take(10).enumerate() {
        r += 1;
        let source = |k: &str| format!("='{S_PAIRS}'!{}{}", col_name(pair_col(k)), i + 2);
        let cells: [(&str, String, &Format); 8] = [
            ("rank", (i + 1).to_string(), &link),
            ("a", clean(&p.a), &link),
            ("b", clean(&p.b), &link),
            ("static", p.static_score.to_string(), &link_num),
            ("dyn", p.dynamic_score.map(|d| d.to_string()).unwrap_or_default(), &link_num),
            // a reference to an empty cell evaluates to 0
            ("shared_wrong", p.shared_wrong.unwrap_or(0).to_string(), &link),
            ("overall", p.overall.to_string(), &link_num),
            ("verdict", p.verdict.label().to_string(), &link),
        ];
        for (c, (key, result, f)) in cells.iter().enumerate() {
            formula(ws, r, c as u16, &source(key), result, f)?;
        }
    }
    if !a.pairs.is_empty() {
        verdict_colors(ws, [top, 7, r, 7])?;
        score_scale(ws, [top, 6, r, 6])?;
    }
    r += 2;

    ws.merge_range(r, 0, r, 7, "如何閱讀", &section())?;
    let mut guide = vec![
        "靜態分數：去註解/字串後的 token n-gram、Winnowing、GST，加上 regex 特徵、AST、PDG 與 -O2 機器碼比對。抓『改名、改排版、搬區塊』。",
        "行為分數：在沙箱中用 strace 攔截 syscall、用 callgrind 記錄函式庫呼叫與指令數，並以變異測資比較崩潰/輸出型態。抓『大幅改寫原始碼但邏輯相同』。",
        "共同錯誤數 > 0：兩份程式在同一組測資給出一模一樣的錯誤答案，是很強的證據；但 int 溢位這類常見錯誤也可能巧合，需搭配靜態分數。",
        "判定規則（門檻在『設定』可改）：綜合 ≥ 高門檻，或 共同錯誤且靜態 ≥ 門檻 → 高度可疑；綜合 ≥ 中門檻、靜態 z ≥ 門檻、或 共同錯誤且靜態 ≥ 較低門檻 → 需人工複查。",
        "所有判定都只是篩選，請到『比對區段』看相符行號、到原始碼逐段確認後再做決定。",
        "『規則總覽』是作業規定檢查（例如禁止 arr[i]、必須用指標），與相似度無關；『沙箱攔截』列出連網、開子行程、刪檔等被擋下的行為。",
    ];
    if a.subs.iter().any(|s| s.sub.lang == Lang::Python) {
        guide.push("Python 提交不做 AST / PDG / lint / 機器碼分析；跨語言配對的分數僅供參考。");
    }
    for t in guide {
        r += 1;
        ws.merge_range(r, 0, r, 7, &format!("• {t}"), &base().set_text_wrap().set_align(FormatAlign::Top))?;
        ws.set_row_height(r, 44)?;
    }
    widths(ws, &[30.0, 14.0, 12.0, 10.0, 10.0, 9.0, 10.0, 12.0])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::Event;

    #[test]
    fn every_scored_metric_has_a_column_and_a_weight_cell() {
        let cfg = cfg_refs();
        for (k, _) in STATIC_W.iter().chain(DYN_W) {
            assert_ne!(metric(k).0, "?", "{k} has no label");
            pair_col(k);
            assert!(cfg.contains_key(k), "{k}");
        }
        assert_eq!(cfg[STATIC_W[0].0], "'設定'!$C$5");
    }

    #[test]
    fn weighted_formula_skips_non_numeric_cells() {
        let f = weighted_formula(&STATIC_W[..2], 2, &cfg_refs());
        assert_eq!(
            f,
            "=IF((IF(ISNUMBER(E2),'設定'!$C$5,0)+IF(ISNUMBER(F2),'設定'!$C$6,0))=0,\"\",\
(IF(ISNUMBER(E2),E2*'設定'!$C$5,0)+IF(ISNUMBER(F2),F2*'設定'!$C$6,0))/\
(IF(ISNUMBER(E2),'設定'!$C$5,0)+IF(ISNUMBER(F2),'設定'!$C$6,0)))"
        );
    }

    fn run_of(sub: &str, test: &str, blocked: Vec<Event>, file_writes: Vec<String>) -> RunRecord {
        RunRecord {
            sub: sub.into(),
            test: test.into(),
            mutant: false,
            status: "AC",
            exit_code: Some(0),
            signal: None,
            wall_ms: 0.0,
            raw_count: blocked.len(),
            core_count: blocked.len(),
            distinct: 1,
            stdout_hash: 0,
            top_tokens: String::new(),
            blocked,
            file_writes,
            stderr_tail: String::new(),
            cut_mode: "起始標記",
        }
    }

    fn call(name: &str, arg: usize) -> Event {
        Event { name: name.into(), args: format!("{arg:06}) = -1 EPERM (INJECTED)"), injected: true }
    }

    #[test]
    fn a_flood_of_distinct_arguments_becomes_one_summary_row_per_call() {
        // two tests: 20000 distinct kill(), the same ones again in the second, and one unlink()
        let kills = || (0..20_000).rev().map(|i| call("kill", i)).collect::<Vec<_>>();
        let mut second = kills();
        second.push(call("unlink", 1));
        let writes = (0..2000).map(|i| format!("f{i:04}")).collect();
        let runs = [run_of("a", "01", kills(), writes), run_of("a", "02", second, vec![])];
        let rows = blocked_rows(&runs, SANDBOX_MAX_ROWS);

        assert_eq!(rows.len(), 2 * (SANDBOX_VARIANTS + 1) + 1);
        let of = |name: &str| rows.iter().filter(|r| r.name == name).collect::<Vec<_>>();
        let kill = of("kill");
        // the first ones in sort order are listed, whatever order they came in
        assert_eq!((kill[0].args.as_str(), kill[0].count), ("000000) = -1 EPERM (INJECTED)", 2));
        assert!(kill[SANDBOX_VARIANTS - 1].args.starts_with("000049)"));
        let rest = kill[SANDBOX_VARIANTS];
        assert_eq!(rest.args, "（另有 19950 種參數、共 39900 次未列出）");
        assert_eq!((rest.count, rest.tests.as_str()), (39_900, "01, 02"));
        assert_eq!(kill.iter().map(|r| r.count).sum::<usize>(), 40_000);
        assert_eq!(of("openat (寫入)").iter().map(|r| r.count).sum::<usize>(), 2000);
        // another syscall keeps its own rows
        assert_eq!(of("unlink").len(), 1);
    }

    #[test]
    fn the_sandbox_sheet_stops_before_the_row_limit() {
        let runs: Vec<RunRecord> = (0..30)
            .map(|s| run_of(&format!("s{s:02}"), "1", vec![call("kill", s), call("socket", s)], vec![]))
            .collect();
        assert_eq!(blocked_rows(&runs, 60).len(), 60);
        let rows = blocked_rows(&runs, 10);
        assert_eq!(rows.len(), 10);
        assert_eq!((rows[8].sub, rows[9].sub), ("s04", ""));
        assert_eq!(rows[9].args, "（超過列數上限，另有 51 列未列出）");
    }

    #[test]
    fn cell_text_and_time() {
        assert_eq!(clean("a\u{0}\u{1b}b\n\tc"), "a\u{fffd}\u{fffd}b\n\tc");
        assert_eq!(clean(&"x".repeat(40_000)).len(), 8000);
        assert_eq!(utc_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc_time(951_827_696), "2000-02-29 12:34 UTC");
        assert_eq!(utc_time(1_798_761_599), "2026-12-31 23:59 UTC");
    }
}
