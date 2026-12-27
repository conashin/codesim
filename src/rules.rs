//! Assignment-rule checker (see rules.default.json).
//!
//!  ast      precise checks on the clang AST, e.g. forbid `ArraySubscriptExpr` (arr[i], i[arr], subscripts
//!           hidden in macros) while ignoring `int a[10]`, `new int[n]`, `delete[] p`, lambda captures.
//!           Special kind `RECURSION` detects functions that call themselves.
//!  regex    pattern on the comment/string-stripped code ("clean") or on the raw file ("raw")
//!  syscall  pattern on the run-time syscall trace collected in the sandbox
//!  lint     pattern on the id of a compiler / clang-tidy / cppcheck diagnostic
//!
//! `action` is `forbid` (any hit is a violation) or `require` (fewer than `min` hits is a violation).
use crate::ast::Tree;
use crate::clang_kinds::CURSOR_KINDS;
use crate::lang::Lang;
use crate::lint::Diag;
use crate::static_sim::clean_source;
use crate::trace::{abstract_event, Event};
use crate::util::truncate;
use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

pub const DEFAULT_RULES: &str = include_str!("../rules.default.json");
/// Hits kept for each rule; `count` stays exact.
const MAX_HITS: usize = 1000;

fn d_forbid() -> String {
    "forbid".into()
}
fn d_error() -> String {
    "error".into()
}
fn d_one() -> usize {
    1
}
fn d_clean() -> String {
    "clean".into()
}
fn d_langs() -> Vec<String> {
    vec!["cpp".into(), "c".into()]
}
fn d_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
pub struct Rule {
    pub id: String,
    pub desc: String,
    #[serde(rename = "type")]
    pub kind_of: String,
    #[serde(default = "d_forbid")]
    pub action: String,
    #[serde(default = "d_error")]
    pub severity: String,
    #[serde(default = "d_one")]
    pub min: usize,
    #[serde(default)]
    pub kind: String,
    pub spelling: Option<String>,
    pub spelling_regex: Option<String>,
    pub operator: Option<String>,
    /// ast `CallExpr`: a call that can only reach functions the submission defines is not a hit
    #[serde(default)]
    pub ignore_own: bool,
    pub pattern: Option<String>,
    #[serde(default = "d_clean")]
    pub on: String,
    pub token_regex: Option<String>,
    pub args_regex: Option<String>,
    #[serde(default = "d_langs")]
    pub langs: Vec<String>,
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// everything else; only `_` comment keys are allowed there
    #[serde(flatten)]
    unknown: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct RuleFile {
    #[serde(default)]
    rules: Vec<Rule>,
    #[serde(default)]
    feature_regex: BTreeMap<String, String>,
    #[serde(flatten)]
    unknown: BTreeMap<String, serde_json::Value>,
}

#[derive(Clone, Debug)]
pub struct Hit {
    pub loc: String,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct RuleResult {
    pub sub: String,
    pub rule_id: String,
    /// 違規 | 通過 | 不適用 | 無法分析
    pub status: String,
    pub count: usize,
    pub hits: Vec<Hit>,
    pub note: String,
}

fn re(pat: &str, rule: &str) -> Result<Regex> {
    Regex::new(pat).with_context(|| format!("規則 {rule}: 無效的 regex {pat}"))
}

/// (enabled rules, `feature_regex` overrides as (name, pattern))
pub type RuleSet = (Vec<Rule>, Vec<(String, String)>);

pub fn load_rules(path: Option<&Path>) -> Result<RuleSet> {
    let text = match path {
        Some(p) => std::fs::read_to_string(p).with_context(|| format!("讀不到規則檔 {}", p.display()))?,
        None => DEFAULT_RULES.to_string(),
    };
    parse_rules(&text)
}

fn parse_rules(text: &str) -> Result<RuleSet> {
    let f: RuleFile = serde_json::from_str(text).context("規則 JSON 格式錯誤")?;
    check_unknown("規則檔最外層", &f.unknown)?;
    let mut ids = HashSet::new();
    for r in &f.rules {
        check_unknown(&format!("規則 {}", r.id), &r.unknown)?;
        anyhow::ensure!(ids.insert(r.id.as_str()), "規則 {}: id 重複", r.id);
        for p in [&r.spelling_regex, &r.pattern, &r.token_regex, &r.args_regex].into_iter().flatten() {
            re(p, &r.id)?;
        }
        anyhow::ensure!(
            matches!(r.kind_of.as_str(), "ast" | "regex" | "syscall" | "lint"),
            "規則 {}: 未知的 type {}",
            r.id,
            r.kind_of
        );
        anyhow::ensure!(matches!(r.action.as_str(), "forbid" | "require"), "規則 {}: 未知的 action {}", r.id, r.action);
        match r.kind_of.as_str() {
            "ast" => check_kind(r)?,
            "regex" => anyhow::ensure!(r.pattern.is_some(), "規則 {}: regex 規則缺少 pattern", r.id),
            _ => {}
        }
    }
    Ok((f.rules.into_iter().filter(|r| r.enabled).collect(), f.feature_regex.into_iter().collect()))
}

/// A misspelt field would otherwise be dropped and silently widen or disable the rule.
fn check_unknown(at: &str, fields: &BTreeMap<String, serde_json::Value>) -> Result<()> {
    let bad: Vec<&str> = fields.keys().map(String::as_str).filter(|k| !k.starts_with('_')).collect();
    anyhow::ensure!(bad.is_empty(), "{at}: 未知的欄位 {}（註解欄位請以底線 _ 開頭）", bad.join("、"));
    Ok(())
}

/// `ARRAY_SUBSCRIPT_EXPR` (Python-binding style) and `ArraySubscriptExpr` (clang style) both work.
fn norm_kind(k: &str) -> String {
    k.chars().filter(|c| *c != '_').collect::<String>().to_lowercase()
}

/// An `ast` rule whose kind matches no cursor would pass (`forbid`) or fail (`require`) everyone.
fn check_kind(r: &Rule) -> Result<()> {
    anyhow::ensure!(!r.kind.is_empty(), "規則 {}: ast 規則缺少 kind", r.id);
    let want = norm_kind(&r.kind);
    if want == "recursion" || CURSOR_KINDS.iter().any(|k| norm_kind(k) == want) {
        return Ok(());
    }
    // Python-binding names that differ from the clang spelling by more than case and underscores
    let hint = match want.as_str() {
        "compoundassignmentoperator" => "CompoundAssignOperator",
        "constructor" => "CXXConstructor",
        "destructor" => "CXXDestructor",
        "conversionfunction" => "CXXConversion",
        "templatenontypeparameter" => "NonTypeTemplateParameter",
        "cxxaccessspecdecl" => "CXXAccessSpecifier",
        "cxxunaryexpr" => "UnaryExpr",
        "asmstmt" => "GCCAsmStmt",
        _ => "",
    };
    let hint = if hint.is_empty() { String::new() } else { format!("，clang 的名稱是 {hint}") };
    anyhow::bail!("規則 {}: 未知的 kind {}{hint}", r.id, r.kind)
}

/// The hits of one rule: the first `MAX_HITS` with their text, and how many there are in all. A
/// submission chooses how many there are.
#[derive(Default)]
struct Hits {
    kept: Vec<Hit>,
    count: usize,
}

impl Hits {
    fn add(&mut self, hit: impl FnOnce() -> Hit) {
        self.count += 1;
        if self.kept.len() < MAX_HITS {
            self.kept.push(hit());
        }
    }
}

fn judge(sub: &str, rule: &Rule, hits: Hits, mut note: String) -> RuleResult {
    let Hits { kept: hits, count } = hits;
    let bad = if rule.action == "forbid" { count > 0 } else { count < rule.min };
    if bad && rule.action == "require" {
        if !note.is_empty() {
            note.push('；');
        }
        note.push_str(&format!("需要至少 {} 處，只找到 {count} 處", rule.min));
    }
    RuleResult {
        sub: sub.into(),
        rule_id: rule.id.clone(),
        status: if bad { "違規" } else { "通過" }.into(),
        count,
        hits,
        note,
    }
}

fn skip(sub: &str, rule: &Rule, status: &str, note: &str) -> RuleResult {
    RuleResult {
        sub: sub.into(),
        rule_id: rule.id.clone(),
        status: status.into(),
        count: 0,
        hits: vec![],
        note: note.into(),
    }
}

/// Source files by line, each read once.
#[derive(Default)]
struct Sources(HashMap<String, Vec<String>>);

impl Sources {
    fn line_text(&mut self, file: &str, line: u32) -> String {
        let lines = self.0.entry(file.to_string()).or_insert_with(|| {
            std::fs::read_to_string(file).map(|s| s.lines().map(str::to_string).collect()).unwrap_or_default()
        });
        lines.get(line.saturating_sub(1) as usize).map(|l| truncate(l.trim(), 160)).unwrap_or_default()
    }
}

fn ast_hits(rule: &Rule, tree: &Tree) -> Result<Hits> {
    let mut sources = Sources::default();
    let mut hits = Hits::default();
    let want = norm_kind(&rule.kind);
    let sp_re = rule.spelling_regex.as_deref().map(|p| re(p, &rule.id)).transpose()?;
    let named = |name: &str| {
        rule.spelling.as_ref().is_none_or(|s| s == name) && sp_re.as_ref().is_none_or(|r| r.is_match(name))
    };
    if want == "recursion" {
        // `spelling` / `spelling_regex` pick the functions by name
        for f in tree.functions().into_iter().filter(|&f| named(&tree.nodes[f].spelling)) {
            let usr = &tree.nodes[f].usr;
            let mut sub = Vec::new();
            tree.subtree(f, &mut sub);
            if let Some(&c) = sub
                .iter()
                .find(|&&c| tree.nodes[c].kind == "CallExpr" && !usr.is_empty() && &tree.nodes[c].ref_usr == usr)
            {
                let n = &tree.nodes[c];
                hits.add(|| Hit {
                    loc: format!("{}:{}", n.line, n.col),
                    text: format!("{}() 呼叫自己", tree.nodes[f].spelling),
                });
            }
        }
        return Ok(hits);
    }
    let mut seen = std::collections::HashSet::new();
    let own = tree.emitted_func_usrs();
    for n in &tree.nodes {
        if norm_kind(&n.kind) != want {
            continue;
        }
        let name = if n.spelling.is_empty() { &n.callee } else { &n.spelling };
        if !named(name) {
            continue;
        }
        if rule.operator.as_ref().is_some_and(|o| o != &n.op) {
            continue;
        }
        let is_own = |usrs: &Vec<String>| usrs.iter().any(|u| own.contains(u.as_str()));
        if rule.ignore_own && !n.targets.is_empty() && n.targets.iter().all(is_own) {
            continue;
        }
        if seen.insert((n.file.clone(), n.line, n.col)) {
            hits.add(|| Hit { loc: format!("{}:{}", n.line, n.col), text: sources.line_text(&n.file, n.line) });
        }
    }
    Ok(hits)
}

pub struct StaticInput<'a> {
    pub sub: &'a str,
    pub lang: Lang,
    pub files: &'a [std::path::PathBuf],
    /// None = libclang unavailable or not a C/C++ submission
    pub tree: Option<&'a Tree>,
    pub ast_unavailable: &'a str,
    /// why the tree may miss code that g++ compiles; such a tree cannot clear a rule
    pub ast_unverified: Option<&'a str>,
    pub diags: Option<&'a [Diag]>,
}

pub fn check_static(inp: &StaticInput, rules: &[Rule]) -> Result<Vec<RuleResult>> {
    let mut out = Vec::new();
    for rule in rules.iter().filter(|r| r.kind_of != "syscall") {
        if !rule.langs.iter().any(|l| l == inp.lang.name()) {
            out.push(skip(inp.sub, rule, "不適用", &format!("規則不適用於 {}", inp.lang.name())));
            continue;
        }
        match rule.kind_of.as_str() {
            "ast" => match inp.tree {
                None => out.push(skip(inp.sub, rule, "無法分析", inp.ast_unavailable)),
                Some(tree) => {
                    let mut note = if tree.errors.is_empty() {
                        String::new()
                    } else {
                        format!("AST 解析錯誤: {}", truncate(&tree.errors[..tree.errors.len().min(2)].join("; "), 200))
                    };
                    if let Some(why) = inp.ast_unverified {
                        if !note.is_empty() {
                            note.push('；');
                        }
                        note.push_str(why);
                    }
                    let mut result = judge(inp.sub, rule, ast_hits(rule, tree)?, note);
                    // such a tree never clears a rule, and never lifts a violation either: a forbidden
                    // construct was seen, and a required one that was not seen stays missing, or one
                    // line that libclang cannot read would lift it. The teacher is asked to look
                    if inp.ast_unverified.is_some() {
                        if result.status != "違規" {
                            result.status = "無法分析".into();
                        } else if rule.action == "require" {
                            result.note.push_str("；沒讀到的部分可能含有要求的寫法，請人工確認");
                        }
                    }
                    out.push(result);
                }
            },
            "regex" => {
                // load_rules guarantees a pattern
                let pat = re(&format!("(?m){}", rule.pattern.as_deref().unwrap_or_default()), &rule.id)?;
                let mut hits = Hits::default();
                for p in inp.files {
                    let src = String::from_utf8_lossy(&std::fs::read(p).unwrap_or_default()).into_owned();
                    let text = if rule.on == "raw" { src.clone() } else { clean_source(&src, inp.lang).0 };
                    let raw: Vec<&str> = src.lines().collect();
                    // matches come in order, so lines are counted once, from the previous one on
                    let (mut ln, mut counted) = (1, 0);
                    for m in pat.find_iter(&text) {
                        ln += text[counted..m.start()].matches('\n').count();
                        counted = m.start();
                        hits.add(|| Hit {
                            loc: ln.to_string(),
                            text: truncate(raw.get(ln - 1).map_or(m.as_str(), |l| l.trim()), 160),
                        });
                    }
                }
                out.push(judge(inp.sub, rule, hits, String::new()));
            }
            "lint" => match inp.diags {
                None => out.push(skip(inp.sub, rule, "無法分析", "未執行 lint")),
                Some(diags) => {
                    let pat = re(rule.pattern.as_deref().unwrap_or("$^"), &rule.id)?;
                    let mut hits = Hits::default();
                    for d in diags.iter().filter(|d| pat.is_match(&d.check)) {
                        hits.add(|| Hit {
                            loc: format!("{}:{}", d.line, d.col),
                            text: format!("[{}] {}", d.check, truncate(&d.message, 130)),
                        });
                    }
                    out.push(judge(inp.sub, rule, hits, String::new()));
                }
            },
            _ => {}
        }
    }
    Ok(out)
}

/// `traces`: (test name, events) pairs; `None` when the submission did not build.
pub fn check_syscalls(sub: &str, traces: Option<&[(String, Vec<Event>)]>, rules: &[Rule]) -> Result<Vec<RuleResult>> {
    let mut out = Vec::new();
    for rule in rules.iter().filter(|r| r.kind_of == "syscall") {
        let Some(traces) = traces else {
            out.push(skip(sub, rule, "無法分析", "編譯失敗或未執行沙箱，無執行紀錄"));
            continue;
        };
        let tre = rule.token_regex.as_deref().map(|p| re(p, &rule.id)).transpose()?;
        let are = rule.args_regex.as_deref().map(|p| re(p, &rule.id)).transpose()?;
        let mut hits = Hits::default();
        for (test, events) in traces {
            for ev in events {
                if tre.as_ref().is_some_and(|r| !r.is_match(&abstract_event(ev)))
                    || are.as_ref().is_some_and(|r| !r.is_match(&ev.args))
                {
                    continue;
                }
                hits.add(|| Hit {
                    loc: format!("測資 {test}"),
                    text: format!("{}({}", ev.name, truncate(&ev.args, 120)),
                });
            }
        }
        out.push(judge(sub, rule, hits, String::new()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::snippet;

    /// lines reported by the default rule R03; None = libclang is missing
    fn r03(src: &str) -> Option<Vec<u32>> {
        let mut rules = load_rules(None).unwrap().0;
        rules.retain(|r| r.id == "R03");
        let mut out = None;
        snippet(src, |tree, file| {
            let files = [file.to_path_buf()];
            let input = StaticInput {
                sub: "t",
                lang: Lang::Cpp,
                files: &files,
                tree: Some(tree),
                ast_unavailable: "",
                ast_unverified: None,
                diags: None,
            };
            let result = check_static(&input, &rules).unwrap().remove(0);
            out = Some(result.hits.iter().map(|h| h.loc.split(':').next().unwrap().parse().unwrap()).collect());
        });
        out
    }

    #[test]
    fn r03_catches_calls_with_dependent_arguments() {
        let src = "#include <algorithm>
#include <cstdlib>
template <class T> void a(T *p, int n) { std::sort(p, p + n); }
template <class T> void b(T *p, int n) { std::stable_sort(p, p + n); }
template <class T> void c(T *p, int n) { (std::sort)(p, p + n); }
template <class T> void d(T *p, int n) { qsort(p, n, sizeof(T), 0); }
template <class T> void e(T p, T q) { sort(p, q); }
using namespace std;
template <class T> void f(T *p, int n) { sort(p, p + n); }
template <class T> void g(T v) { sort<typename T::iterator>(v.begin(), v.end()); }";
        let Some(hits) = r03(src) else { return };
        assert_eq!(hits, [3, 4, 5, 6, 7, 9, 10]);
    }

    #[test]
    fn r03_accepts_functions_the_submission_defines() {
        let src = "void qsort(int *, int);
void sort(int *p, int n) { qsort(p, n); }
void qsort(int *, int) {}
namespace me {
template <class T> void stable_sort(T *p, int n) { if (n > 1) stable_sort(p + 1, n - 1); }
}
struct S {
    void sort() {}
    void run() { sort(); this->sort(); }
    friend void sort(S &) {}
};
template <class T> struct Q {
    template <class U> void sort(U) {}
    void qsort() {}
    void run() { sort(1); qsort(); }
};
template <class T> void dependent(T *p) { sort(p, 1); me::stable_sort(p, 1); }
int main() {
    int a[2] = {2, 1};
    sort(a, 2);
    me::stable_sort(a, 2);
    me::stable_sort<int>(a, 2);
    S s;
    s.run();
    s.sort();
    sort(s);
    Q<int> q;
    q.sort(2);
    q.qsort();
    q.run();
    dependent(a);
}";
        let Some(hits) = r03(src) else { return };
        assert!(hits.is_empty(), "{hits:?}");
    }

    #[test]
    fn r03_is_not_fooled_by_a_declaration_without_body() {
        let src = "#include <algorithm>
#include <list>
extern \"C\" void qsort(void *, unsigned long, unsigned long, int (*)(const void *, const void *));
void sort(int *, int) {}
template <class T> void both(T *p, int n) { using std::sort; sort(p, p + n); }
void use(int *p) {
    qsort(p, 1, sizeof(int), 0);
    std::sort(p, p + 1);
    std::list<int> l;
    l.sort();
}";
        let Some(hits) = r03(src) else { return };
        assert_eq!(hits, [5, 7, 8, 10]);
    }

    #[test]
    fn r03_is_not_fooled_by_an_inline_only_definition() {
        let src = "extern \"C\" __attribute__((gnu_inline)) inline void qsort(int *, int) {}
void use(int *p) {
    qsort(p, 1);
}
namespace me {
inline void sort(int *, int) {}
}
static inline void stable_sort(int *, int) {}
void mine(int *p) {
    me::sort(p, 1);
    stable_sort(p, 1);
}";
        let Some(hits) = r03(src) else { return };
        assert_eq!(hits, [3]);
    }

    #[test]
    fn recursion_rules_filter_by_function_name() {
        let src = "int fact(int n) { return n < 2 ? 1 : n * fact(n - 1); }
int walk(int n) { return n ? walk(n - 1) : 0; }
int main() { return fact(3) + walk(2); }";
        let cases = [("", "1,2 通過"), (r#","spelling":"fact""#, "1 通過"), (r#","spelling_regex":"^wa""#, "2 通過")];
        let cases =
            cases.into_iter().chain([(r#","spelling":"main""#, " 違規"), (r#","spelling_regex":"^$""#, " 違規")]);
        snippet(src, |tree, file| {
            for (filter, want) in cases {
                let rule = format!(r#""type":"ast","kind":"RECURSION","action":"require"{filter}"#);
                let files = [file.to_path_buf()];
                let input = StaticInput {
                    sub: "t",
                    lang: Lang::Cpp,
                    files: &files,
                    tree: Some(tree),
                    ast_unavailable: "",
                    ast_unverified: None,
                    diags: None,
                };
                let result = check_static(&input, &one(&rule).unwrap().0).unwrap().remove(0);
                let lines: Vec<&str> = result.hits.iter().map(|h| h.loc.split(':').next().unwrap()).collect();
                assert_eq!(format!("{} {}", lines.join(","), result.status), want, "{filter}");
            }
        });
    }

    fn one(extra: &str) -> Result<RuleSet> {
        parse_rules(&format!(r#"{{"rules":[{{"id":"T1","desc":"d",{extra}}}]}}"#))
    }

    fn err(r: Result<RuleSet>) -> String {
        format!("{:#}", r.expect_err("應該載入失敗"))
    }

    #[test]
    fn default_rules_load() {
        assert!(!load_rules(None).unwrap().0.is_empty());
    }

    #[test]
    fn underscore_fields_are_comments() {
        let text = r#"{"_說明":"x","rules":[{"id":"T1","desc":"d","type":"ast","kind":"GotoStmt","_備註":[1]}]}"#;
        assert_eq!(parse_rules(text).unwrap().0.len(), 1);
    }

    #[test]
    fn unknown_rule_field() {
        let e = err(one(r#""type":"ast","kind":"CallExpr","spelling_regx":"^sort$""#));
        assert!(e.contains("規則 T1: 未知的欄位 spelling_regx"), "{e}");
        assert!(err(one(r#""type":"ast","kind":"GotoStmt","enable":false"#)).contains("enable"));
    }

    #[test]
    fn unknown_top_level_field() {
        let e = err(parse_rules(r#"{"rule":[]}"#));
        assert!(e.contains("最外層: 未知的欄位 rule"), "{e}");
    }

    #[test]
    fn kind_must_exist() {
        for k in ["ARRAY_SUBSCRIPT_EXPR", "ArraySubscriptExpr", "CompoundAssignOperator", "CXX_FOR_RANGE_STMT"] {
            one(&format!(r#""type":"ast","kind":"{k}""#)).unwrap();
        }
        one(r#""type":"ast","kind":"RECURSION""#).unwrap();
        assert!(err(one(r#""type":"ast","kind":"GotoStatement""#)).contains("未知的 kind GotoStatement"));
        let e = err(one(r#""type":"ast","kind":"COMPOUND_ASSIGNMENT_OPERATOR""#));
        assert!(e.contains("clang 的名稱是 CompoundAssignOperator"), "{e}");
        assert!(err(one(r#""type":"ast""#)).contains("缺少 kind"));
        // disabled rules are checked too, so enabling one later cannot surprise
        assert!(err(one(r#""type":"ast","kind":"Nope","enabled":false"#)).contains("未知的 kind"));
    }

    #[test]
    fn duplicate_id() {
        let r = r#"{"id":"T1","desc":"d","type":"ast","kind":"GotoStmt"}"#;
        assert!(err(parse_rules(&format!(r#"{{"rules":[{r},{r}]}}"#))).contains("規則 T1: id 重複"));
    }

    #[test]
    fn regex_needs_pattern() {
        assert!(err(one(r#""type":"regex""#)).contains("缺少 pattern"));
        one(r#""type":"regex","pattern":"goto""#).unwrap();
    }

    /// Check one rule on a file of `lines`, with an `ArraySubscriptExpr` on each line of the tree.
    fn many_hits(rule: &str, name: &str, line: &str, lines: usize) -> RuleResult {
        // not under /tmp: see tests/sandbox.rs
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/tmp");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(format!("{name}-{}.cpp", std::process::id()));
        std::fs::write(&file, format!("{line}\n").repeat(lines)).unwrap();
        let tree = Tree {
            nodes: (1..=lines)
                .map(|n| crate::ast::Node {
                    kind: "ArraySubscriptExpr".into(),
                    file: file.display().to_string(),
                    line: n as u32,
                    col: 1,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let rules = one(rule).unwrap().0;
        let files = [file.clone()];
        let result = crate::util::within(60, move || {
            let input = StaticInput {
                sub: "t",
                lang: Lang::Cpp,
                files: &files,
                tree: Some(&tree),
                ast_unavailable: "",
                ast_unverified: None,
                diags: None,
            };
            check_static(&input, &rules).unwrap().remove(0)
        });
        std::fs::remove_file(&file).unwrap();
        result
    }

    #[test]
    fn many_ast_hits_stay_fast_and_counted() {
        let r = many_hits(r#""type":"ast","kind":"ArraySubscriptExpr""#, "ast-hits", "p[1];", 200_000);
        assert_eq!((r.status.as_str(), r.count, r.hits.len()), ("違規", 200_000, MAX_HITS));
        assert_eq!((r.hits[999].loc.as_str(), r.hits[999].text.as_str()), ("1000:1", "p[1];"));
    }

    #[test]
    fn many_regex_hits_stay_fast_and_counted() {
        let r = many_hits(r#""type":"regex","pattern":"goto""#, "regex-hits", "  goto l;", 200_000);
        assert_eq!((r.status.as_str(), r.count, r.hits.len()), ("違規", 200_000, MAX_HITS));
        assert_eq!((r.hits[999].loc.as_str(), r.hits[999].text.as_str()), ("1000", "goto l;"));
        // `require` counts every hit, not only the ones kept
        let rule = r#""type":"regex","pattern":"goto","action":"require","min":1500"#;
        assert_eq!(many_hits(rule, "regex-min", "goto l;", 2000).status, "通過");
    }
}
