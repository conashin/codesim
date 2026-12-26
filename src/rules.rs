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
use crate::lang::Lang;
use crate::lint::Diag;
use crate::static_sim::clean_source;
use crate::trace::{abstract_event, Event};
use crate::util::truncate;
use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;
use std::path::Path;

pub const DEFAULT_RULES: &str = include_str!("../rules.default.json");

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
    pub pattern: Option<String>,
    #[serde(default = "d_clean")]
    pub on: String,
    pub token_regex: Option<String>,
    pub args_regex: Option<String>,
    #[serde(default = "d_langs")]
    pub langs: Vec<String>,
    #[serde(default = "d_true")]
    pub enabled: bool,
}

#[derive(Deserialize)]
struct RuleFile {
    #[serde(default)]
    rules: Vec<Rule>,
    #[serde(default)]
    feature_regex: std::collections::BTreeMap<String, String>,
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
    let f: RuleFile = serde_json::from_str(&text).context("規則 JSON 格式錯誤")?;
    for r in &f.rules {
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
    }
    Ok((f.rules.into_iter().filter(|r| r.enabled).collect(), f.feature_regex.into_iter().collect()))
}

/// `ARRAY_SUBSCRIPT_EXPR` (Python-binding style) and `ArraySubscriptExpr` (clang style) both work.
fn norm_kind(k: &str) -> String {
    k.chars().filter(|c| *c != '_').collect::<String>().to_lowercase()
}

fn judge(sub: &str, rule: &Rule, hits: Vec<Hit>, mut note: String) -> RuleResult {
    let bad = if rule.action == "forbid" { !hits.is_empty() } else { hits.len() < rule.min };
    if bad && rule.action == "require" {
        if !note.is_empty() {
            note.push('；');
        }
        note.push_str(&format!("需要至少 {} 處，只找到 {} 處", rule.min, hits.len()));
    }
    RuleResult {
        sub: sub.into(),
        rule_id: rule.id.clone(),
        status: if bad { "違規" } else { "通過" }.into(),
        count: hits.len(),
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

fn line_text(src_of: &dyn Fn(&str) -> Option<String>, file: &str, line: u32) -> String {
    src_of(file)
        .and_then(|s| s.lines().nth(line.saturating_sub(1) as usize).map(|l| truncate(l.trim(), 160)))
        .unwrap_or_default()
}

fn ast_hits(rule: &Rule, tree: &Tree) -> Result<Vec<Hit>> {
    let cache = std::cell::RefCell::new(std::collections::HashMap::<String, Option<String>>::new());
    let src_of =
        |f: &str| cache.borrow_mut().entry(f.to_string()).or_insert_with(|| std::fs::read_to_string(f).ok()).clone();
    let mut hits = Vec::new();
    let want = norm_kind(&rule.kind);
    if want == "recursion" {
        for f in tree.functions() {
            let usr = &tree.nodes[f].usr;
            let mut sub = Vec::new();
            tree.subtree(f, &mut sub);
            if let Some(&c) = sub
                .iter()
                .find(|&&c| tree.nodes[c].kind == "CallExpr" && !usr.is_empty() && &tree.nodes[c].ref_usr == usr)
            {
                let n = &tree.nodes[c];
                hits.push(Hit {
                    loc: format!("{}:{}", n.line, n.col),
                    text: format!("{}() 呼叫自己", tree.nodes[f].spelling),
                });
            }
        }
        return Ok(hits);
    }
    let sp_re = rule.spelling_regex.as_deref().map(|p| re(p, &rule.id)).transpose()?;
    let mut seen = std::collections::HashSet::new();
    for n in &tree.nodes {
        if norm_kind(&n.kind) != want {
            continue;
        }
        if rule.spelling.as_ref().is_some_and(|s| s != &n.spelling) {
            continue;
        }
        if sp_re.as_ref().is_some_and(|r| !r.is_match(&n.spelling)) {
            continue;
        }
        if rule.operator.as_ref().is_some_and(|o| o != &n.op) {
            continue;
        }
        if seen.insert((n.file.clone(), n.line, n.col)) {
            hits.push(Hit { loc: format!("{}:{}", n.line, n.col), text: line_text(&src_of, &n.file, n.line) });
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
                    // only a forbidden construct that was actually seen still stands
                    if inp.ast_unverified.is_some() && !(result.status == "違規" && rule.action == "forbid") {
                        result.status = "無法分析".into();
                    }
                    out.push(result);
                }
            },
            "regex" => {
                let pat = re(&format!("(?m){}", rule.pattern.as_deref().unwrap_or("$^")), &rule.id)?;
                let mut hits = Vec::new();
                for p in inp.files {
                    let src = String::from_utf8_lossy(&std::fs::read(p).unwrap_or_default()).into_owned();
                    let text = if rule.on == "raw" { src.clone() } else { clean_source(&src, inp.lang).0 };
                    let raw: Vec<&str> = src.lines().collect();
                    for m in pat.find_iter(&text) {
                        let ln = text[..m.start()].matches('\n').count() + 1;
                        hits.push(Hit {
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
                    let hits = diags
                        .iter()
                        .filter(|d| pat.is_match(&d.check))
                        .map(|d| Hit {
                            loc: format!("{}:{}", d.line, d.col),
                            text: format!("[{}] {}", d.check, truncate(&d.message, 130)),
                        })
                        .collect();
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
        let mut hits = Vec::new();
        for (test, events) in traces {
            for ev in events {
                if tre.as_ref().is_some_and(|r| !r.is_match(&abstract_event(ev)))
                    || are.as_ref().is_some_and(|r| !r.is_match(&ev.args))
                {
                    continue;
                }
                hits.push(Hit {
                    loc: format!("測資 {test}"),
                    text: format!("{}({}", ev.name, truncate(&ev.args, 120)),
                });
            }
        }
        out.push(judge(sub, rule, hits, String::new()));
    }
    Ok(out)
}
