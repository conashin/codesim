//! Pipeline: discover -> static profiles -> sandbox build -> lint -> AST / PDG -> (run / trace /
//! profile) -> rules -> pairwise similarity and verdicts.
use crate::ast::{self, AstFeatures, Tree};
use crate::astworker;
use crate::binsim::{opcode_grams, parse_objdump, OBJDUMP};
use crate::directives::PASTERS;
use crate::lang::{discover, discover_base, discover_tests, normalize_output, Lang, Submission, TestCase};
use crate::lint::{self, Diag, LintTools};
use crate::pdg::{self, PdgFeatures};
use crate::preprocess;
use crate::profile::parse_callgrind;
use crate::rules::{check_static, check_syscalls, load_rules, Rule, RuleResult, StaticInput};
use crate::sandbox::{Build, Limits, Sandbox, SandboxInfo};
use crate::static_sim::{
    build_common_code_profile, build_profile, cohort_idf, default_features, static_similarity, Region, StaticProfile,
};
use crate::trace::{self, BehaviourProfile, Event};
use crate::util::{count_map, fnv, jaccard, subtract, weighted_jaccard};
use anyhow::{bail, ensure, Context, Result};
use rayon::prelude::*;
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Default weights (to be mirrored in the Excel '設定' sheet). Not validated on labelled data.
pub const STATIC_W: &[(&str, f64)] = &[
    ("text", 0.05),
    ("token_ngram", 0.10),
    ("winnow", 0.15),
    ("gst", 0.20),
    ("feature", 0.05),
    ("asm", 0.15),
    ("ast_path", 0.10),
    ("ast_subtree", 0.05),
    ("pdg", 0.15),
];
pub const DYN_W: &[(&str, f64)] = &[
    ("sys_ngram", 0.15),
    ("sys_hist", 0.10),
    ("sys_seq", 0.15),
    ("io_equiv", 0.10),
    ("quirk", 0.20),
    ("api", 0.15),
    ("ir", 0.15),
];
pub const W_STATIC: f64 = 0.65;
pub const W_DYNAMIC: f64 = 0.35;
pub const T_HIGH: f64 = 0.80;
pub const T_MID: f64 = 0.60;
pub const T_SW_HIGH: f64 = 0.50;
pub const T_SW_REVIEW: f64 = 0.30;
pub const T_Z: f64 = 2.0;

pub struct Options {
    pub submissions: PathBuf,
    pub tests: Option<PathBuf>,
    pub rules: Option<PathBuf>,
    /// code given to everyone, left out of the comparison
    pub base: Option<PathBuf>,
    pub limits: Limits,
    pub jobs: usize,
    /// how many untrusted programs may run at the same time
    pub run_jobs: usize,
    pub mutate: usize,
    pub valgrind: bool,
    pub lint: bool,
    pub static_only: bool,
    pub allow_threads: bool,
    pub allow_unprivileged: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    High,
    Review,
    Normal,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::High => "高度可疑",
            Verdict::Review => "需人工複查",
            Verdict::Normal => "正常",
        }
    }
}

pub struct RunRecord {
    pub sub: String,
    pub test: String,
    /// true for generated input mutations
    pub mutant: bool,
    pub status: &'static str,
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
    pub wall_ms: f64,
    pub raw_count: usize,
    pub core_count: usize,
    pub distinct: usize,
    pub stdout_hash: u64,
    pub top_tokens: String,
    pub blocked: Vec<Event>,
    pub file_writes: Vec<String>,
    pub stderr_tail: String,
    pub cut_mode: &'static str,
}

pub struct SubResult {
    pub sub: Submission,
    pub build_ok: bool,
    pub build_log: String,
    pub profile: StaticProfile,
    /// None for Python, without libclang, or when no function definition could be parsed
    pub ast: Option<AstFeatures>,
    pub ast_errors: Vec<String>,
    pub pdg: Option<PdgFeatures>,
    /// after the common code is taken out, see `OWN_PATHS`
    pub own_compiled: bool,
    /// with common code only: the tree may not show what g++ compiles
    pub doubtful: bool,
    /// `ast` and `pdg` come from a tree that libclang could not complete
    pub partial: bool,
    /// why a metric of this submission is missing; repeated on every pair it is part of
    pub notes: Vec<String>,
    /// None when lint did not run for this submission
    pub diags: Option<Vec<Diag>>,
    pub opcode_count: Option<usize>,
    /// opcode 5-grams of the -O2 build
    pub opcode_grams: Option<HashSet<u64>>,
    pub behaviour: BehaviourProfile,
}

/// A submission with next to no source of its own has at least this much compiled code of its own only
/// if something it does was not seen, or if the compiler made much of little: this many paths in its
/// tree, or without a tree this many distinct runs of opcodes. Both happen, so this only asks for a
/// look at the pair and never changes a score.
const OWN_PATHS: f64 = 10.0;
const OWN_GRAMS: usize = 24;

/// What the common code looks like to each metric.
pub struct Base {
    pub lang: Lang,
    pub profile: StaticProfile,
    /// None when it cannot be told apart in the machine code, which is then not compared
    pub opcode_grams: Option<HashSet<u64>>,
    /// None when it cannot be told apart in the trees, which are then not compared
    pub trees: Option<(AstFeatures, PdgFeatures)>,
    /// what is not compared, and why
    pub note: Option<String>,
}

impl Base {
    fn applies_to(&self, lang: Lang) -> bool {
        (self.lang == Lang::Python) == (lang == Lang::Python)
    }

    /// Take the common code out of the metrics that `build_profile` does not cover.
    fn subtract(&self, grams: &mut Option<HashSet<u64>>, ast: &mut Option<AstFeatures>, pdg: &mut Option<PdgFeatures>) {
        match &self.opcode_grams {
            Some(base) => {
                grams.iter_mut().for_each(|g| g.retain(|h| !base.contains(h)));
            }
            None => *grams = None,
        }
        match &self.trees {
            Some((base_ast, base_pdg)) => {
                if let Some(a) = ast {
                    subtract(&mut a.paths, &base_ast.paths);
                    subtract(&mut a.subtrees, &base_ast.subtrees);
                }
                if let Some(p) = pdg {
                    subtract(&mut p.edges, &base_pdg.edges);
                }
            }
            None => (*ast, *pdg) = (None, None),
        }
    }
}

pub struct PairResult {
    pub a: String,
    pub b: String,
    pub lang_a: Lang,
    pub lang_b: Lang,
    /// only the metrics that could be measured
    pub stat: BTreeMap<&'static str, f64>,
    /// empty when there is no behaviour score
    pub dynamic: BTreeMap<&'static str, f64>,
    // the three below are information only, never scored
    pub winnow_contain: f64,
    pub shared_wrong: Option<usize>,
    pub rare_literals: Vec<String>,
    pub rare_lint: Vec<String>,
    pub regions: Vec<Region>,
    pub notes: Vec<String>,
    pub static_score: f64,
    pub dynamic_score: Option<f64>,
    pub overall: f64,
    pub static_z: f64,
    pub verdict: Verdict,
}

pub struct Analysis {
    pub subs: Vec<SubResult>,
    pub base: Option<Base>,
    pub tests: Vec<TestCase>,
    pub mutants: Vec<TestCase>,
    pub profile_test: Option<String>,
    pub runs: Vec<RunRecord>,
    pub rules: Vec<Rule>,
    pub rule_results: Vec<RuleResult>,
    pub pairs: Vec<PairResult>,
    pub sandbox: SandboxInfo,
    /// Err holds why libclang could not be loaded
    pub libclang: Result<(), String>,
    pub lint_tools: Option<String>,
    pub limits: Limits,
    /// (name, regex) as configured, without the added `(?m)` flag
    pub feature_rules: Vec<(String, String)>,
    pub static_only: bool,
    pub started_unix: u64,
    pub elapsed_sec: f64,
}

/// Weighted mean over the metrics present in `values`; None when nothing is present.
pub fn weighted_score(values: &BTreeMap<&'static str, f64>, weights: &[(&str, f64)]) -> Option<f64> {
    let (mut sum, mut total) = (0.0, 0.0);
    for (key, w) in weights {
        if let Some(v) = values.get(key) {
            sum += v * w;
            total += w;
        }
    }
    (total > 0.0).then(|| sum / total)
}

pub fn overall_score(static_score: f64, dynamic_score: Option<f64>) -> f64 {
    match dynamic_score {
        Some(d) => (static_score * W_STATIC + d * W_DYNAMIC) / (W_STATIC + W_DYNAMIC),
        None => static_score,
    }
}

pub fn verdict(overall: f64, static_score: f64, static_z: f64, shared_wrong: usize) -> Verdict {
    if overall >= T_HIGH || (static_score >= T_SW_HIGH && shared_wrong > 0) {
        Verdict::High
    } else if overall >= T_MID || static_z >= T_Z || (shared_wrong > 0 && static_score >= T_SW_REVIEW) {
        Verdict::Review
    } else {
        Verdict::Normal
    }
}

/// z-scores with the sample standard deviation (Excel STDEV); all zero when it is undefined or zero.
pub fn z_scores(values: &[f64]) -> Vec<f64> {
    let n = values.len();
    if n < 2 {
        return vec![0.0; n];
    }
    let mean = values.iter().sum::<f64>() / n as f64;
    let sd = (values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1) as f64).sqrt();
    values.iter().map(|v| if sd > 1e-12 { (v - mean) / sd } else { 0.0 }).collect()
}

/// Problem-independent mutations of the given inputs: copies tend to share the exact same quirks
/// (crash / partial output / garbage) on malformed input, independent solutions rarely do.
/// `inputs` are (test name, bytes); returns (mutant name, bytes).
pub fn make_mutants(inputs: &[(String, Vec<u8>)]) -> Vec<(String, Vec<u8>)> {
    fn join(parts: &[&[u8]]) -> Vec<u8> {
        let mut v = parts.join(&b' ');
        v.push(b'\n');
        v
    }
    fn flip(x: &[u8]) -> Vec<u8> {
        let digits = |d: &[u8]| !d.is_empty() && d.iter().all(u8::is_ascii_digit);
        match x.strip_prefix(b"-") {
            Some(rest) if digits(rest) => rest.to_vec(),
            _ if digits(x) => [b"-".as_slice(), x].concat(),
            _ => x.to_vec(),
        }
    }
    let mut out = Vec::new();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    if !inputs.is_empty() {
        out.push(("空輸入".to_string(), Vec::new()));
        seen.insert(Vec::new());
    }
    for (name, raw) in inputs {
        let toks: Vec<&[u8]> = raw.split(u8::is_ascii_whitespace).filter(|t| !t.is_empty()).collect();
        let Some((&first, rest)) = toks.split_first() else { continue };
        let mut variants = vec![("截半", join(&toks[..(toks.len() / 2).max(1)]))];
        if let Some(n0) = std::str::from_utf8(first).ok().and_then(|s| s.parse::<i64>().ok()) {
            let bigger = n0.saturating_add(3).to_string();
            variants.push(("首數+3", join(&[&[bigger.as_bytes()], rest].concat())));
            variants.push(("首數=0", join(&[&[b"0".as_slice()], rest].concat())));
        }
        let flipped: Vec<Vec<u8>> = rest.iter().map(|x| flip(x)).collect();
        let mut f: Vec<&[u8]> = vec![first];
        f.extend(flipped.iter().map(Vec::as_slice));
        variants.push(("正負反轉", join(&f)));
        variants.push(("夾雜字元", join(&[&[first, b"x".as_slice()], rest].concat())));
        for (label, data) in variants {
            if data != *raw && seen.insert(data.clone()) {
                out.push((format!("{name}~{label}"), data));
            }
        }
    }
    out
}

fn feature_regexes(overrides: Vec<(String, String)>) -> Result<Vec<(String, Regex)>> {
    let mut feats = default_features();
    for (name, pat) in overrides {
        match feats.iter_mut().find(|f| f.0 == name) {
            Some(f) => f.1 = pat,
            None => feats.push((name, pat)),
        }
    }
    feats
        .into_iter()
        .map(|(n, p)| {
            let re = Regex::new(&format!("(?m){p}")).with_context(|| format!("feature_regex {n}: 無效的 regex {p}"))?;
            Ok((n, re))
        })
        .collect()
}

struct Built {
    build: Build,
    grams: Option<HashSet<u64>>,
    opcode_count: Option<usize>,
    /// what libclang reads, C/C++ only
    ast_input: Option<preprocess::Prepared>,
}

fn build_one(sb: &Sandbox, sub: &Submission) -> Result<Built> {
    let build = sb.build(sub).with_context(|| format!("建置 {} 時發生錯誤", sub.name))?;
    let mut funcs = None;
    if build.ok && sub.lang != Lang::Python {
        let mut cmd = OBJDUMP.to_vec();
        cmd.push(&build.exe);
        let (rc, out) = sb.run_tool(&cmd, &build.dir, 60.0);
        if rc == Some(0) {
            funcs = Some(parse_objdump(&out));
        }
    }
    Ok(Built {
        ast_input: (sub.lang != Lang::Python).then(|| preprocess::prepare(sb, sub.lang, &build)),
        grams: funcs.as_ref().map(|f| opcode_grams(f, 5)),
        opcode_count: funcs.as_ref().map(|f| f.iter().map(Vec::len).sum()),
        build,
    })
}

/// One sandboxed libclang process per submission, started one after another from the main thread.
/// Err holds why a submission has no tree.
fn parse_trees(
    parser: &mut Result<astworker::Parser>,
    subs: &[Submission],
    built: &[Built],
) -> Vec<Result<Tree, String>> {
    subs.iter()
        .zip(built)
        .map(|(s, b)| match parser {
            _ if s.lang == Lang::Python => Err("Python 不做 AST 分析".to_string()),
            Err(e) => Err(format!("無法載入 libclang: {e:#}")),
            Ok(p) => {
                let build = b.ast_input.as_ref().map_or(&b.build, |a| &a.build);
                p.parse(s.lang, build).map_err(|e| format!("{e:#}"))
            }
        })
        .collect()
}

/// The common code goes through the same sandbox as a submission.
fn analyse_base(
    sb: &Sandbox,
    parser: &mut Result<astworker::Parser>,
    sub: Submission,
    features: &[(String, Regex)],
) -> Result<Base> {
    let profile = build_common_code_profile(sub.lang, &sub.read_files(), features, None);
    ensure!(!profile.toks.is_empty(), "共用程式碼沒有任何內容");
    let mut base = Base { lang: sub.lang, profile, opcode_grams: None, trees: None, note: None };
    if sub.lang == Lang::Python {
        return Ok(base);
    }
    let built = [build_one(sb, &sub)?];
    let trees = parse_trees(parser, std::slice::from_ref(&sub), &built);
    let [built] = built;
    let compiled = built.build.ok;
    base.opcode_grams = built.grams;
    // a tree that is not whole would leave common code in the comparison
    base.trees = trees
        .into_iter()
        .next()
        .and_then(Result::ok)
        .filter(|t| compiled && !t.incomplete)
        .map(|t| (ast::features(&t), pdg::features(&t)))
        .filter(|(_, p)| !p.over_budget);
    base.note = match (&base.opcode_grams, &base.trees) {
        (Some(_), Some(_)) => None,
        (None, _) => Some("共用程式碼無法單獨編譯，所有配對不計機器碼、AST 與 PDG 相似度".into()),
        (_, None) => Some("無法取得共用程式碼的 AST，所有配對不計 AST 與 PDG 相似度".into()),
    };
    Ok(base)
}

struct Dynamic {
    behaviour: Vec<BehaviourProfile>,
    events: Vec<Vec<(String, Vec<Event>)>>,
    runs: Vec<RunRecord>,
    mutants: Vec<TestCase>,
    profile_test: Option<String>,
}

/// An empty program per language, built before anything else: when even that fails, the toolchain or
/// the temporary directory is broken, and every submission would be reported as not compiling.
fn build_baselines(sb: &Sandbox, subs: &[Submission], static_only: bool) -> Result<HashMap<Lang, Build>> {
    let mut baselines = HashMap::new();
    for lang in subs.iter().map(|s| s.lang).collect::<std::collections::BTreeSet<_>>() {
        // for Python only the syntax is checked at this stage, and only running needs the interpreter
        if lang == Lang::Python && static_only {
            continue;
        }
        let b = sb.build_baseline(lang)?;
        let tool = match lang {
            Lang::Cpp => "g++",
            Lang::C => "gcc",
            Lang::Python => "python3",
        };
        ensure!(b.ok, "{tool} 連空白程式都無法編譯：請檢查工具鏈與暫存目錄\n{}", b.log);
        baselines.insert(lang, b);
    }
    Ok(baselines)
}

#[allow(clippy::too_many_arguments)]
fn run_dynamic(
    sb: &Sandbox,
    pool: &rayon::ThreadPool,
    opts: &Options,
    subs: &[Submission],
    built: &[Built],
    baseline_builds: &HashMap<Lang, Build>,
    tests: &[TestCase],
    log: &dyn Fn(String),
) -> Result<Dynamic> {
    let mut inputs = Vec::new();
    for t in tests.iter().filter(|t| t.input.is_some()).take(opts.mutate) {
        let path = t.input.as_ref().context("測資缺少輸入檔")?;
        let data = std::fs::read(path).with_context(|| format!("讀不到測資 {}", path.display()))?;
        inputs.push((t.name.clone(), data));
    }
    let mut mutants = Vec::new();
    for (i, (name, data)) in make_mutants(&inputs).into_iter().enumerate() {
        let input = if data.is_empty() { None } else { Some(sb.write_input(&format!("m{i}.in"), &data)?) };
        mutants.push(TestCase { name, input, expected: None });
    }

    let mut baselines: HashMap<Lang, Vec<String>> = HashMap::new();
    for (&lang, b) in baseline_builds {
        let r = sb.run(b, lang, None, &format!("baseline_{}", lang.name()))?;
        baselines.insert(lang, trace::tokens_of(&trace::parse_trace(r.trace.as_deref())));
    }
    // untrusted programs take turns unless asked otherwise: not everything two of them could meet on
    // can be taken away
    let run_pool = rayon::ThreadPoolBuilder::new().num_threads(sb.info.run_jobs).build()?;

    let cases: Vec<(&TestCase, bool)> =
        tests.iter().map(|t| (t, false)).chain(mutants.iter().map(|t| (t, true))).collect();
    let jobs: Vec<(usize, &TestCase, bool)> = (0..subs.len())
        .filter(|&i| built[i].build.ok)
        .flat_map(|i| cases.iter().map(move |&(t, m)| (i, t, m)))
        .collect();
    if sb.info.run_jobs == 1 {
        // said before they start: this is where the time of a large class goes
        log(format!(
            "      執行受測程式 {} 次，一次一個（要加快可用 --run-jobs，但同時執行的提交之間可能傳遞資料）",
            jobs.len()
        ));
    }
    // par_iter keeps the input order, so runs stay sorted by (submission, test)
    let ran = run_pool.install(|| {
        jobs.par_iter()
            .map(|&(i, t, m)| {
                let tag = format!("{}_{}", subs[i].name, t.name);
                let res = sb.run(&built[i].build, subs[i].lang, t.input.as_deref(), &tag)?;
                Ok((i, t, m, res))
            })
            .collect::<Result<Vec<_>>>()
    })?;
    let outcomes: Vec<_> = pool.install(|| {
        ran.into_par_iter()
            .map(|(i, t, m, res)| {
                let tr = trace::parse_trace(res.trace.as_deref());
                (i, t, m, res, tr)
            })
            .collect()
    });

    let mut behaviour: Vec<BehaviourProfile> =
        built.iter().map(|b| BehaviourProfile { ok: b.build.ok, ..Default::default() }).collect();
    let mut events: Vec<Vec<(String, Vec<Event>)>> = vec![Vec::new(); subs.len()];
    let mut runs = Vec::new();
    for (i, t, mutant, res, tr) in outcomes {
        let bp = &mut behaviour[i];
        let raw_count = tr.events.len();
        let empty = Vec::new();
        let (core, cut_mode) = trace::core_tokens(&tr, baselines.get(&subs[i].lang).unwrap_or(&empty));
        let comp = trace::compress(&core);
        let counts = count_map(core.iter().cloned());
        for (k, v) in &counts {
            *bp.hist.entry(k.clone()).or_insert(0.0) += v;
        }
        bp.grams.extend(trace::ngrams(&comp, 3));
        bp.comp.insert(t.name.clone(), comp);

        let signal = res.signal.clone();
        let crashed = res.timed_out || signal.is_some() || res.exit_code.unwrap_or(0) != 0;
        let out = normalize_output(&res.stdout);
        let status = if res.timed_out || matches!(signal.as_deref(), Some("SIGXCPU" | "SIGKILL")) {
            "TLE"
        } else if crashed {
            "RE"
        } else {
            match &t.expected {
                None => "OK",
                Some(e) if out == normalize_output(e) => "AC",
                Some(_) => "WA",
            }
        };
        let hash = fnv([&out]);
        if mutant {
            bp.mut_class.insert(t.name.clone(), (status.into(), signal.unwrap_or_default(), hash));
        } else {
            bp.correct.insert(t.name.clone(), t.expected.as_ref().map(|_| status == "AC"));
            bp.outputs.insert(t.name.clone(), (!crashed).then_some(out));
        }

        let mut top: Vec<(&String, &f64)> = counts.iter().collect();
        top.sort_by(|a, b| b.1.total_cmp(a.1).then(a.0.cmp(b.0)));
        runs.push(RunRecord {
            sub: subs[i].name.clone(),
            test: t.name.clone(),
            mutant,
            status,
            exit_code: res.exit_code,
            signal: res.signal,
            wall_ms: res.wall_ms,
            raw_count,
            core_count: core.len(),
            distinct: counts.len(),
            stdout_hash: hash,
            top_tokens: top.iter().take(5).map(|(k, v)| format!("{k}×{v}")).collect::<Vec<_>>().join(", "),
            blocked: tr.violations.iter().map(|&e| tr.events[e].clone()).collect(),
            file_writes: tr.file_writes,
            stderr_tail: res.stderr_tail,
            cut_mode,
        });
        events[i].push((t.name.clone(), tr.events));
    }

    // callgrind profile on the largest original test
    let mut profile_test = None;
    if opts.valgrind {
        let size = |t: &&TestCase| t.input.as_ref().and_then(|p| p.metadata().ok()).map_or(0, |m| m.len());
        let largest = tests.iter().filter(|t| t.input.is_some()).max_by_key(size).or_else(|| tests.first());
        if let Some(t) = largest {
            profile_test = Some(t.name.clone());
            let profiles = run_pool.install(|| {
                (0..subs.len())
                    .into_par_iter()
                    .filter(|&i| built[i].build.ok)
                    .map(|i| {
                        let cg = sb.profile(&built[i].build, subs[i].lang, t.input.as_deref(), &subs[i].name)?;
                        Ok((i, cg.map(|p| parse_callgrind(&p))))
                    })
                    .collect::<Result<Vec<_>>>()
            })?;
            let (total, ok) = (profiles.len(), profiles.iter().filter(|p| p.1.as_ref().is_some_and(|c| c.ok)).count());
            log(format!("      callgrind 剖析 (測資 {}): {ok}/{total} 份成功", t.name));
            for (i, cg) in profiles {
                behaviour[i].cg = cg;
            }
        }
    }
    Ok(Dynamic { behaviour, events, runs, mutants, profile_test })
}

fn pairwise(subs: &[SubResult], has_base: bool, tests: &[String], mutants: &[String]) -> Vec<PairResult> {
    let idf = cohort_idf(subs.iter().map(|s| &s.profile));
    let literal_df = count_map(subs.iter().flat_map(|s| s.profile.literals.iter().cloned()));
    let checks: Vec<HashSet<&str>> =
        subs.iter().map(|s| s.diags.iter().flatten().map(|d| d.check.as_str()).collect()).collect();
    let check_df = count_map(checks.iter().flat_map(|c| c.iter().copied()));
    let mut pairs = Vec::new();
    for i in 0..subs.len() {
        for j in i + 1..subs.len() {
            let (a, b) = (&subs[i], &subs[j]);
            let s = static_similarity(&a.profile, &b.profile, &idf);
            let mut stat: BTreeMap<&'static str, f64> = BTreeMap::from([
                ("text", s.text),
                ("token_ngram", s.token_ngram),
                ("winnow", s.winnow),
                ("feature", s.feature),
            ]);
            if let Some(v) = s.gst {
                stat.insert("gst", v);
            }
            // grams of runs too short to have any are equal only because both sets are empty
            let common = a.profile.n_common() + b.profile.n_common() > 0;
            if common && a.profile.kgrams.is_empty() && b.profile.kgrams.is_empty() {
                stat.remove("token_ngram");
                stat.remove("winnow");
            }
            // two sides with nothing left but common code are not alike, there is nothing to compare
            let left = |x: usize, y: usize| !has_base || x + y > 0;
            if let (Some(x), Some(y)) = (&a.opcode_grams, &b.opcode_grams) {
                if left(x.len(), y.len()) {
                    stat.insert("asm", jaccard(x, y));
                }
            }
            let mut tree = BTreeMap::new();
            if let (Some(x), Some(y)) = (&a.ast, &b.ast) {
                if left(x.paths.len(), y.paths.len()) {
                    tree.insert("ast_path", weighted_jaccard(&x.paths, &y.paths));
                }
                if left(x.subtrees.len(), y.subtrees.len()) {
                    tree.insert("ast_subtree", weighted_jaccard(&x.subtrees, &y.subtrees));
                }
            }
            if let (Some(x), Some(y)) = (&a.pdg, &b.pdg) {
                if left(x.edges.len(), y.edges.len()) {
                    tree.insert("pdg", weighted_jaccard(&x.edges, &y.edges));
                }
            }
            // part of a tree may be missing, so what it does not share proves nothing; what it does
            // share is still there, and one unreadable line must not take it away
            let with: BTreeMap<_, _> = stat.iter().chain(&tree).map(|(k, v)| (*k, *v)).collect();
            let whole = !(a.partial || b.partial || a.doubtful || b.doubtful);
            if whole || weighted_score(&with, STATIC_W) > weighted_score(&stat, STATIC_W) {
                stat = with;
            }
            let nothing_own = a.profile.nothing_own() || b.profile.nothing_own();
            if nothing_own {
                stat.values_mut().for_each(|v| *v = 0.0);
            }
            let d = trace::dynamic_similarity(&a.behaviour, &b.behaviour, tests, mutants);
            let mut rare_literals: Vec<String> = a
                .profile
                .literals
                .intersection(&b.profile.literals)
                .filter(|l| literal_df.get(*l) == Some(&2.0))
                .cloned()
                .collect();
            rare_literals.sort();
            let mut rare_lint: Vec<String> = checks[i]
                .intersection(&checks[j])
                .filter(|c| check_df.get(*c) == Some(&2.0))
                .map(|c| c.to_string())
                .collect();
            rare_lint.sort();
            let mut notes = Vec::new();
            if a.sub.lang != b.sub.lang {
                notes.push(format!("跨語言 ({}/{})：靜態分數僅供參考", a.sub.lang.name(), b.sub.lang.name()));
            }
            if !(a.build_ok && b.build_ok) {
                notes.push("至少一方編譯失敗，無行為分數".into());
            }
            if nothing_own {
                notes.push("至少一方扣除共用程式碼後幾乎沒有剩下的程式碼：靜態分數為 0".into());
                if a.own_compiled && b.own_compiled {
                    notes.push("雙方的編譯結果仍有自己的內容：請人工確認".into());
                }
            }
            if s.gst.is_none() {
                notes.push("GST 超過運算上限：本組不計 GST，相符區段可能不完整".into());
            }
            for side in [a, b] {
                notes.extend(side.notes.iter().map(|n| format!("{}: {n}", side.sub.name)));
            }
            pairs.push(PairResult {
                a: a.sub.name.clone(),
                b: b.sub.name.clone(),
                lang_a: a.sub.lang,
                lang_b: b.sub.lang,
                stat,
                dynamic: d.as_ref().map(|d| d.metrics.clone()).unwrap_or_default(),
                winnow_contain: s.winnow_contain,
                shared_wrong: d.map(|d| d.shared_wrong),
                rare_literals,
                rare_lint,
                regions: s.regions,
                notes,
                static_score: 0.0,
                dynamic_score: None,
                overall: 0.0,
                static_z: 0.0,
                verdict: Verdict::Normal,
            });
        }
    }
    pairs
}

fn score(pairs: &mut [PairResult]) {
    for p in pairs.iter_mut() {
        p.static_score = weighted_score(&p.stat, STATIC_W).unwrap_or(0.0);
        p.dynamic_score = weighted_score(&p.dynamic, DYN_W);
        p.overall = overall_score(p.static_score, p.dynamic_score);
    }
    let z = z_scores(&pairs.iter().map(|p| p.static_score).collect::<Vec<_>>());
    for (p, z) in pairs.iter_mut().zip(z) {
        p.static_z = z;
        p.verdict = verdict(p.overall, p.static_score, z, p.shared_wrong.unwrap_or(0));
    }
    pairs.sort_by(|a, b| b.overall.total_cmp(&a.overall));
}

pub fn analyze(opts: &Options, log: &dyn Fn(String)) -> Result<Analysis> {
    let t0 = Instant::now();
    let started_unix = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let subs = discover(&opts.submissions).with_context(|| format!("探索提交失敗：{}", opts.submissions.display()))?;
    if subs.len() < 2 {
        bail!("至少需要 2 份提交才能比對");
    }
    let base_sub = opts.base.as_deref().map(discover_base).transpose()?;
    if let Some(b) = &base_sub {
        let same = |s: &Submission| (s.lang == Lang::Python) == (b.lang == Lang::Python);
        ensure!(subs.iter().any(same), "沒有任何提交與共用程式碼（{}）的語言相同", b.lang.name());
    }
    if let Some(path) = &opts.base {
        // it would be a submission itself, or take a student's work out of the comparison
        let real = |p: &std::path::Path| std::fs::canonicalize(p).with_context(|| format!("讀不到 {}", p.display()));
        let (base, dir) = (real(path)?, real(&opts.submissions)?);
        ensure!(
            !base.starts_with(&dir) && !dir.starts_with(&base),
            "共用程式碼不能與提交資料夾重疊：{}",
            path.display()
        );
    }
    let tests = if opts.static_only { Vec::new() } else { discover_tests(opts.tests.as_deref())? };
    let (rules, feat_override) = load_rules(opts.rules.as_deref())?;
    let features = feature_regexes(feat_override)?;
    log(format!("[1/6] {} 份提交、{} 組測資、{} 條規則", subs.len(), tests.len(), rules.len()));

    let hide: Vec<PathBuf> = [Some(&opts.submissions), opts.tests.as_ref()].into_iter().flatten().cloned().collect();
    let mut sb = Sandbox::new(opts.limits.clone(), opts.allow_threads, &hide, !opts.static_only)?;
    // without a PID namespace, submissions handled at the same time could reach each other
    sb.info.jobs = if sb.info.pid_ns { opts.jobs.max(1) } else { 1 };
    // with threads, futexes cannot be filtered; without strace, locks and notifications cannot be
    let side_by_side = sb.info.strace && sb.info.pid_ns && sb.private_dev() && !opts.allow_threads;
    let wanted = opts.run_jobs.clamp(1, sb.info.jobs);
    sb.info.run_jobs = if side_by_side { wanted } else { 1 };
    if sb.info.run_jobs > 1 {
        sb.info.notes.push("--run-jobs 大於 1：同時執行的提交仍可經共用分頁、使用者與系統層級的計數傳遞資料".into());
    } else if opts.run_jobs > 1 {
        sb.info.notes.push("受測程式仍逐一執行：--run-jobs 需要 strace 與完整隔離，且不能搭配 --allow-threads".into());
    }
    let pool = rayon::ThreadPoolBuilder::new().num_threads(sb.info.jobs).build()?;
    log(format!(
        "[2/6] 沙箱: strace={} namespace={} PID 隔離={} 降權={}",
        sb.info.strace, sb.info.namespaces, sb.info.pid_ns, sb.info.privdrop
    ));
    for note in &sb.info.notes {
        log(format!("      注意：{note}"));
    }
    // fail closed: without privilege drop an `#include` reads whatever the caller can read
    ensure!(
        sb.info.privdrop || opts.allow_unprivileged,
        "無法降權執行（需以 root 啟動，且系統有 nobody 與 setpriv），提交可讀取執行者能讀的任何檔案。\n\
         請改以 root 執行；若確定所有提交都可信任，加上 --allow-unprivileged"
    );

    let baselines = build_baselines(&sb, &subs, opts.static_only)?;
    let built = pool.install(|| subs.par_iter().map(|s| build_one(&sb, s)).collect::<Result<Vec<_>>>())?;
    let n_ok = built.iter().filter(|b| b.build.ok).count();
    log(format!("[3/6] 編譯: {n_ok}/{} 成功", subs.len()));

    let lint_tools = opts.lint.then(LintTools::detect);
    let diags: Vec<Option<Vec<Diag>>> = pool.install(|| {
        subs.par_iter()
            .zip(&built)
            .map(|(s, b)| {
                lint_tools.as_ref().filter(|_| s.lang != Lang::Python).map(|t| lint::run(&sb, &b.build, s.lang, t))
            })
            .collect()
    });

    let mut parser = astworker::Parser::new(&sb);
    let libclang = parser.as_ref().map(|_| ()).map_err(|e| format!("{e:#}"));
    if let Err(e) = &libclang {
        log(format!("      注意：無法載入 libclang（{e}），AST 規則、AST 與 PDG 相似度無法分析"));
    }
    let trees = parse_trees(&mut parser, &subs, &built);
    for (s, t) in subs.iter().zip(&trees) {
        if let (Err(e), Lang::Cpp | Lang::C, Ok(())) = (t, s.lang, &libclang) {
            log(format!("      注意：{} 的 AST 無法分析：{e}", s.name));
        }
    }
    log(format!("[4/6] lint 與 AST: 解析 {} 份", trees.iter().filter(|t| t.is_ok()).count()));
    // g++ built it but libclang did not read all of it: such a tree can neither clear a rule nor be
    // compared. A build that fails is judged on whatever could be parsed, with a note.
    let partial: Vec<bool> =
        trees.iter().zip(&built).map(|(t, b)| b.build.ok && t.as_ref().is_ok_and(|t| t.incomplete)).collect();
    for (s, _) in subs.iter().zip(&partial).filter(|p| *p.1) {
        log(format!("      注意：libclang 無法完整解析 {}，AST 與 PDG 相似度只在會提高分數時計入", s.name));
    }

    let base = base_sub.map(|b| analyse_base(&sb, &mut parser, b, &features)).transpose()?;
    if let Some(b) = &base {
        log(format!("      扣除共用程式碼：{} 個 token", b.profile.toks.len()));
        b.note.iter().for_each(|n| log(format!("      注意：{n}")));
    }

    let dynamic = if opts.static_only {
        log("[5/6] --static-only：不執行受測程式".into());
        Dynamic {
            behaviour: vec![BehaviourProfile::default(); subs.len()],
            events: vec![Vec::new(); subs.len()],
            runs: Vec::new(),
            mutants: Vec::new(),
            profile_test: None,
        }
    } else {
        let d = run_dynamic(&sb, &pool, opts, &subs, &built, &baselines, &tests, log)?;
        let blocked: usize = d.runs.iter().map(|r| r.blocked.len()).sum();
        log(format!("[5/6] 沙箱執行 {} 次，攔截 {blocked} 次危險 syscall", d.runs.len()));
        d
    };

    let mut rule_results = Vec::new();
    for (i, s) in subs.iter().enumerate() {
        let files: Vec<PathBuf> = s.headers.iter().chain(&s.sources).cloned().collect();
        let why: Vec<&str> = built[i]
            .ast_input
            .as_ref()
            .and_then(|a| a.unverified.as_deref())
            .into_iter()
            .chain(partial[i].then_some("AST 不完整：libclang 無法完整解析 g++ 接受的程式"))
            .collect();
        let why = (!why.is_empty()).then(|| why.join("；"));
        let input = StaticInput {
            sub: &s.name,
            lang: s.lang,
            files: &files,
            tree: trees[i].as_ref().ok(),
            ast_unavailable: trees[i].as_ref().err().map_or("", String::as_str),
            ast_unverified: why.as_deref(),
            diags: diags[i].as_deref(),
        };
        rule_results.extend(check_static(&input, &rules)?);
        let traces = (!opts.static_only && built[i].build.ok).then_some(dynamic.events[i].as_slice());
        rule_results.extend(check_syscalls(&s.name, traces, &rules)?);
    }

    let results: Vec<SubResult> = subs
        .into_iter()
        .zip(built)
        .zip(trees)
        .zip(diags)
        .zip(dynamic.behaviour)
        .zip(partial)
        .map(|(((((sub, built), tree), diags), behaviour), partial)| {
            let base = base.as_ref().filter(|b| b.applies_to(sub.lang));
            let profile = match base {
                Some(b) => build_common_code_profile(sub.lang, &sub.read_files(), &features, Some(&b.profile)),
                None => build_profile(sub.lang, &sub.read_all(), &features, None),
            };
            let mut notes = Vec::new();
            // with the common code gone, a tree that may not be what g++ compiles could hide a copy
            // libclang can also miss a body that a system macro pastes together, and reports nothing
            let doubtful = base.is_some()
                && (built.ast_input.as_ref().is_some_and(|a| a.unverified.is_some())
                    || profile.toks.iter().any(|t| PASTERS.contains(&t.text.as_str())));
            // a parser that crashed or gave up leaves nothing to compare, which the pairs say
            if partial {
                notes.push("AST 不完整：AST 與 PDG 只在會提高分數時計入".to_string());
            } else if libclang.is_ok() && sub.lang != Lang::Python && built.build.ok && tree.is_err() {
                notes.push("AST 無法解析：不計 AST 與 PDG".to_string());
            } else if doubtful && tree.is_ok() {
                notes.push("AST 無法確認涵蓋全部程式碼：AST 與 PDG 只在會提高分數時計入".to_string());
            }
            let tree = tree.ok();
            let mut ast = tree.as_ref().map(ast::features).filter(|f| f.n_funcs > 0);
            let pdg = tree.as_ref().map(pdg::features);
            if pdg.as_ref().is_some_and(|f| f.over_budget) {
                notes.push("PDG 超過運算上限：不計 PDG".into());
            }
            let mut pdg = pdg.filter(|f| f.n_nodes > 0 && !f.over_budget);
            let mut opcode_grams = built.grams;
            if let Some(b) = base {
                b.subtract(&mut opcode_grams, &mut ast, &mut pdg);
            }
            let own_compiled = match &ast {
                Some(a) => a.paths.values().sum::<f64>() >= OWN_PATHS,
                None => opcode_grams.as_ref().is_some_and(|g| g.len() >= OWN_GRAMS),
            };
            SubResult {
                build_ok: built.build.ok,
                build_log: built.build.log,
                opcode_count: built.opcode_count,
                opcode_grams,
                ast_errors: tree.map(|t| t.errors).unwrap_or_default(),
                sub,
                profile,
                ast,
                pdg,
                own_compiled,
                doubtful,
                partial,
                notes,
                diags,
                behaviour,
            }
        })
        .collect();

    let test_names: Vec<String> = tests.iter().map(|t| t.name.clone()).collect();
    let mutant_names: Vec<String> = dynamic.mutants.iter().map(|t| t.name.clone()).collect();
    let mut pairs = pairwise(&results, base.is_some(), &test_names, &mutant_names);
    score(&mut pairs);
    log(format!("[6/6] 完成 {} 組配對比對", pairs.len()));

    Ok(Analysis {
        subs: results,
        base,
        tests,
        mutants: dynamic.mutants,
        profile_test: dynamic.profile_test,
        runs: dynamic.runs,
        rules,
        rule_results,
        pairs,
        sandbox: sb.info.clone(),
        libclang,
        lint_tools: lint_tools.map(|t| t.describe()),
        limits: opts.limits.clone(),
        feature_rules: features.into_iter().map(|(n, re)| (n, re.as_str().trim_start_matches("(?m)").into())).collect(),
        static_only: opts.static_only,
        started_unix,
        elapsed_sec: t0.elapsed().as_secs_f64(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weights_skip_missing_metrics() {
        let v = BTreeMap::from([("text", 1.0), ("gst", 0.0)]);
        assert!((weighted_score(&v, STATIC_W).unwrap() - 0.05 / 0.25).abs() < 1e-9);
        assert_eq!(weighted_score(&BTreeMap::new(), DYN_W), None);
        assert_eq!(overall_score(0.4, None), 0.4);
        assert!((overall_score(0.4, Some(1.0)) - 0.61).abs() < 1e-9);
        for w in [STATIC_W, DYN_W] {
            assert!((w.iter().map(|x| x.1).sum::<f64>() - 1.0).abs() < 1e-9);
        }
    }

    #[test]
    fn verdict_thresholds() {
        assert_eq!(verdict(0.80, 0.0, 0.0, 0), Verdict::High);
        assert_eq!(verdict(0.55, 0.50, 0.0, 1), Verdict::High);
        assert_eq!(verdict(0.60, 0.0, 0.0, 0), Verdict::Review);
        assert_eq!(verdict(0.10, 0.0, 2.0, 0), Verdict::Review);
        assert_eq!(verdict(0.40, 0.30, 0.0, 1), Verdict::Review);
        assert_eq!(verdict(0.40, 0.30, 0.0, 0), Verdict::Normal);
    }

    #[test]
    fn z_scores_use_sample_stdev() {
        assert_eq!(z_scores(&[1.0, 2.0, 3.0]), vec![-1.0, 0.0, 1.0]);
        assert_eq!(z_scores(&[0.5, 0.5]), vec![0.0, 0.0]);
        assert_eq!(z_scores(&[0.5]), vec![0.0]);
    }

    #[test]
    fn mutants_of_numeric_input() {
        let m = make_mutants(&[("01".into(), b"2\n5 -7\n".to_vec())]);
        let get = |n: &str| m.iter().find(|x| x.0 == n).map(|x| x.1.clone());
        assert_eq!(get("空輸入"), Some(vec![]));
        assert_eq!(get("01~截半"), Some(b"2\n".to_vec()));
        assert_eq!(get("01~首數+3"), Some(b"5 5 -7\n".to_vec()));
        assert_eq!(get("01~首數=0"), Some(b"0 5 -7\n".to_vec()));
        assert_eq!(get("01~正負反轉"), Some(b"2 -5 7\n".to_vec()));
        assert_eq!(get("01~夾雜字元"), Some(b"2 x 5 -7\n".to_vec()));
        assert!(make_mutants(&[]).is_empty());
    }
}
