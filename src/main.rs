//! codesim: code similarity checker for C++11 assignments (Linux only).
mod ast;
mod astworker;
mod binsim;
mod clang_kinds;
mod directives;
mod engine;
mod lang;
mod lint;
mod methods;
mod pdg;
mod preprocess;
mod profile;
mod report;
mod rules;
mod sandbox;
mod static_sim;
mod summary;
mod trace;
mod util;

use anyhow::{ensure, Context, Result};
use clap::Parser;
use std::path::PathBuf;

/// 程式碼相似度檢查：沙箱 syscall 攔截 + 行為比對 + token / AST / PDG 靜態比對 + 作業規則與 lint
#[derive(Parser)]
#[command(name = "codesim", version)]
struct Cli {
    /// 提交資料夾：每個 .cpp/.c/.py 檔，或每個子資料夾為一份提交
    submissions: PathBuf,
    /// 測資資料夾 (*.in，可選 *.out/*.ans)
    #[arg(long, value_name = "DIR")]
    tests: Option<PathBuf>,
    /// 規則 JSON（預設使用內建 rules.default.json）
    #[arg(long, value_name = "FILE")]
    rules: Option<PathBuf>,
    /// 發給全班的共用程式碼（單一檔案或資料夾），比對時扣除
    #[arg(long, value_name = "PATH")]
    base: Option<PathBuf>,
    /// 輸出 Excel 路徑（未指定 --json 時預設 report.xlsx）
    #[arg(long, value_name = "XLSX")]
    out: Option<PathBuf>,
    /// 輸出 JSON 摘要
    #[arg(long, value_name = "FILE")]
    json: Option<PathBuf>,
    /// 平行的編譯與 lint 數（預設為 CPU 數）
    #[arg(long)]
    jobs: Option<usize>,
    /// 同時執行的受測程式數，不超過 --jobs；大於 1 較快，但提交之間仍有通道可傳資料
    #[arg(long, value_name = "N", default_value_t = 1)]
    run_jobs: usize,
    /// 每次執行 CPU 秒數上限
    #[arg(long, default_value_t = 2)]
    cpu: u64,
    /// 每次執行牆鐘秒數上限
    #[arg(long, default_value_t = 6.0)]
    wall: f64,
    /// 記憶體上限 (MB)
    #[arg(long, default_value_t = 512)]
    mem: u64,
    /// 取前 N 組測資產生變異測資（0 = 關閉）
    #[arg(long, default_value_t = 3)]
    mutate: usize,
    /// 不做 callgrind 剖析
    #[arg(long)]
    no_valgrind: bool,
    /// 不執行 lint
    #[arg(long)]
    no_lint: bool,
    /// 只編譯與靜態分析，不執行受測程式
    #[arg(long)]
    static_only: bool,
    /// 允許 clone（多執行緒作業才需要）
    #[arg(long)]
    allow_threads: bool,
    /// 無法降權（非 root）時仍然執行；提交可讀取執行者的檔案，僅限可信任的提交
    #[arg(long)]
    allow_unprivileged: bool,
}

fn options(cli: &Cli) -> Result<engine::Options> {
    ensure!(cli.submissions.is_dir(), "找不到提交資料夾 {}", cli.submissions.display());
    if let Some(b) = &cli.base {
        ensure!(b.exists(), "找不到共用程式碼 {}", b.display());
    }
    ensure!(cli.cpu > 0 && cli.cpu <= 3600, "--cpu 必須介於 1 到 3600");
    ensure!(cli.wall > 0.0 && cli.wall <= 3600.0, "--wall 必須大於 0 且不超過 3600");
    ensure!(cli.mem > 0 && cli.mem <= 1 << 20, "--mem 必須介於 1 到 1048576");
    Ok(engine::Options {
        submissions: cli.submissions.clone(),
        tests: cli.tests.clone(),
        rules: cli.rules.clone(),
        base: cli.base.clone(),
        limits: sandbox::Limits { cpu_sec: cli.cpu, wall_sec: cli.wall, mem_mb: cli.mem, ..Default::default() },
        jobs: cli.jobs.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get())),
        run_jobs: cli.run_jobs,
        mutate: cli.mutate,
        valgrind: !cli.no_valgrind,
        lint: !cli.no_lint,
        static_only: cli.static_only,
        allow_threads: cli.allow_threads,
        allow_unprivileged: cli.allow_unprivileged,
    })
}

fn main() -> Result<()> {
    // internal: the sandboxed libclang process (see astworker.rs) and the init process of a PID
    // namespace (see sandbox.rs)
    let mut args = std::env::args_os().skip(1);
    match args.next() {
        Some(a) if a == astworker::SUBCOMMAND => {
            let job = args.next().and_then(|a| a.into_string().ok()).unwrap_or_default();
            return astworker::worker_main(&job);
        }
        Some(a) if a == sandbox::INIT_SUBCOMMAND => return sandbox::init_main(args),
        Some(a) if a == sandbox::JANITOR_SUBCOMMAND => return sandbox::janitor_main(args),
        _ => {}
    }
    let cli = Cli::parse();
    let analysis = engine::analyze(&options(&cli)?, &|line| eprintln!("{line}"))?;
    if let Some(path) = &cli.json {
        let text = serde_json::to_string_pretty(&summary::to_json(&analysis))?;
        std::fs::write(path, text).with_context(|| format!("無法寫入 {}", path.display()))?;
        eprintln!("JSON 摘要已輸出：{}", path.display());
    }
    let out = cli.out.or_else(|| cli.json.is_none().then(|| PathBuf::from("report.xlsx")));
    if let Some(path) = out {
        report::write_report(&analysis, &path)?;
        eprintln!("報告已輸出：{}", path.display());
    }
    Ok(())
}
