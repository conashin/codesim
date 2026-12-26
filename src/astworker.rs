//! libclang reads whatever the submission `#include`s, so it is hosted in a child process started
//! through the sandbox tool runner (no network, `nobody`, rlimits). The parent never loads libclang.
//!
//! The child is this same executable (`codesim __ast-worker <job>`). It parses the copies in the
//! build directory and prints the tree as JSON. That reply is untrusted: it is validated before
//! the rest of the program walks it.
use crate::ast::{self, Tree};
use crate::lang::Lang;
use crate::sandbox::{Build, Sandbox};
use crate::util::truncate;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const SUBCOMMAND: &str = "__ast-worker";
const WALL_SEC: f64 = 60.0;
const MAX_REPLY: usize = 64 << 20;
/// Everything that walks the tree is recursive; deeper trees would overflow the parent's stack.
const MAX_DEPTH: usize = 2000;

#[derive(Serialize, Deserialize)]
struct Job {
    c: bool,
    sys_inc: Vec<String>,
    sources: Vec<PathBuf>,
    own: Vec<PathBuf>,
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Tree(Tree),
    Unavailable(String),
}

/// Entry point of the child process. libclang is loaded and used on its main thread only.
pub fn worker_main(job: &str) -> Result<()> {
    let job: Job = serde_json::from_str(job).context("AST worker: 工作描述格式錯誤")?;
    let reply = match ast::init() {
        Err(e) => Reply::Unavailable(e),
        Ok(()) => {
            let sources: Vec<&Path> = job.sources.iter().map(PathBuf::as_path).collect();
            let own: Vec<&Path> = job.own.iter().map(PathBuf::as_path).collect();
            let lang = if job.c { Lang::C } else { Lang::Cpp };
            Reply::Tree(ast::parse(&sources, &own, lang, &job.sys_inc))
        }
    };
    serde_json::to_writer(std::io::stdout().lock(), &reply)?;
    Ok(())
}

pub struct Parser<'a> {
    sb: &'a Sandbox,
    exe: PathBuf,
    includes: HashMap<Lang, Vec<String>>,
}

impl<'a> Parser<'a> {
    /// Fails when libclang cannot be loaded by the sandboxed child.
    pub fn new(sb: &'a Sandbox) -> Result<Parser<'a>> {
        // the binary may live somewhere `nobody` cannot reach, so run a copy from the sandbox root
        let exe = sb.root.join("codesim-ast");
        fs::copy("/proc/self/exe", &exe).context("無法複製執行檔供 AST worker 使用")?;
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755))?;
        let parser = Parser { sb, exe, includes: HashMap::new() };
        let empty = Job { c: false, sys_inc: vec![], sources: vec![], own: vec![] };
        parser.call(&empty, &parser.sb.root)?;
        Ok(parser)
    }

    fn call(&self, job: &Job, cwd: &Path) -> Result<Tree> {
        let mut cmd: Vec<String> = Vec::new();
        // the sandbox starts tools with a clean environment
        let forwarded: Vec<String> = ["LIBCLANG_PATH", "LLVM_CONFIG_PATH"]
            .iter()
            .filter_map(|k| std::env::var(k).ok().map(|v| format!("{k}={v}")))
            .collect();
        if !forwarded.is_empty() {
            cmd.push("env".into());
            cmd.extend(forwarded);
        }
        cmd.push(self.exe.to_string_lossy().into_owned());
        cmd.push(SUBCOMMAND.into());
        cmd.push(serde_json::to_string(job)?);
        let refs: Vec<&str> = cmd.iter().map(String::as_str).collect();
        let (rc, out) = self.sb.run_capture(&refs, cwd, WALL_SEC);
        ensure!(rc == Some(0), "AST 解析行程異常結束（逾時、超出資源上限或崩潰）");
        ensure!(out.len() <= MAX_REPLY, "AST 解析結果過大");
        match serde_json::from_slice(&out).ok() {
            Some(Reply::Tree(t)) => Ok(t),
            Some(Reply::Unavailable(e)) => bail!("{e}"),
            None => bail!("AST 解析結果無法讀取"),
        }
    }

    /// Parse one C/C++ submission. File names in the result refer to the original submission files.
    pub fn parse(&mut self, lang: Lang, build: &Build) -> Result<Tree> {
        let sys_inc = self.includes.entry(lang).or_insert_with(|| ast::system_includes(lang)).clone();
        let copies = |sources_only: bool| -> Vec<PathBuf> {
            build.files.iter().filter(|f| !sources_only || f.is_source).map(|f| f.copy.clone()).collect()
        };
        let job = Job { c: lang == Lang::C, sys_inc, sources: copies(true), own: copies(false) };
        let tree = self.call(&job, &build.dir)?;
        let mut originals = HashMap::new();
        for f in &build.files {
            let copy = fs::canonicalize(&f.copy)?.to_string_lossy().into_owned();
            originals.insert(copy, f.original.to_string_lossy().into_owned());
        }
        let prefix = format!("{}/", fs::canonicalize(&build.dir)?.display());
        adopt(tree, &originals, &prefix)
    }
}

/// Check that the reply is a forest of bounded depth over the submission's own files, and map the
/// file names back to the originals.
fn adopt(mut tree: Tree, originals: &HashMap<String, String>, build_prefix: &str) -> Result<Tree> {
    let n = tree.nodes.len();
    let mut depth = vec![0usize; n];
    let mut has_parent = vec![false; n];
    for i in 0..n {
        for &c in &tree.nodes[i].children {
            // nodes are stored in pre-order, so a child always comes after its parent
            ensure!(c > i && c < n && !has_parent[c], "AST 解析結果結構錯誤");
            has_parent[c] = true;
            depth[c] = depth[i] + 1;
            ensure!(depth[c] <= MAX_DEPTH, "AST 巢狀過深（超過 {MAX_DEPTH} 層）");
        }
    }
    ensure!(tree.roots.iter().all(|&r| r < n), "AST 解析結果結構錯誤");
    for node in &mut tree.nodes {
        node.file = originals.get(&node.file).context("AST 解析結果指向提交以外的檔案")?.clone();
    }
    for e in &mut tree.errors {
        *e = e.replace(build_prefix, "");
    }
    // nothing parsed: AST rules must say "無法分析" instead of finding no violation in an empty tree
    ensure!(
        !tree.nodes.is_empty() || tree.errors.is_empty(),
        "AST 解析失敗：{}",
        truncate(&tree.errors.join("; "), 200)
    );
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::Node;

    fn node(file: &str, children: Vec<usize>) -> Node {
        Node { file: file.into(), children, ..Default::default() }
    }

    fn check(nodes: Vec<Node>) -> Result<Tree> {
        let originals = HashMap::from([("/b/a.cpp".to_string(), "/s/a.cpp".to_string())]);
        let roots = if nodes.is_empty() { vec![] } else { vec![0] };
        adopt(Tree { nodes, roots, errors: vec!["/b/a.cpp:1:1: error: x".into()] }, &originals, "/b/")
    }

    #[test]
    fn reply_is_validated_and_remapped() {
        let t = check(vec![node("/b/a.cpp", vec![1]), node("/b/a.cpp", vec![])]).unwrap();
        assert_eq!(t.nodes[1].file, "/s/a.cpp");
        assert_eq!(t.errors, ["a.cpp:1:1: error: x"]);
        assert!(check(vec![node("/etc/shadow", vec![])]).is_err(), "foreign file");
        assert!(check(vec![node("/b/a.cpp", vec![0])]).is_err(), "cycle");
        assert!(check(vec![node("/b/a.cpp", vec![1, 1]), node("/b/a.cpp", vec![])]).is_err(), "shared child");
        assert!(check(vec![node("/b/a.cpp", vec![9])]).is_err(), "out of range");
        let deep =
            (0..MAX_DEPTH + 2).map(|i| node("/b/a.cpp", if i <= MAX_DEPTH { vec![i + 1] } else { vec![] })).collect();
        assert!(check(deep).is_err(), "too deep");
        assert!(check(vec![]).is_err(), "nothing parsed but errors reported");
    }
}
