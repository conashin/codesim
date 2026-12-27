//! Lint: compiler warnings (g++ -Wall -Wextra) plus clang-tidy and cppcheck when installed.
//! The tools run on untrusted sources, so they go through the sandbox tool runner
//! (no network, unprivileged user, resource limits).
use crate::lang::Lang;
use crate::sandbox::{source_args, which, Build, Sandbox, CPP_STD, C_STD};
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

pub const TIDY_CHECKS: &str = "-*,bugprone-*,clang-analyzer-*,performance-*,misc-unused-*,misc-redundant-expression,\
cppcoreguidelines-init-variables,readability-misleading-indentation,-bugprone-easily-swappable-parameters,\
-bugprone-narrowing-conversions,-clang-analyzer-security.insecureAPI.*";

#[derive(Clone, Debug)]
pub struct Diag {
    pub tool: &'static str,
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub severity: String,
    /// stable id, e.g. `-Wunused-variable`, `bugprone-branch-clone`, `memleak`
    pub check: String,
    pub message: String,
}

#[derive(Clone, Debug, Default)]
pub struct LintTools {
    pub gcc: bool,
    pub clang_tidy: bool,
    pub cppcheck: bool,
}

impl LintTools {
    pub fn detect() -> LintTools {
        LintTools { gcc: which("g++"), clang_tidy: which("clang-tidy"), cppcheck: which("cppcheck") }
    }
    pub fn describe(&self) -> String {
        let on = |b: bool| if b { "啟用" } else { "未安裝" };
        format!(
            "g++ -Wall -Wextra：{}；clang-tidy：{}；cppcheck：{}",
            on(self.gcc),
            on(self.clang_tidy),
            on(self.cppcheck)
        )
    }
}

/// Parse `file:line:col: severity: message [check]` (GCC, clang-tidy and our cppcheck template).
/// `files` are the names of the submission's own files: they may contain what would otherwise end or
/// disqualify a name, such as a colon or a leading blank.
pub fn parse_diagnostics(tool: &'static str, text: &str, files: &[String]) -> Vec<Diag> {
    static R: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (other_file, re) = R.get_or_init(|| {
        let location = r"^:(?P<l>\d+):(?P<c>\d+): (?P<s>warning|error|style|performance|portability|information): (?P<m>.*?)(?: \[(?P<k>[^\]\s]+)\])?$";
        (Regex::new(r"^[^:\s][^:]*").unwrap(), Regex::new(location).unwrap())
    });
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.strip_prefix("./").unwrap_or(line);
        let own = files.iter().filter(|f| line.strip_prefix(f.as_str()).is_some_and(|r| r.starts_with(':')));
        let Some(end) = own.map(|f| f.len()).max().or_else(|| other_file.find(line).map(|m| m.end())) else { continue };
        let (file, rest) = line.split_at(end);
        let Some(c) = re.captures(rest) else { continue };
        let check = c
            .name("k")
            .map_or_else(|| format!("{tool}:{}", &c["s"]), |k| k.as_str().trim_start_matches("-Werror=").to_string());
        let check = if check.starts_with('W') { format!("-{check}") } else { check };
        let d = Diag {
            tool,
            file: file.to_string(),
            line: c["l"].parse().unwrap_or(0),
            col: c["c"].parse().unwrap_or(0),
            severity: c["s"].to_string(),
            check,
            message: c["m"].to_string(),
        };
        if seen.insert((d.file.clone(), d.line, d.col, d.check.clone())) {
            out.push(d);
        }
    }
    out
}

/// clang-tidy reports absolute paths: the sandbox's throwaway directory must not reach the report.
fn relative_to(dir: &Path, output: &str) -> String {
    output.replace(&format!("{}/", dir.display()), "")
}

pub fn run(sb: &Sandbox, build: &Build, lang: Lang, tools: &LintTools) -> Vec<Diag> {
    if lang == Lang::Python {
        return vec![];
    }
    let (cc, std) = if lang == Lang::Cpp { ("g++", CPP_STD) } else { ("gcc", C_STD) };
    let std_flag = format!("-std={std}");
    let files: Vec<String> = (build.files.iter())
        .filter_map(|f| Some(f.copy.strip_prefix(&build.dir).ok()?.to_string_lossy().into_owned()))
        .collect();
    let args = source_args(&build.rel_sources);
    let srcs: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut diags = Vec::new();
    if tools.gcc {
        let mut cmd = vec![cc, &std_flag, "-Wall", "-Wextra", "-fsyntax-only", "-fdiagnostics-color=never"];
        cmd.extend(&srcs);
        diags.extend(parse_diagnostics(
            "gcc",
            &relative_to(&build.dir, &sb.run_tool(&cmd, &build.dir, 60.0).1),
            &files,
        ));
    }
    if tools.clang_tidy {
        let checks = format!("-checks={TIDY_CHECKS}");
        let mut cmd = vec!["clang-tidy", "--quiet", &checks];
        cmd.extend(&srcs);
        cmd.extend(["--", &std_flag]);
        let out = relative_to(&build.dir, &sb.run_tool(&cmd, &build.dir, 120.0).1);
        diags.extend(parse_diagnostics("clang-tidy", &out, &files));
    }
    if tools.cppcheck {
        let lang_std = format!("--std={std}");
        let mut cmd = vec![
            "cppcheck",
            "--enable=warning,style,performance,portability",
            "--inline-suppr",
            "--quiet",
            &lang_std,
            "--template={file}:{line}:{column}: {severity}: {message} [{id}]",
        ];
        cmd.extend(&srcs);
        let out = relative_to(&build.dir, &sb.run_tool(&cmd, &build.dir, 120.0).1);
        diags.extend(parse_diagnostics("cppcheck", &out, &files));
    }
    // the same finding reported by two tools under different ids is kept: ids are the evidence
    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_directory_is_stripped() {
        let t = relative_to(Path::new("/w/run_1/build_a"), "/w/run_1/build_a/a.cpp:1:2: warning: x [y]\n");
        assert_eq!(parse_diagnostics("clang-tidy", &t, &[])[0].file, "a.cpp");
    }

    #[test]
    fn parses_gcc_and_tidy() {
        let t = "main.cpp: In function 'int main()':\nmain.cpp:5:9: warning: unused variable 'x' [-Wunused-variable]\n\
    5 |     int x;\n/w/a.cpp:9:3: warning: repeated branch body [bugprone-branch-clone]\nmain.cpp:7:1: error: expected ';'\n";
        let d = parse_diagnostics("gcc", t, &[]);
        assert_eq!(d.len(), 3);
        assert_eq!((d[0].line, d[0].check.as_str()), (5, "-Wunused-variable"));
        assert_eq!(d[1].check, "bugprone-branch-clone");
        assert_eq!(d[2].check, "gcc:error");
    }

    #[test]
    fn own_file_names_may_hold_colons_and_blanks() {
        let files = ["co:lon.cpp", " b.cpp", "a:1:2: x.cpp", "a"].map(String::from);
        let t = "./co:lon.cpp:1:2: warning: m [-Wx]\n./ b.cpp:3:4: warning: m [-Wx]\n\
    ./a:1:2: x.cpp:5:6: warning: m [-Wx]\n    5 |     // co:lon.cpp:9:9: warning: in a quoted line [-Wx]\n";
        let got: Vec<(String, u32)> =
            parse_diagnostics("gcc", t, &files).into_iter().map(|d| (d.file, d.line)).collect();
        assert_eq!(got, [("co:lon.cpp".into(), 1), (" b.cpp".into(), 3), ("a:1:2: x.cpp".into(), 5)]);
    }
}
