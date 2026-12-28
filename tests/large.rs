//! Very large or repetitive submissions must not keep a whole grading run from finishing.
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Run the static analysis on the submissions; panic when it is still running after `seconds`.
fn analyse(name: &str, seconds: u64, files: &[(&str, String)]) -> Value {
    measured(name, seconds, files).0
}

/// As `analyse`, with the most memory codesim itself held, in MB.
fn measured(name: &str, seconds: u64, files: &[(&str, String)]) -> (Value, u64) {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("subs")).unwrap();
    for (file, code) in files {
        fs::write(d.join("subs").join(file), code).unwrap();
    }
    let json = d.join("o.json");
    let log = fs::File::create(d.join("log")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_codesim"))
        .arg(d.join("subs"))
        .args(["--static-only", "--no-lint", "--allow-unprivileged", "--json"])
        .arg(&json)
        .env("HOME", env!("CARGO_TARGET_TMPDIR"))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    let started = Instant::now();
    let mut peak = 0;
    let status = loop {
        // the high-water mark, so a short peak between two looks is not lost
        let held = fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap_or_default();
        let held = held.lines().find_map(|l| l.strip_prefix("VmHWM:")?.split_whitespace().next()?.parse::<u64>().ok());
        peak = peak.max(held.unwrap_or(0) / 1024);
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > Duration::from_secs(seconds) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("codesim had not finished after {seconds} s");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{}", fs::read_to_string(d.join("log")).unwrap());
    let v = serde_json::from_slice(&fs::read(&json).unwrap()).unwrap();
    fs::remove_dir_all(&d).unwrap();
    (v, peak)
}

#[test]
fn two_long_repetitive_submissions_are_compared() {
    let code = format!("int main() {{\nint x;\n{}return x;\n}}\n", "x=1;\n".repeat(3000));
    let v = analyse("repetitive", 120, &[("a.cpp", code.clone()), ("b.cpp", code)]);
    let pair = &v["pairs"][0];
    assert_eq!(pair["static_metrics"]["gst"], 1.0, "{pair}");
    assert_eq!(pair["verdict"], "高度可疑");
}

/// Finding the operator of an expression must not read everything the expression spans: a long dead
/// one kept the parser busy past its time limit, which left the file without AST, PDG or rules.
#[test]
fn a_long_expression_does_not_take_the_tree_away() {
    let literals = "\"\" ".repeat(400_000);
    let dead = format!("long dead() {{\nlong x = 1;\nx = sizeof({literals}){};\nreturn x;\n}}\n", " + x".repeat(1500));
    let code = format!("{dead}int main() {{ int a[2] = {{1, 2}}; return a[1] - 2; }}\n");
    let v = analyse("expression", 300, &[("a.cpp", code), ("b.cpp", "int main() {}\n".into())]);
    if v["libclang"] != "ok" {
        assert!(std::env::var_os("CODESIM_REQUIRE_TOOLS").is_none(), "libclang is required");
        return;
    }
    let rule = &v["submissions"]["a"]["rules"]["R01"];
    assert_eq!(rule["status"], "違規", "{}", rule["note"]);
}

/// The dependence graph of every submission is kept until the pairs are compared: its size has to
/// stay small even where a small file makes about a million edges.
#[test]
fn a_dense_dependence_graph_takes_little_memory() {
    let calls = [
        "abs(x)",
        "labs(x)",
        "atoi(\"1\")",
        "atol(\"2\")",
        "rand()",
        "toupper(x)",
        "tolower(x)",
        "isdigit(x)",
        "isalpha(x)",
        "isspace(x)",
        "getchar()",
    ];
    let body: String = (1..=1000usize)
        .map(|i| {
            let terms: Vec<&str> = (0..calls.len()).filter(|b| i >> b & 1 == 1).map(|b| calls[b]).collect();
            format!("    x += {};\n", terms.join(" + "))
        })
        .collect();
    let code = format!(
        "#include <cctype>\n#include <cstdio>\n#include <cstdlib>\nint main() {{\n    int x = 0;\n{body}    printf(\"%d\\n\", x);\n}}\n"
    );
    let (v, peak) = measured("dense", 300, &[("a.cpp", code), ("b.cpp", "int main() {}\n".into())]);
    if v["libclang"] != "ok" {
        assert!(std::env::var_os("CODESIM_REQUIRE_TOOLS").is_none(), "libclang is required");
        return;
    }
    assert!(v["submissions"]["a"]["pdg_data_edges"].as_u64() > Some(900_000), "{}", v["submissions"]["a"]);
    assert!(peak < 200, "{peak} MB");
}
