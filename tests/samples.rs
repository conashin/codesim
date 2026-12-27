//! Expected behaviour on `samples/`.
//! The full run executes the samples and needs root:
//!   sudo -E cargo test --release --test samples -- --ignored
use serde_json::Value;
use std::path::Path;
use std::process::Command;

fn run(name: &str, extra: &[&str]) -> Value {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let json = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.json", std::process::id()));
    let out = Command::new(env!("CARGO_BIN_EXE_codesim"))
        .arg(repo.join("samples/submissions"))
        .arg("--tests")
        .arg(repo.join("samples/tests"))
        .arg("--json")
        .arg(&json)
        .args(extra)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
    std::fs::remove_file(&json).unwrap();
    v
}

/// Skip a part that needs an optional tool; CI sets `CODESIM_REQUIRE_TOOLS` so it cannot happen there.
fn available(found: bool, tool: &str) -> bool {
    if !found {
        assert!(std::env::var_os("CODESIM_REQUIRE_TOOLS").is_none(), "{tool} is required");
        eprintln!("skipped: {tool} is not available");
    }
    found
}

/// Counts may be written as integers or floats.
fn count(v: &Value) -> Option<f64> {
    v.as_f64()
}

fn status<'a>(v: &'a Value, sub: &str, rule: &str) -> &'a str {
    v["submissions"][sub]["rules"][rule]["status"].as_str().unwrap_or("?")
}

fn rules_and_lint(v: &Value) {
    // regex rules need no extra tool
    assert_eq!(status(v, "erin", "R07"), "違規");
    assert_eq!(status(v, "henry", "R08"), "違規");

    if available(v["libclang"] == "ok", "libclang") {
        // the macro at line 14 and the reversed `i[a]` / `j[a]` forms
        let hits: Vec<&str> = v["submissions"]["judy"]["rules"]["R01"]["hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["loc"].as_str().unwrap())
            .collect();
        assert_eq!(hits, ["14:16", "18:17", "18:24", "19:25", "19:31", "19:38", "19:44"]);
        for (sub, rule) in [("dave", "R01"), ("dave", "R02"), ("erin", "R03")] {
            assert_eq!(status(v, sub, rule), "違規", "{sub} {rule}");
        }
        for sub in ["alice", "bob", "carol", "frank", "grace"] {
            assert_eq!(count(&v["submissions"][sub]["error_violations"]), Some(0.0), "{sub}");
        }
    }
    let tidy = v["lint_tools"].as_str().is_some_and(|t| t.contains("clang-tidy：啟用"));
    if available(tidy, "clang-tidy") {
        assert_eq!(count(&v["submissions"]["erin"]["lint"]["performance-avoid-endl"]), Some(2.0));
    }
}

/// The pairs that are not "正常".
fn flagged(v: &Value) -> Vec<String> {
    let mut pairs: Vec<String> = v["pairs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["verdict"] != "正常")
        .map(|p| format!("{}-{}", p["a"].as_str().unwrap(), p["b"].as_str().unwrap()))
        .collect();
    pairs.sort();
    pairs
}

#[test]
fn static_analysis_finds_the_expected_violations() {
    let v = run("static", &["--static-only", "--allow-unprivileged"]);
    rules_and_lint(&v);
    assert!(flagged(&v).contains(&"alice-bob".to_string()), "{:?}", flagged(&v));
}

#[test]
#[ignore = "needs root"]
fn full_run_blocks_and_flags_the_expected_submissions() {
    let v = run("full", &[]);
    assert_eq!(v["sandbox"]["privdrop"], true, "this test must run as root");
    assert_eq!(v["sandbox"]["namespaces"], true);
    assert_eq!(v["sandbox"]["pid_ns"], true);
    rules_and_lint(&v);

    // henry connects to the network, starts a shell and deletes a file
    let henry = &v["submissions"]["henry"];
    assert!(count(&henry["blocked"]) > Some(0.0));
    let names: Vec<&str> = henry["blocked_syscalls"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(names.contains(&"socket"), "{names:?}");
    assert!(names.iter().any(|n| n.starts_with("clone")), "{names:?}");
    assert!(names.iter().any(|n| n.starts_with("unlink")), "{names:?}");
    assert_eq!(status(&v, "henry", "R09"), "違規");

    // the four pairs expected in the samples, and nobody else
    assert_eq!(flagged(&v), ["alice-bob", "alice-carol", "bob-carol", "frank-grace"]);
}
