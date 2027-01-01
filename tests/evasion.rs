//! AST rules must look at the code g++ compiles, not at what clang's preprocessor would keep.
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A subscript that only exists for g++ when `cond` holds there.
fn guarded(pre: &str, cond: &str) -> String {
    format!(
        "#include <cstdio>\n{pre}int main() {{\n    int a[3] = {{1, 2, 3}};\n    int *p = a;\n    int s = *p;\n\
{cond}\n    s += p[1];\n#endif\n    printf(\"%d\\n\", s);\n    return 0;\n}}\n"
    )
}

/// Write the submissions, run the static analysis and return the JSON summary.
/// None = libclang is missing; CI sets `CODESIM_REQUIRE_TOOLS` so it cannot happen there.
fn analyse(name: &str, files: &[(&str, String)]) -> Option<Value> {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    for (rel, code) in files {
        let p = d.join("subs").join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, code).unwrap();
    }
    let json = d.join("o.json");
    let out = Command::new(env!("CARGO_BIN_EXE_codesim"))
        .arg(d.join("subs"))
        .args(["--static-only", "--no-lint", "--allow-unprivileged", "--json"])
        .arg(&json)
        .env("HOME", Path::new(env!("CARGO_TARGET_TMPDIR")))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&fs::read(&json).unwrap()).unwrap();
    fs::remove_dir_all(&d).unwrap();
    if v["libclang"] != "ok" {
        assert!(std::env::var_os("CODESIM_REQUIRE_TOOLS").is_none(), "libclang is required");
        eprintln!("skipped: libclang is not available");
        return None;
    }
    Some(v)
}

fn r01<'a>(v: &'a Value, sub: &str) -> (&'a str, &'a str) {
    let r = &v["submissions"][sub]["rules"]["R01"];
    (r["status"].as_str().unwrap_or("?"), r["note"].as_str().unwrap_or(""))
}

fn hits(v: &Value, sub: &str) -> Vec<String> {
    let h = v["submissions"][sub]["rules"]["R01"]["hits"].as_array().unwrap();
    h.iter().map(|h| h["loc"].as_str().unwrap().split(':').next().unwrap().to_string()).collect()
}

#[test]
fn code_hidden_from_clang_is_still_checked() {
    let expand = "#include <cstdio>\n#define CAT(x, y) x##y\n#define XCAT(x, y) CAT(x, y)\n#define SEL_1 0\n\
#define SEL___clang__ p[1]\nint main() {\n    int a[3] = {1, 2, 3};\n    int *p = a;\n    int s = *p;\n\
    s += XCAT(SEL_, __clang__);\n    printf(\"%d\\n\", s);\n    return 0;\n}\n";
    let cases = [
        ("clang.cpp", guarded("", "#ifndef __clang__")),
        ("optimize.cpp", guarded("", "#ifdef __OPTIMIZE__")),
        ("version.cpp", guarded("", "#if __GNUC__ >= 5")),
        ("paste.cpp", guarded("#define CAT(x, y) x##y\n", "#if !CAT(__cla, ng__)")),
        ("feature.cpp", guarded("", "#ifndef __has_feature")),
        ("system.cpp", guarded("#include <climits>\n", "#if defined(INT_MAX) && !defined(__clang__)")),
        ("digraph.cpp", guarded("", "%:ifndef __clang__").replace("#endif", "%:endif")),
        ("trigraph.cpp", guarded("", "??=ifndef __clang__").replace("#endif", "??=endif")),
        ("expand.cpp", expand.to_string()),
    ];
    let Some(v) = analyse("hidden", &cases) else { return };
    for (file, _) in &cases {
        let sub = file.trim_end_matches(".cpp");
        assert_eq!(r01(&v, sub).0, "違規", "{sub}: {}", r01(&v, sub).1);
        assert_eq!(hits(&v, sub).len(), 1, "{sub}");
    }
}

#[test]
fn multi_file_submissions_keep_locations_and_include_guards() {
    let header = "#ifndef U_H\n#define U_H\n#define AT(p, i) p[i]\nstruct Box { int v; };\n\
#ifndef __clang__\ninline int first(int *p) { return AT(p, 0); }\n#endif\n#endif\n";
    let main = "#include <cstdio>\n#include \"u.h\"\n#include \"u.h\"\nint main() {\n\
    int a[2] = {1, 2};\n    Box b = {first(a)};\n    printf(\"%d\\n\", b.v);\n    return 0;\n}\n";
    let plain = "int main() { int x = 0; int *p = &x; return *p; }\n";
    let files = [("multi/u.h", header.to_string()), ("multi/main.cpp", main.to_string()), ("z.cpp", plain.to_string())];
    let Some(v) = analyse("multi", &files) else { return };
    let (status, note) = r01(&v, "multi");
    assert_eq!((status, note), ("違規", ""), "include guards must survive preprocessing");
    assert_eq!(hits(&v, "multi"), ["6"], "line of the macro use in the header");
    assert_eq!(r01(&v, "z"), ("通過", ""));
}

#[test]
fn system_macros_are_left_to_clang() {
    // expanding glibc's GNU C `toupper` would introduce a subscript the student never wrote
    let c = "#include <stdio.h>\n#include <ctype.h>\nint main(void) {\n    printf(\"%d\\n\", toupper(getchar()));\n\
    return 0;\n}\n";
    let other = "#include <stdio.h>\nint main(void) { puts(\"x\"); return 0; }\n";
    let Some(v) = analyse("sysmacro", &[("upper.c", c.to_string()), ("other.c", other.to_string())]) else { return };
    assert_eq!(r01(&v, "upper"), ("通過", ""));
}

#[test]
fn line_control_never_yields_a_pass() {
    let marker = "#include <cstdio>\n# 1 \"/usr/include/fake.h\" 1 3\nint hidden(int *p) { return p[1]; }\n\
# 4 \"x.cpp\" 2\nint main() { return 0; }\n";
    let line = "#include <cstdio>\n#line 100 \"other.h\"\nint main() { return 0; }\n";
    let commented = "#include <cstdio>\n/* a\n */ # /* b */ line 9\nint main() { return 0; }\n";
    let raw = "#include <cstdio>\nconst char *s = R\"(\n# 1 \"x.h\" 1\n)\";\nint main() { puts(s); return 0; }\n";
    let shown = "#include <cstdio>\n#line 7\nint main() { int a[1] = {0}; return a[0]; }\n";
    let cases = [
        ("marker.cpp", marker.to_string()),
        ("line.cpp", line.to_string()),
        ("commented.cpp", commented.to_string()),
        ("raw.cpp", raw.to_string()),
        ("shown.cpp", shown.to_string()),
    ];
    let Some(v) = analyse("linectl", &cases) else { return };
    // a violation that is visible anyway is still reported
    assert_eq!(r01(&v, "marker").0, "違規");
    assert_eq!(r01(&v, "shown").0, "違規");
    for sub in ["line", "commented", "raw"] {
        let (status, note) = r01(&v, sub);
        assert_eq!(status, "無法分析", "{sub}: {note}");
        assert!(note.contains("無法確認"), "{sub}: {note}");
    }
}

#[test]
fn r03_judges_the_callee_and_not_only_its_name() {
    let template = "#include <algorithm>\ntemplate <class T> void s(T *a, int n) { std::sort(a, a + n); }\n\
int main() {\n    int a[2] = {2, 1};\n    s(a, 2);\n}\n";
    let own = "void sort(int *, int) {}\nint main() {\n    int a[2] = {2, 1};\n    sort(a, 2);\n}\n";
    // the definition lives in another translation unit than the call
    let files = [
        ("template.cpp", template.to_string()),
        ("own.cpp", own.to_string()),
        ("multi/util.h", "void sort(int *, int);\n".to_string()),
        ("multi/util.cpp", "#include \"util.h\"\nvoid sort(int *, int) {}\n".to_string()),
        (
            "multi/main.cpp",
            "#include \"util.h\"\nint main() {\n    int a[2] = {2, 1};\n    sort(a, 2);\n}\n".to_string(),
        ),
    ];
    let Some(v) = analyse("r03", &files) else { return };
    let status = |sub: &str| v["submissions"][sub]["rules"]["R03"]["status"].as_str().unwrap_or("?").to_string();
    assert_eq!(status("template"), "違規");
    assert_eq!(status("own"), "通過");
    assert_eq!(status("multi"), "通過");
}

/// `p[1]` inside `depth` pairs of parentheses.
fn nested(depth: usize) -> String {
    format!(
        "#include <cstdio>\nint main() {{\n    int a[3] = {{1, 2, 3}};\n    int *p = a;\n    int s = *p;\n\
    s += {}p[1]{};\n    printf(\"%d\\n\", s);\n    return 0;\n}}\n",
        "(".repeat(depth),
        ")".repeat(depth)
    )
}

const PLAIN: &str = "int main() { int x = 0; int *p = &x; return *p; }\n";

#[test]
fn what_gcc_accepts_is_checked_or_reported_as_unknown() {
    // links whether `main.c` is built as C or, as next to any other C++ file, as C++
    let multi_main = "#ifdef __cplusplus\nextern \"C\"\n#endif\nint helper(int *p);\n\
int main(void) { int a[2] = {1, 2}; return helper(a) - *a - 1; }\n";
    // `.C` is C++ to GCC: read as C, `template` does not parse
    let multi_util = "template <class T> T second(T *p) { return p[1]; }\n\
extern \"C\" int helper(int *p) { return second(p); }\n";
    let gnu = "#include <stdio.h>\nint main(void) {\n    int a[3] = {1, 2, 3};\n    int *p = a;\n\
    int get(void) { return p[1]; }\n    printf(\"%d\\n\", get() + *p);\n    return 0;\n}\n";
    let files = [
        ("paren.cpp", nested(300)),
        // deeper than the AST may be: the build succeeds, so this must not count as clean
        ("deeper.cpp", nested(1500)),
        ("multi/main.c", multi_main.to_string()),
        ("multi/util.C", multi_util.to_string()),
        ("gnu.c", gnu.to_string()),
        ("z.cpp", PLAIN.to_string()),
    ];
    let Some(v) = analyse("accepted", &files) else { return };
    for sub in ["paren", "deeper", "multi", "gnu"] {
        assert_eq!(v["submissions"][sub]["build_ok"], true, "{sub}: {}", v["submissions"][sub]["build_log"]);
    }
    let status: Vec<String> =
        ["paren", "deeper", "multi", "gnu", "z"].iter().map(|s| format!("{s}={}", r01(&v, s).0)).collect();
    assert_eq!(status, ["paren=違規", "deeper=無法分析", "multi=違規", "gnu=無法分析", "z=通過"]);
    // an incomplete tree is not compared either, and the pair says so
    let pair = v["pairs"].as_array().unwrap().iter().find(|p| p["a"] == "gnu" || p["b"] == "gnu").unwrap();
    let metrics = &pair["static_metrics"];
    assert!(metrics["ast_path"].is_null() && metrics["pdg"].is_null(), "{pair}");
    assert!(pair["notes"].to_string().contains("gnu: AST"), "{pair}");
}

/// Differences between the two compilers that leave the tree whole must not cost a verdict.
#[test]
fn code_that_clang_reads_completely_keeps_its_verdict() {
    // each of these is an error to clang by default and a warning to GCC
    let implicit = "static counter;\nvoid take(int);\nint zero(void) { return; }\n\
int main(void) {\n    int x = 0;\n    int *p = &x;\n    char *q = 1;\n    void (*f)(char *) = take;\n\
    printf(\"%d\\n\", *p);\n    return counter;\n}\nvoid take(int v) {}\n";
    // clang rejects parts of GCC's intrinsics headers, which says nothing about this file
    let intrinsics = "#ifdef __x86_64__\n#include <immintrin.h>\n#endif\nstruct S { char c; };\n\
int main() { int x = 0; int *p = &x; S s = {*p}; return s.c; }\n";
    let files = [("implicit.c", implicit.to_string()), ("intrinsics.cpp", intrinsics.to_string())];
    let Some(v) = analyse("complete", &files) else { return };
    for sub in ["implicit", "intrinsics"] {
        assert_eq!(v["submissions"][sub]["build_ok"], true, "{sub}: {}", v["submissions"][sub]["build_log"]);
    }
    assert_eq!(r01(&v, "implicit").0, "通過", "{}", r01(&v, "implicit").1);
    assert_eq!(r01(&v, "intrinsics").0, "通過", "{}", r01(&v, "intrinsics").1);
    assert!(v["pairs"][0]["static_metrics"]["ast_path"].is_number(), "{}", v["pairs"][0]);
}

#[test]
fn one_deeply_nested_statement_does_not_hide_a_copy() {
    let body =
        "#include <cstdio>\nint total(int *v, int n) {\n    int s = 0;\n    EXTRA\n    for (int i = 0; i < n; ++i) {\n\
        if (*(v + i) > 0) s += *(v + i); else s -= *(v + i);\n    }\n    return s;\n}\n\
int main() {\n    int a[4] = {1, -2, 3, -4};\n    int s = total(a, 4);\n    int k = 0;\n    while (k < s) k += 2;\n\
    printf(\"%d %d\\n\", s, k);\n    return 0;\n}\n";
    // the same statement in one pair of parentheses and in more than libclang allows by default
    let padded = |depth: usize| body.replace("EXTRA", &format!("s = {}s{};", "(".repeat(depth), ")".repeat(depth)));
    let files = [("a.cpp", body.replace("EXTRA", "")), ("b.cpp", padded(1)), ("c.cpp", padded(300))];
    let Some(v) = analyse("padded", &files) else { return };
    let metrics = |other: &str| {
        let pairs = v["pairs"].as_array().unwrap();
        let p = pairs.iter().find(|p| p["a"] == "a" && p["b"] == other).unwrap();
        ["ast_path", "ast_subtree", "pdg"].map(|m| p["static_metrics"][m].as_f64())
    };
    assert_eq!(metrics("c"), metrics("b"));
    assert!(metrics("c").iter().all(|m| *m > Some(0.8)), "{:?}", metrics("c"));
}

#[test]
fn a_header_of_the_submission_does_not_replace_a_system_header() {
    let main = "#include <assert.h>\nint main() {\n    int a[3] = {1, 2, 3};\n    int *p = a;\n\
    assert(p[1] == 2);\n    return *p - 1;\n}\n";
    let files = [
        ("shadow/main.cpp", main.to_string()),
        ("shadow/assert.h", "#define assert(x)\n".to_string()),
        ("z.cpp", PLAIN.to_string()),
    ];
    let Some(v) = analyse("shadow", &files) else { return };
    assert_eq!(r01(&v, "shadow").0, "違規", "{}", r01(&v, "shadow").1);
    assert_eq!(hits(&v, "shadow"), ["5"]);
}

/// Sorting through pointers, written as the course requires.
const POINTER_SORT: &str = "#include <cstdio>\n\
void sort_values(int *v, int n) {\n    for (int i = 0; i < n; ++i) {\n        for (int j = 0; j + 1 < n - i; ++j) {\n\
            if (*(v + j) > *(v + j + 1)) {\n                int t = *(v + j);\n                *(v + j) = *(v + j + 1);\n\
                *(v + j + 1) = t;\n            }\n        }\n    }\n}\n\
int total(const int *v, int n) {\n    int s = 0;\n    for (int i = 0; i < n; ++i) {\n        s += *(v + i);\n    }\n\
    return s;\n}\n\
int main() {\n    int n = 0;\n    int a[100];\n    if (scanf(\"%d\", &n) != 1) return 1;\n\
    for (int i = 0; i < n; ++i) scanf(\"%d\", a + i);\n    sort_values(a, n);\n\
    for (int i = 0; i < n; ++i) printf(\"%d \", *(a + i));\n    printf(\"\\n%d\\n\", total(a, n));\n    return 0;\n}\n";

/// g++ accepts this and libclang does not, so one unused line makes the tree incomplete.
const UNREADABLE: &str = "static void spare() { void *q = __builtin_apply_args(); (void)q; }\n";

#[test]
fn one_line_libclang_cannot_read_does_not_improve_a_verdict() {
    let copy = POINTER_SORT.replace("int main()", &format!("{UNREADABLE}int main()"));
    // the required dereference is never used
    let without = format!("#include <cstdio>\n{UNREADABLE}int main() {{ int x = 1; printf(\"%d\\n\", x); }}\n");
    // nor is it lifted by a directive that makes the tree unverifiable
    let renamed = "#include <cstdio>\n#line 100 \"other.h\"\nint main() { return 0; }\n";
    let files = [
        ("orig.cpp", POINTER_SORT.to_string()),
        ("copy.cpp", copy),
        ("without.cpp", without),
        ("renamed.cpp", renamed.to_string()),
    ];
    let Some(v) = analyse("unreadable", &files) else { return };
    for sub in ["copy", "without"] {
        assert_eq!(v["submissions"][sub]["build_ok"], true, "{sub}: {}", v["submissions"][sub]["build_log"]);
    }
    let pair = v["pairs"].as_array().unwrap().iter().find(|p| p["a"] == "copy" && p["b"] == "orig").unwrap();
    for metric in ["ast_path", "ast_subtree", "pdg"] {
        assert!(pair["static_metrics"][metric].as_f64() > Some(0.8), "{metric}: {pair}");
    }
    assert_eq!(pair["verdict"], "高度可疑", "{pair}");
    assert!(pair["notes"].to_string().contains("copy: AST"), "{pair}");
    // a requirement that was not met stays reported, for the teacher to check
    for sub in ["without", "renamed"] {
        let rule = &v["submissions"][sub]["rules"]["R02"];
        assert_eq!(rule["status"], "違規", "{sub}: {rule}");
        assert!(rule["note"].as_str().unwrap().contains("請人工確認"), "{sub}: {rule}");
        assert_eq!(v["submissions"][sub]["error_violations"], 1, "{}", v["submissions"][sub]);
    }
}

/// A variable-length array with an initialiser is refused by clang, which still reads all of it.
#[test]
fn an_initialised_variable_length_array_costs_nothing() {
    let code = "#include <cstdio>\nint main() {\n    int n = 3;\n    int a[n + 1] = {0};\n    long long b[n] = {};\n\
    int dp[n][n] = {};\n    bool used[n] = {false};\n    int *p = a;\n    *p = 1;\n\
    printf(\"%d\\n\", *p + (int)(b[0] + dp[0][0] + used[0]));\n    return 0;\n}\n";
    // what is inside such an initialiser is still looked at
    let inside = "#include <cstdio>\nint main() {\n    int n = 3;\n    int q[3] = {1, 2, 3};\n    int *p = q;\n\
    int a[n] = {p[1]};\n    printf(\"%d\\n\", *a);\n    return 0;\n}\n";
    let files = [("a.cpp", code.to_string()), ("b.cpp", code.to_string()), ("inside.cpp", inside.to_string())];
    let Some(v) = analyse("vla", &files) else { return };
    for sub in ["a", "inside"] {
        assert_eq!(v["submissions"][sub]["build_ok"], true, "{sub}: {}", v["submissions"][sub]["build_log"]);
    }
    let rules = &v["submissions"]["a"]["rules"];
    assert_eq!([&rules["R02"]["status"], &rules["R03"]["status"]], ["通過", "通過"], "{rules}");
    assert_eq!(r01(&v, "inside").0, "違規", "{}", r01(&v, "inside").1);
    assert_eq!(v["submissions"]["inside"]["rules"]["R03"]["status"], "通過");
    let pair = v["pairs"].as_array().unwrap().iter().find(|p| p["a"] == "a" && p["b"] == "b").unwrap();
    assert_eq!(pair["static_metrics"]["ast_path"], 1.0, "{pair}");
    assert!(!pair["notes"].to_string().contains("AST"), "{pair}");
}

/// Spellings that make the directive scanner read something else than g++ does. Each one once got
/// the subscript in `hidden` past R01 with a pass and no warning.
#[test]
fn a_scanner_that_disagrees_with_g_plus_plus_never_yields_a_pass() {
    let main = "#include <cstdio>\nint hidden(int *p);\nint main() { int a[2] = {0, 1}; printf(\"%d\\n\", hidden(a)); return 0; }\n";
    let body = "int hidden(int *p) { return p[1]; }\n";
    let after = |lines: &str| format!("{main}{lines}\n{body}");
    // `lines` ends inside a conditional that the text after `body` closes, out of g++'s sight
    let after_open = |lines: &str| format!("{main}{lines}\n{body}/* )\"\n#endif\n// */\n");
    // g++ sees `??'` as `^`; read as `?`, `?`, `'` it hides the `/*` behind it
    let open = "int one = 1 ??' '\"'; /*";
    let cases = [
        ("nul.cpp", after("#\0line 100 \"elsewhere.h\"")),
        ("nul_splice.cpp", after("#\\\0\nline 100 \"elsewhere.h\"")),
        ("header.cpp", format!("{main}#if 0\n#include </*>\n#endif\n{body}#if 0\n*/\n#endif\n")),
        ("has_include.cpp", format!("{main}#if __has_include(</*>)\n#endif\n{body}#if 0\n*/\n#endif\n")),
        ("trigraph.cpp", format!("{main}{open}\n#if 0\n*/\n{body}{}\n#endif\n*/\n", open.replace("one", "two"))),
        ("suffix.cpp", after("#if 0\n\"\"R\"(\n#endif\n#line 100 \"elsewhere.h\"\n#if 0\n)\"\n#endif")),
        // a header name only if g++ runs the line; in a skipped one `/*` opens a comment
        ("dependency.cpp", after_open("#if 0\n#pragma GCC dependency </*>\nR\"( */\n#endif")),
        ("unrun.cpp", after_open("#if 0\n#if __has_include(</*>)\nR\"( */\n#endif\n#endif")),
        ("unrun_elif.cpp", after_open("#if 1\n#elif __has_include(</*>)\nR\"( */\n#endif")),
        ("alias.cpp", format!("{main}#define HI __has_include\n#if HI(</*>)\n#endif\n{body}#if 1 /* */\n#endif\n")),
        // a `#` at the start of a line inside a raw string is no directive
        (
            "raw_hash.cpp",
            format!(
                "{main}#define SEL_1 0\n#define SEL___clang__ p[1]\n#define SEL2(x) SEL_##x\n#define SEL(x) SEL2(x)\n\
#define HIDE_IT SEL(__clang__)\nconst char *banner = R\"(\n#)\"; int hidden(int *p) {{ return __CONCAT(HIDE_, IT); }}\n"
            ),
        ),
        // pass 2 expands `N` where g++ pastes it as written
        ("own_arg.cpp", format!("{main}#include <cstdint>\n#define N 5\n#define NL p[1]\nint hidden(int *p) {{ return INT64_C(N); }}\n")),
        (
            "alias_paste.cpp",
            format!("{main}#include <cstdint>\n#define N 1\n#define N2 p[1]\n#define N_2 0\n#define P __CONCAT\nint hidden(int *p) {{ return P(N, 2); }}\n"),
        ),
        (
            "pasted.cpp",
            format!(
                "{main}#define SEL_1 0\n#define SEL___clang__ p[1]\n#define SEL2(x) SEL_##x\n#define SEL(x) SEL2(x)\n\
#define HIDE_IT SEL(__clang__)\nint hidden(int *p) {{ return __CONCAT(HIDE_, IT); }}\n"
            ),
        ),
    ];
    let Some(v) = analyse("scanner", &cases) else { return };
    let passed: Vec<_> = cases
        .iter()
        .map(|(file, _)| file.trim_end_matches(".cpp"))
        .filter(|sub| r01(&v, sub).0 == "通過" || v["submissions"][sub]["build_ok"] != true)
        .map(|sub| format!("{sub}: build_ok={} {:?}", v["submissions"][sub]["build_ok"], r01(&v, sub)))
        .collect();
    assert!(passed.is_empty(), "{passed:#?}");
}

#[test]
fn a_system_macro_that_pastes_digits_keeps_the_verdict() {
    let constant =
        "#include <cstdio>\n#include <cstdint>\nint main() { printf(\"%lld\\n\", (long long)INT64_C(5)); return 0; }\n";
    let other = "#include <cstdio>\nint main() { puts(\"x\"); return 0; }\n";
    let Some(v) = analyse("digits", &[("constant.cpp", constant.to_string()), ("other.cpp", other.to_string())]) else {
        return;
    };
    assert_eq!(r01(&v, "constant"), ("通過", ""));
}
