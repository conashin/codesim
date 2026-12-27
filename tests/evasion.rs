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
