//! `--base`: code given to everyone must not make independent submissions look alike.
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SKELETON: &str = r#"#include <cstdio>
#include <cstdlib>
struct Node { int value; Node *next; };
Node *push(Node *head, int value) {
    Node *n = (Node *)malloc(sizeof(Node));
    n->value = value;
    n->next = head;
    return n;
}
void release(Node *head) {
    while (head != nullptr) {
        Node *next = head->next;
        free(head);
        head = next;
    }
}
Node *read_list() {
    Node *head = nullptr;
    int value;
    while (scanf("%d", &value) == 1) head = push(head, value);
    return head;
}
void print_list(const Node *head) {
    for (const Node *p = head; p != nullptr; p = p->next) printf("%d ", p->value);
    printf("\n");
}
long solve(Node *head) {
    // write your answer here
    return 0;
}
int main() {
    Node *head = read_list();
    print_list(head);
    printf("%ld\n", solve(head));
    release(head);
    return 0;
}
"#;

const LARGEST: &str = "    long best = head ? head->value : 0;
    int seen = 0;
    for (Node *p = head; p; p = p->next) {
        if (p->value > best) best = p->value;
        seen++;
    }
    if (seen > 100) best = best * 2 + seen;
    return best;
";
/// `LARGEST` with other names and two statements swapped.
const LARGEST_COPY: &str = "    int cnt = 0;
    long mx = head ? head->value : 0;
    for (Node *cur = head; cur; cur = cur->next) {
        if (cur->value > mx) mx = cur->value;
        cnt++;
    }
    if (cnt > 100) mx = mx * 2 + cnt;
    return mx;
";
const DIGITS: &str = "    long total = 0;
    while (head != nullptr) {
        int v = abs(head->value);
        do { total += v % 10; v /= 10; } while (v != 0);
        head = head->next;
    }
    return total;
";
const RECURSIVE: &str = "    if (!head) return 1;
    switch (head->value & 3) {
        case 0: return solve(head->next) ^ 5;
        case 1: return 3 - solve(head->next);
        default: break;
    }
    return solve(head->next) + 7 * (long)head->value;
";

fn answer(body: &str) -> String {
    SKELETON.replace("    // write your answer here\n    return 0;\n", body)
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str, files: &[(&str, &str)]) -> Dir {
        let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("base-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for (rel, code) in files {
            let p = d.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, code).unwrap();
        }
        Dir(d)
    }

    fn codesim(&self, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_codesim"))
            .current_dir(&self.0)
            .args(["subs", "--static-only", "--no-lint", "--allow-unprivileged", "--json", "o.json"])
            .args(extra)
            .env("HOME", Path::new(env!("CARGO_TARGET_TMPDIR")))
            .output()
            .unwrap()
    }

    fn json(&self, extra: &[&str]) -> Value {
        let out = self.codesim(extra);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&fs::read(self.0.join("o.json")).unwrap()).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pair<'a>(v: &'a Value, a: &str, b: &str) -> &'a Value {
    v["pairs"].as_array().unwrap().iter().find(|p| p["a"] == a && p["b"] == b).unwrap()
}

fn class(name: &str, base: &str) -> Dir {
    let subs = [LARGEST, LARGEST_COPY, DIGITS, RECURSIVE].map(answer);
    Dir::new(
        name,
        &[
            ("subs/a.cpp", &subs[0]),
            ("subs/a_copy.cpp", &subs[1]),
            ("subs/b.cpp", &subs[2]),
            ("subs/c.cpp", &subs[3]),
            ("subs/untouched.cpp", SKELETON),
            ("base.cpp", base),
        ],
    )
}

const INDEPENDENT: [(&str, &str); 3] = [("a", "b"), ("a", "c"), ("b", "c")];

#[test]
fn only_the_copy_stands_out_without_the_common_code() {
    let d = class("copy", SKELETON);
    let before = d.json(&[]);
    let after = d.json(&["--base", "base.cpp"]);
    assert!(before["base"].is_null());
    if after["libclang"] == "ok" {
        assert!(after["base"]["note"].is_null(), "{}", after["base"]);
    }
    let score = |v: &Value, a: &str, b: &str| pair(v, a, b)["static"].as_f64().unwrap();
    for (a, b) in INDEPENDENT {
        assert!(score(&before, a, b) > 0.5, "{a}-{b}: {}", pair(&before, a, b));
        assert!(score(&after, a, b) < 0.3, "{a}-{b}: {}", pair(&after, a, b));
    }
    let first = &after["pairs"][0];
    assert_eq!((&first["a"], &first["b"]), (&"a".into(), &"a_copy".into()));
    assert!(first["static"].as_f64().unwrap() > 0.7, "{first}");
    // the regions show the answer, lines 28 to 35, not the skeleton around it
    for r in first["regions"].as_array().unwrap() {
        assert!(r["a_lines"][0].as_u64().unwrap() >= 27 && r["a_lines"][1].as_u64().unwrap() <= 37, "{r}");
    }

    let untouched = pair(&after, "a", "untouched");
    assert_eq!(untouched["static"], 0.0);
    assert!(untouched["notes"].to_string().contains("扣除共用程式碼後"), "{untouched}");
    let s = &after["submissions"]["untouched"];
    assert_eq!(s["tokens"], s["common_tokens"]);
}

#[test]
fn common_code_that_does_not_compile_disables_the_compiled_metrics() {
    let d = class("broken", &SKELETON.replace("    // write your answer here\n    return 0;\n", "    ...\n"));
    let v = d.json(&["--base", "base.cpp"]);
    assert!(v["base"]["note"].as_str().unwrap().contains("無法單獨編譯"));
    let p = pair(&v, "a", "a_copy");
    let metrics: Vec<&String> = p["static_metrics"].as_object().unwrap().keys().collect();
    assert_eq!(metrics, ["feature", "gst", "text", "token_ngram", "winnow"]);
    for (a, b) in INDEPENDENT {
        assert!(pair(&v, a, b)["static"].as_f64().unwrap() < 0.3, "{}", pair(&v, a, b));
    }
}

#[test]
fn python_common_code_may_be_a_directory() {
    let base =
        "import sys\ndef read_numbers():\n    data = sys.stdin.read().split()\n    return [int(x) for x in data]\n\
def show(values):\n    for v in values:\n        print(v, end=' ')\n    print()\n";
    let a = format!("{base}nums = read_numbers()\nbest = nums[0]\nfor n in nums:\n    if n > best:\n        best = n\nshow([best])\n");
    let b = format!(
        "{base}t = 0\nwhile True:\n    t += 1\n    if t * t >= len(read_numbers()): break\nshow([t // 2, -t])\n"
    );
    let d = Dir::new("python", &[("subs/a.py", &a), ("subs/b.py", &b), ("given/lib.py", base)]);
    let score = |v: &Value| pair(v, "a", "b")["static_metrics"]["gst"].as_f64().unwrap();
    assert!(score(&d.json(&[])) > 0.5);
    assert_eq!(score(&d.json(&["--base", "given"])), 0.0);
}

#[test]
fn unusable_common_code_is_an_error() {
    let d = class("errors", SKELETON);
    fs::write(d.0.join("base.py"), "print(1)\n").unwrap();
    fs::write(d.0.join("empty.cpp"), "// nothing\n").unwrap();
    fs::write(d.0.join("base.txt"), "text\n").unwrap();
    for (path, message) in [
        ("missing.cpp", "找不到共用程式碼"),
        ("base.txt", "不支援的共用程式碼"),
        ("base.py", "語言相同"),
        ("empty.cpp", "沒有任何內容"),
    ] {
        let out = d.codesim(&["--base", path]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains(message), "{path}: {err}");
    }
}

/// The copied answer written where a regex cleaner does not look.
fn hidden(body: &str, junk: &str) -> Vec<(&'static str, String)> {
    let one = body.replace('\n', " ");
    let define = |how: &str| format!("{how} SOLVE_BODY {one}\n{}", answer(&format!("{junk}    SOLVE_BODY\n")));
    // `opener` is code to the compiler and the start of a comment to a cleaner that misreads it
    let fake = |opener: &str| answer(&format!("    {opener}\n{junk}{body}    // */\n"));
    let top = |lines: &str| format!("{lines}\n{}", answer(&format!("{junk}{body}")));
    vec![
        ("macro", define("#define")),
        ("comment-inside", define("#/**/define")),
        ("comment-before", define("/*\n*/#define")),
        ("comment-after", define("#define/**/")),
        ("formfeed", define("#\x0cdefine")),
        ("digraph", define("%:define")),
        ("trigraph", define("??=define")),
        (
            "pasted",
            format!(
                "#define RUN(a) a##_BODY\n#define SOLVE_BODY {one}\n{}",
                answer(&format!("{junk}    RUN(SOLVE)\n"))
            ),
        ),
        ("raw", fake("const char *q = R\"(\" /* )\"; (void)q;")),
        ("splice", fake("const char *q = \"a\\\n/*\"; (void)q;")),
        ("splice-space", fake("const char *q = \"a\\ \n/*\"; (void)q;")),
        ("splice-trigraph", fake("const char *q = \"a??/\n/*\"; (void)q;")),
        ("escape-trigraph", fake("const char *q = \"??/\" /* \"; (void)q;")),
        ("comment-end", answer(&format!("    /* x *??/\n/\n{junk}{body}    /* */\n"))),
        ("lone-cr", answer(&format!("{junk}    // x\r{}", body.replace('\n', "\r")))),
        ("not-raw", top("#define $R\nstatic const char *q0 = $R\"(\";")),
        ("trigraph-comment", top("// x ??/\nR\"(")),
        ("defparen", answer(&format!("{junk}    /*\n#define F( */ {one} /*) */\n"))),
        ("header-raw", answer(&format!("#if 0\n#include <R\"(>\n#endif\n{junk}{body}"))),
        ("has-include-raw", answer(&format!("#if __has_include(<R\"(>)\n#endif\n{junk}{body}"))),
        ("header-comment", answer(&format!("#if 0\n#include </*>\n#endif\n{junk}{body}    // */\n"))),
        ("ucn-name", format!("#define \\u00e9 {one}\n{}", answer(&format!("{junk}    \\u00e9\n")))),
        (
            "system-paste",
            format!("#define SOLVE_BODY {one}\n{}", answer(&format!("{junk}    __CONCAT(SOLVE, _BODY)\n"))),
        ),
        ("less-than", answer(&format!("#if 1 < 2 //> /*\n#endif\n{junk}{body}    // */\n"))),
        (
            "other-branch",
            format!(
                "#define SOLVE_BODY {one}\n{}",
                answer(&format!("{junk}#line 100\n#ifdef __clang__\n    return 0;\n#else\n    SOLVE_BODY\n#endif\n"))
            ),
        ),
    ]
}

/// Enough of its own to get past "almost nothing is left".
const PADDING: &str = "    unsigned mask = 5u ^ 9u;\n    (void)mask;\n";

/// The static score and verdict of `a` against `copy`, among two unrelated answers.
fn against_largest(name: &str, ext: &str, base: &str, subs: [&str; 4], extra: &[(&str, &str)]) -> Value {
    let paths = ["a", "a_hidden", "b", "c"].map(|s| format!("subs/{s}.{ext}"));
    let base_path = format!("base.{ext}");
    let mut files: Vec<(&str, &str)> = paths.iter().map(String::as_str).zip(subs).collect();
    files.push((&base_path, base));
    files.extend_from_slice(extra);
    let d = Dir::new(name, &files);
    d.json(&["--base", &base_path])
}

#[test]
fn a_copy_hidden_from_the_tokenizer_is_still_found() {
    let (a, b, c) = (answer(LARGEST), answer(DIGITS), answer(RECURSIVE));
    for (junk_name, junk) in [("bare", ""), ("padded", PADDING)] {
        for (way, copy) in hidden(LARGEST, junk) {
            let name = format!("hidden-{way}-{junk_name}");
            let v = against_largest(&name, "cpp", SKELETON, [&a, &copy, &b, &c], &[]);
            let p = pair(&v, "a", "a_hidden");
            assert_eq!(v["submissions"]["a_hidden"]["build_ok"], true, "{way} {junk_name}");
            assert!(p["static"].as_f64().unwrap() > 0.7, "{way} {junk_name}: {p}");
            assert_ne!(p["verdict"], "正常", "{way} {junk_name}: {p}");
        }
    }
}

/// A comment left open in a header nothing includes hides no other file.
#[test]
fn an_unused_header_hides_nothing() {
    let (a, b, c) = (answer(LARGEST), answer(DIGITS), answer(RECURSIVE));
    let copy = answer(&format!("{LARGEST}    // */\n"));
    let d = Dir::new(
        "header",
        &[
            ("subs/a/m.cpp", &a),
            ("subs/a_hidden/a.h", "/*\n"),
            ("subs/a_hidden/m.cpp", &copy),
            ("subs/b/m.cpp", &b),
            ("subs/c/m.cpp", &c),
            ("base.cpp", SKELETON),
        ],
    );
    let v = d.json(&["--base", "base.cpp"]);
    let p = pair(&v, "a", "a_hidden");
    assert!(p["static"].as_f64().unwrap() > 0.7, "{p}");
}

#[test]
fn macros_that_nothing_uses_are_not_compared() {
    let templates = "#define REP(i, n) for (int i = 0; i < (int)(n); ++i)\n\
        #define FOR(i, a, b) for (int i = (a); i <= (b); ++i)\n#define ALL(x) (x).begin(), (x).end()\n\
        #define CHMAX(a, b) do { if ((b) > (a)) (a) = (b); } while (0)\n\
        #define CHMIN(a, b) do { if ((b) < (a)) (a) = (b); } while (0)\n\
        #define LOWBIT(x) ((x) & -(x))\n#define MID(l, r) ((l) + ((r) - (l)) / 2)\n\
        #define CAT(a, b) a##b\n#define LOG(f, ...) fprintf(stderr, f, ##__VA_ARGS__)\n";
    let [a, h] = [DIGITS, RECURSIVE].map(|body| format!("{templates}{}", answer(body)));
    let (b, c) = (answer(LARGEST), answer(LARGEST_COPY));
    let v = against_largest("unused", "cpp", SKELETON, [&a, &h, &b, &c], &[]);
    let p = pair(&v, "a", "a_hidden");
    assert!(p["static"].as_f64().unwrap() < 0.3, "{p}");
}

/// One line in front of a given block changes what the block compiles to, which is not the students'
/// own work: such a pair stays at 0 and is only marked for a look.
#[test]
fn a_given_block_wrapped_by_a_short_answer_scores_nothing() {
    let skeleton = "#include <iostream>\nusing namespace std;\nint main() {\n    int t;\n    cin >> t;\n\
        BLANK\n    {\n        int n;\n        cin >> n;\n        int best = 0;\n\
        for (int i = 0; i < n; ++i) {\n            int v;\n            cin >> v;\n\
        if (v > best) best = v;\n        }\n        cout << best << endl;\n    }\n    return 0;\n}\n";
    let fill = |line: &str| skeleton.replace("BLANK", line);
    let (a, other) = (fill("    while (t-- > 0)"), fill("    for (; t; --t)"));
    let d =
        Dir::new("wrapped", &[("subs/a.cpp", &a), ("subs/b.cpp", &a), ("subs/c.cpp", &other), ("base.cpp", &fill(""))]);
    let v = d.json(&["--base", "base.cpp"]);
    let p = pair(&v, "a", "b");
    assert_eq!((&p["static"], &p["verdict"]), (&0.0.into(), &"正常".into()), "{p}");
    if v["libclang"] == "ok" {
        assert!(p["notes"].to_string().contains("請人工確認"), "{p}");
    }
}

/// Two answers too short to mean anything stay that way, although the compiler makes something of them.
#[test]
fn trivial_answers_are_not_matched_with_each_other() {
    for (i, body) in ["    return 1;\n", "    return head != nullptr;\n", "    return head ? head->value : 0;\n"]
        .into_iter()
        .enumerate()
    {
        let (a, other) = (answer(body), answer(DIGITS));
        let d = Dir::new(
            &format!("trivial-{i}"),
            &[("subs/a.cpp", &a), ("subs/b.cpp", &a), ("subs/c.cpp", &other), ("base.cpp", SKELETON)],
        );
        let v = d.json(&["--base", "base.cpp"]);
        assert_eq!(pair(&v, "a", "b")["static"], 0.0, "{body}: {}", pair(&v, "a", "b"));
    }
}

#[test]
fn gaps_too_short_for_an_n_gram_do_not_make_answers_alike() {
    let skeleton = "#include <cstdio>\n\
        int f(int x) {\n    return\n        ONE\n        ;\n}\n\
        int g(int x) {\n    return\n        TWO\n        ;\n}\n\
        int h(int x) {\n    return\n        THREE\n        ;\n}\n\
        int main() {\n    int v = 0;\n    while (scanf(\"%d\", &v) == 1) printf(\"%d\\n\", f(g(h(v))));\n    return 0;\n}\n";
    let fill = |gaps: [&str; 3]| skeleton.replace("ONE", gaps[0]).replace("TWO", gaps[1]).replace("THREE", gaps[2]);
    let (a, b) = (fill(["x * x", "x % 7", "x > 100"]), fill(["-x + 3", "x << 2", "!x - 1"]));
    let base = fill(["0", "0", "0"]);
    let d = Dir::new("blank", &[("subs/a.cpp", &a), ("subs/b.cpp", &b), ("base.cpp", &base)]);
    let v = d.json(&["--base", "base.cpp"]);
    let p = pair(&v, "a", "b");
    assert_ne!(p["static_metrics"]["token_ngram"], 1.0, "{p}");
}

#[test]
fn common_code_must_be_apart_from_the_submissions() {
    let d = class("overlap", SKELETON);
    fs::create_dir_all(d.0.join("subs/dir")).unwrap();
    fs::write(d.0.join("subs/dir/given.cpp"), SKELETON).unwrap();
    for path in ["subs", ".", "subs/a.cpp", "subs/dir"] {
        let out = d.codesim(&["--base", path]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains("不能與提交資料夾重疊"), "{path}: {err}");
    }
}
