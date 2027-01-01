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
