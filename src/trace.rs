//! strace output parsing, syscall abstraction and syscall-level behavioural features.
use crate::profile::{ir_similarity, CgProfile};
use crate::sandbox::MARKER_PATH;
use crate::util::{cosine, jaccard, lcs_ratio};
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

#[derive(Clone, Debug)]
pub struct Event {
    pub name: String,
    pub args: String,
    pub injected: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Trace {
    pub events: Vec<Event>,
    /// indices into `events` of syscalls that were intercepted (fault-injected)
    pub violations: Vec<usize>,
    /// files opened for writing (detected and confined, not blocked)
    pub file_writes: Vec<String>,
}

struct Res {
    line: Regex,
    call: Regex,
    resumed: Regex,
    string: Regex,
    write_flags: Regex,
}

fn res() -> &'static Res {
    static R: OnceLock<Res> = OnceLock::new();
    R.get_or_init(|| Res {
        line: Regex::new(r"^(\d+)\s+(.*)$").unwrap(),
        call: Regex::new(r"^([a-z_0-9]+)\((.*)$").unwrap(),
        resumed: Regex::new(r"^<\.\.\. ([a-z_0-9]+) resumed>").unwrap(),
        string: Regex::new(r#""((?:\\.|[^"\\])*)""#).unwrap(),
        write_flags: Regex::new(r"O_WRONLY|O_RDWR|O_CREAT").unwrap(),
    })
}

pub fn parse_trace_text(text: &str) -> Trace {
    let r = res();
    let mut tr = Trace::default();
    let mut pending: HashMap<(u32, String), usize> = HashMap::new();
    // what the sandbox's seccomp filter answers, see sandbox.rs: a `clone3` reported as missing is not
    // something the program did, and what it refuses with EPERM is an interception like the others
    let mut absent = HashSet::new();
    let missing = |name: &str, rest: &str| name == "clone3" && rest.ends_with("= -1 ENOSYS (Function not implemented)");
    // `args` as first printed: the flags and commands tested here all come before any `<unfinished`
    let filtered = |name: &str, args: &str, rest: &str| {
        rest.ends_with("= -1 EPERM (Operation not permitted)")
            && match name {
                "clone" => args.contains("CLONE_UNTRACED"),
                // glibc maps its gconv cache shared and read-only, and reads the file when refused
                "mmap" => {
                    args.contains("MAP_SHARED") && ["MAP_ANONYMOUS", "PROT_WRITE"].iter().any(|f| args.contains(f))
                }
                "fcntl" => true,
                "futex" => !args.contains("_PRIVATE"),
                _ => false,
            }
    };
    for raw in text.lines() {
        let Some(m) = r.line.captures(raw) else { continue };
        let pid: u32 = m[1].parse().unwrap_or(0);
        let rest = &m[2];
        if rest.starts_with("<...") {
            if let Some(rm) = r.resumed.captures(rest) {
                if let Some(idx) = pending.remove(&(pid, rm[1].to_string())) {
                    if missing(&rm[1], rest) {
                        absent.insert(idx);
                    }
                    if rest.ends_with("(INJECTED)") || filtered(&rm[1], &tr.events[idx].args, rest) {
                        tr.events[idx].injected = true;
                        tr.violations.push(idx);
                    }
                }
            }
            continue;
        }
        if rest.starts_with("---") || rest.starts_with("+++") {
            continue;
        }
        let Some(cm) = r.call.captures(rest) else { continue };
        let (name, args) = (cm[1].to_string(), cm[2].to_string());
        if missing(&name, rest) {
            continue;
        }
        let idx = tr.events.len();
        // paths and data are printed in the middle of a line: only its end is strace's to write
        let injected = rest.ends_with("(INJECTED)") || filtered(&name, &args, rest);
        if rest.ends_with("<unfinished ...>") {
            pending.insert((pid, name.clone()), idx);
        } else if injected {
            tr.violations.push(idx);
        }
        if matches!(name.as_str(), "open" | "openat" | "creat") && r.write_flags.is_match(&args) {
            tr.file_writes.push(first_string(&args).unwrap_or_else(|| args.chars().take(60).collect()));
        }
        tr.events.push(Event { name, args, injected });
    }
    if !absent.is_empty() {
        // the indices in `violations` move up past the events taken out
        let mut taken: Vec<usize> = absent.iter().copied().collect();
        taken.sort_unstable();
        for v in &mut tr.violations {
            *v -= taken.partition_point(|&a| a < *v);
        }
        let mut i = 0;
        tr.events.retain(|_| {
            i += 1;
            !absent.contains(&(i - 1))
        });
    }
    tr
}

pub fn parse_trace(path: Option<&Path>) -> Trace {
    match path.and_then(|p| std::fs::read(p).ok()) {
        Some(b) => parse_trace_text(&String::from_utf8_lossy(&b)),
        None => Trace::default(),
    }
}

fn first_string(args: &str) -> Option<String> {
    res().string.captures(args).map(|c| c[1].to_string())
}

fn fd_class(arg0: &str) -> &'static str {
    match arg0.trim() {
        "0" => "stdin",
        "1" => "stdout",
        "2" => "stderr",
        "AT_FDCWD" => "cwd",
        _ => "fd",
    }
}

fn path_class(p: Option<&str>) -> &'static str {
    match p {
        None => "?",
        Some("") => "self",
        Some(p) if p.starts_with("/dev/") => "dev",
        Some(p) if p.starts_with("/proc") || p.starts_with("/sys") => "proc",
        Some(p) if ["/lib", "/usr/lib", "/usr/local/lib", "/etc/ld.so"].iter().any(|x| p.starts_with(x)) => "lib",
        Some(p) if p.starts_with("/usr") || p.starts_with("/etc") => "sys",
        Some(p) if !p.starts_with('/') => "local",
        _ => "other",
    }
}

const FD_FIRST: &[&str] = &[
    "read",
    "write",
    "pread64",
    "pwrite64",
    "readv",
    "writev",
    "close",
    "fstat",
    "lseek",
    "ioctl",
    "fcntl",
    "fstatfs",
    "ftruncate",
    "dup",
    "dup2",
    "dup3",
    "newfstatat",
    "statx",
    "fsync",
    "getdents64",
    "fadvise64",
    "poll",
];
const PATH_FIRST: &[&str] = &[
    "open",
    "openat",
    "creat",
    "access",
    "faccessat",
    "faccessat2",
    "stat",
    "lstat",
    "readlink",
    "readlinkat",
    "execve",
];

/// Map one syscall to a token: name + coarse argument class (no addresses / pids / sizes).
pub fn abstract_event(ev: &Event) -> String {
    let (n, a) = (ev.name.as_str(), ev.args.as_str());
    let fs = first_string(a);
    let mut tok = if PATH_FIRST.contains(&n) {
        format!("{n}:{}", path_class(fs.as_deref()))
    } else if FD_FIRST.contains(&n) {
        let mut cls = fd_class(a.split(',').next().unwrap_or(""));
        if cls == "cwd" {
            cls = path_class(fs.as_deref());
        }
        format!("{n}:{cls}")
    } else if n == "mmap" {
        if a.contains("MAP_ANONYMOUS") {
            "mmap:anon".into()
        } else {
            "mmap:file".into()
        }
    } else {
        n.to_string()
    };
    if ev.injected {
        tok.push_str(":BLOCKED");
    }
    tok
}

pub fn tokens_of(tr: &Trace) -> Vec<String> {
    tr.events.iter().map(abstract_event).collect()
}

fn strip_exit(mut v: Vec<String>) -> Vec<String> {
    while matches!(v.last().map(String::as_str), Some("exit_group" | "exit")) {
        v.pop();
    }
    v
}

/// Tokens of the program's own behaviour. Primary: cut at the start-of-program marker syscall.
/// Fallback: remove the prefix shared with an empty baseline program. Returns (tokens, cut mode).
pub fn core_tokens(tr: &Trace, baseline: &[String]) -> (Vec<String>, &'static str) {
    let marker = format!("\"{MARKER_PATH}\"");
    if let Some(i) = tr.events.iter().position(|e| e.name.contains("access") && e.args.contains(&marker)) {
        return (strip_exit(tr.events[i + 1..].iter().map(abstract_event).collect()), "起始標記");
    }
    let toks = tokens_of(tr);
    let base = strip_exit(baseline.to_vec());
    let i = toks.iter().zip(&base).take_while(|(a, b)| a == b).count();
    (strip_exit(toks[i..].to_vec()), "基準程式前綴")
}

/// Run-length collapse with a log2 bucket: `write:stdout` ×1000 -> `write:stdout*9`.
pub fn compress(toks: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        let mut j = i;
        while j < toks.len() && toks[j] == toks[i] {
            j += 1;
        }
        let n = j - i;
        out.push(if n == 1 { toks[i].clone() } else { format!("{}*{}", toks[i], (n as f64).log2() as u32) });
        i = j;
    }
    out
}

pub fn ngrams(seq: &[String], n: usize) -> HashSet<u64> {
    if seq.is_empty() {
        return HashSet::new();
    }
    if seq.len() < n {
        return [crate::util::fnv(seq.iter())].into_iter().collect();
    }
    seq.windows(n).map(|w| crate::util::fnv(w.iter())).collect()
}

/// Behaviour of one submission across all test inputs.
#[derive(Clone, Debug, Default)]
pub struct BehaviourProfile {
    /// false when the submission did not build (or was never executed)
    pub ok: bool,
    /// test -> run-length compressed core tokens
    pub comp: HashMap<String, Vec<String>>,
    /// test -> normalised stdout (None = crashed)
    pub outputs: HashMap<String, Option<Vec<u8>>>,
    pub correct: HashMap<String, Option<bool>>,
    pub hist: HashMap<String, f64>,
    pub grams: HashSet<u64>,
    /// mutant -> (status, signal, output hash)
    pub mut_class: HashMap<String, (String, String, u64)>,
    pub cg: Option<CgProfile>,
}

#[derive(Clone, Debug, Default)]
pub struct DynScores {
    /// only the metrics that could be measured, all in [0, 1]
    pub metrics: BTreeMap<&'static str, f64>,
    /// original tests both got wrong with identical output
    pub shared_wrong: usize,
}

/// None when either side has no behaviour at all.
pub fn dynamic_similarity(
    a: &BehaviourProfile,
    b: &BehaviourProfile,
    tests: &[String],
    mutants: &[String],
) -> Option<DynScores> {
    if !(a.ok && b.ok) {
        return None;
    }
    let none = Vec::new();
    let ratios: Vec<f64> = tests
        .iter()
        .chain(mutants)
        .map(|t| lcs_ratio(a.comp.get(t).unwrap_or(&none), b.comp.get(t).unwrap_or(&none)))
        .collect();
    let (mut same_out, mut shared_wrong) = (0usize, 0usize);
    for t in tests {
        let (Some(Some(oa)), Some(Some(ob))) = (a.outputs.get(t), b.outputs.get(t)) else { continue };
        if oa == ob {
            same_out += 1;
            let wrong = |p: &BehaviourProfile| p.correct.get(t) == Some(&Some(false));
            if wrong(a) && wrong(b) {
                shared_wrong += 1;
            }
        }
    }
    let frac = |n: usize, of: usize| if of == 0 { 0.0 } else { n as f64 / of as f64 };
    let mut m = BTreeMap::new();
    m.insert("sys_ngram", jaccard(&a.grams, &b.grams));
    m.insert("sys_hist", cosine(&a.hist, &b.hist, true));
    m.insert("sys_seq", if ratios.is_empty() { 0.0 } else { ratios.iter().sum::<f64>() / ratios.len() as f64 });
    m.insert("io_equiv", frac(same_out, tests.len()));
    if !mutants.is_empty() {
        let same = mutants.iter().filter(|t| a.mut_class.get(*t) == b.mut_class.get(*t)).count();
        m.insert("quirk", frac(same, mutants.len()));
    }
    if let (Some(ca), Some(cb)) = (&a.cg, &b.cg) {
        if ca.ok && cb.ok {
            m.insert("api", cosine(&ca.api, &cb.api, true));
            m.insert("ir", ir_similarity(ca.ir_user, cb.ir_user));
        }
    }
    Some(DynScores { metrics: m, shared_wrong })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"10  execve("./prog", ["./prog"], 0x7ffe /* 3 vars */) = 0
10  openat(AT_FDCWD, "/lib/x86_64-linux-gnu/libc.so.6", O_RDONLY|O_CLOEXEC) = 3
10  access("/codesim-marker", F_OK) = -1 ENOENT (No such file or directory)
10  read(0, "3\n", 4096) = 2
10  socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = -1 EPERM (Operation not permitted) (INJECTED)
10  clone3({flags=CLONE_VM}, 88 <unfinished ...>
10  <... clone3 resumed>) = -1 EPERM (Operation not permitted) (INJECTED)
10  openat(AT_FDCWD, "/tmp/leak.txt", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3
10  write(1, "x", 1) = 1
10  write(1, "x", 1) = 1
10  exit_group(0) = ?
10  +++ exited with 0 +++
"#;

    #[test]
    fn answers_of_the_seccomp_filter() {
        let tr = parse_trace_text(
            r#"10  clone3({flags=CLONE_VM}, 88) = -1 ENOSYS (Function not implemented)
10  clone3({flags=CLONE_VM}, 88 <unfinished ...>
11  write(1, "x", 1) = 1
10  <... clone3 resumed>) = -1 ENOSYS (Function not implemented)
10  socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = -1 EPERM (Operation not permitted) (INJECTED)
10  clone(child_stack=NULL, flags=CLONE_UNTRACED|SIGCHLD) = -1 EPERM (Operation not permitted)
10  clone(child_stack=NULL, flags=CLONE_UNTRACED|SIGCHLD <unfinished ...>
10  <... clone resumed>) = -1 EPERM (Operation not permitted)
"#,
        );
        let names: Vec<&str> = tr.events.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["write", "socket", "clone", "clone"]);
        assert_eq!(tr.violations, [1, 2, 3]);
        assert!(tr.violations.iter().all(|&v| tr.events[v].injected));
    }

    #[test]
    fn refusals_by_argument_are_interceptions() {
        let tr = parse_trace_text(
            r#"10  mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0) = -1 EPERM (Operation not permitted)
10  mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED, 3, 0) = -1 EPERM (Operation not permitted)
10  mmap(NULL, 26998, PROT_READ, MAP_SHARED, 3, 0) = -1 EPERM (Operation not permitted)
10  fcntl(3, F_SETLK, {l_type=F_RDLCK, l_whence=SEEK_SET, l_start=1, l_len=1}) = -1 EPERM (Operation not permitted)
10  fcntl(3, F_OFD_GETLK <unfinished ...>
11  futex(0x55, FUTEX_WAKE_PRIVATE, 1) = 0
10  <... fcntl resumed>, {l_type=F_RDLCK}) = -1 EPERM (Operation not permitted)
10  futex(0x55, FUTEX_WAKE, 1) = -1 EPERM (Operation not permitted)
10  fcntl(3, F_GETFL) = 0x8000 (flags O_RDONLY|O_LARGEFILE)
10  mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7f0000000000
"#,
        );
        // the read-only shared mapping is what glibc tries for its gconv cache: not an interception
        assert_eq!(tr.violations, [0, 1, 3, 4, 6]);
        assert_eq!(tr.events.len(), 9);
    }

    /// Paths and data are the program's choice: text in them says nothing about what strace did.
    #[test]
    fn what_a_program_passes_cannot_hide_or_fake_an_interception() {
        let tr = parse_trace_text(
            r#"10  unlink("<unfinished ...>") = -1 EPERM (Operation not permitted) (INJECTED)
10  mkdir("a <unfinished ...>", 0700) = -1 EPERM (Operation not permitted) (INJECTED)
10  write(1, "(INJECTED)", 10) = 10
10  write(1, "<unfinished ...>", 16) = 16
10  read(0, "= -1 EPERM (Operation not permitted) (INJECTED)", 100) = 47
10  mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0) = -1 EPERM (Operation not permitted)
10  openat(AT_FDCWD, "= -1 EPERM", O_RDONLY) = -1 ENOENT (No such file or directory)
"#,
        );
        assert_eq!(tr.violations, [0, 1, 5]);
        assert_eq!(tr.events.iter().filter(|e| e.injected).count(), 3);
    }

    #[test]
    fn parse_and_cut() {
        let tr = parse_trace_text(SAMPLE);
        assert_eq!(tr.violations.len(), 2);
        assert_eq!(tr.file_writes, vec!["/tmp/leak.txt"]);
        let (core, mode) = core_tokens(&tr, &[]);
        assert_eq!(mode, "起始標記");
        assert_eq!(
            core,
            ["read:stdin", "socket:BLOCKED", "clone3:BLOCKED", "openat:other", "write:stdout", "write:stdout"]
        );
        assert_eq!(compress(&core).last().unwrap(), "write:stdout*1");
    }

    #[test]
    fn dynamic_scores_and_shared_wrong() {
        let mut a = BehaviourProfile { ok: true, ..Default::default() };
        a.outputs.insert("01".into(), Some(b"7".to_vec()));
        a.correct.insert("01".into(), Some(false));
        a.hist.insert("write:stdout".into(), 2.0);
        let b = a.clone();
        let d = dynamic_similarity(&a, &b, &["01".into()], &[]).unwrap();
        assert_eq!(d.shared_wrong, 1);
        assert_eq!(d.metrics["io_equiv"], 1.0);
        assert!(!d.metrics.contains_key("quirk") && !d.metrics.contains_key("api"));
        assert!(dynamic_similarity(&a, &BehaviourProfile::default(), &[], &[]).is_none());
    }

    #[test]
    fn many_calls_taken_out_of_a_trace_stay_fast() {
        const N: usize = 300_000;
        // every `clone3` that the filter reports as missing is dropped, and the indices move up
        let tr = crate::util::within(60, || {
            let one = "10  clone3({flags=CLONE_VM}, 88 <unfinished ...>\n\
                       11  kill(5, 0) = -1 EPERM (Operation not permitted) (INJECTED)\n\
                       10  <... clone3 resumed>) = -1 ENOSYS (Function not implemented)\n";
            parse_trace_text(&one.repeat(N))
        });
        assert_eq!(tr.violations, (0..N).collect::<Vec<_>>());
        assert!(tr.events.len() == N && tr.events.iter().all(|e| e.name == "kill" && e.injected));
    }
}
