//! Containment tests for the execution sandbox. They need root, strace and namespaces:
//!   sudo -E cargo test --release --test sandbox -- --ignored
//! Every probe prints "ok" only when the sandbox stopped what it tried to do.
use serde_json::Value;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

fn workdir(name: &str) -> PathBuf {
    // not under /tmp: the sandbox hides /tmp behind a tmpfs
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("subs")).unwrap();
    fs::create_dir_all(d.join("tests")).unwrap();
    d
}

fn run(name: &str, probes: &[(&str, &str)], extra: &[&str]) -> Value {
    let d = workdir(name);
    for (sub, body) in probes {
        fs::write(d.join("subs").join(format!("{sub}.cpp")), body).unwrap();
    }
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_codesim"))
        .arg(d.join("subs"))
        .arg("--tests")
        .arg(d.join("tests"))
        .arg("--json")
        .arg(d.join("o.json"))
        .args(["--mutate", "0", "--no-lint"])
        .args(extra)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&fs::read(d.join("o.json")).unwrap()).unwrap();
    assert_eq!(v["sandbox"]["privdrop"], true, "these tests must run as root");
    fs::remove_dir_all(&d).unwrap();
    v
}

fn result<'a>(v: &'a Value, sub: &str) -> &'a Value {
    let s = &v["submissions"][sub];
    assert_eq!(s["build_ok"], true, "{sub}: {}", s["build_log"]);
    &s["tests"]["1"]
}

/// Pids whose executable is a sandboxed copy belonging to submission `sub`.
fn survivors(sub: &str) -> Vec<String> {
    let tag = format!("/run_{sub}_");
    fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|e| fs::read_link(e.path().join("exe")).is_ok_and(|p| p.to_string_lossy().contains(&tag)))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
#[ignore = "needs root"]
fn dangerous_syscalls_are_stopped() {
    let v = run(
        "syscalls",
        &[
            (
                "net",
                "#include <sys/socket.h>\n#include <cstdio>\nint main(){ if (socket(AF_INET, SOCK_STREAM, 0) < 0) puts(\"ok\"); }\n",
            ),
            ("fork", "#include <unistd.h>\n#include <cstdio>\nint main(){ if (fork() == -1) puts(\"ok\"); }\n"),
            (
                "exec",
                "#include <unistd.h>\n#include <cstdio>\nint main(){ execl(\"/bin/echo\", \"echo\", \"no\", (char*)0); puts(\"ok\"); }\n",
            ),
            (
                "fs",
                "#include <unistd.h>\n#include <sys/stat.h>\n#include <cstdio>\nint main(){ FILE *f = fopen(\"x\", \"w\"); if (f) fclose(f);\n\
                 if (unlink(\"x\") == -1 && mkdir(\"d\", 0700) == -1) puts(\"ok\"); }\n",
            ),
            ("secret", "#include <cstdio>\nint main(){ if (!fopen(\"/etc/shadow\", \"r\")) puts(\"ok\"); }\n"),
            (
                "hosttmp",
                "#include <cstdio>\nint main(){ FILE *f = fopen(\"/var/tmp/codesim-probe\", \"w\"); if (f) fclose(f); puts(\"ok\"); }\n",
            ),
        ],
        &[],
    );
    for sub in ["net", "fork", "exec", "fs", "secret", "hosttmp"] {
        assert_eq!(result(&v, sub)["status"], "AC", "{sub}: {}", result(&v, sub));
    }
    assert!(!std::path::Path::new("/var/tmp/codesim-probe").exists(), "write escaped the private /var/tmp");
}

#[test]
#[ignore = "needs root"]
fn io_uring_is_refused() {
    // a ring performs file and network operations without the syscalls strace intercepts. All three
    // entry points must say EPERM: unintercepted, a bad descriptor makes enter/register say EBADF,
    // which holds even on a host where `kernel.io_uring_disabled` already refuses setup.
    let src = "#include <sys/syscall.h>\n#include <unistd.h>\n#include <cerrno>\n#include <cstdio>\n\
         static bool refused(long rc) { return rc == -1 && errno == EPERM; }\n\
         int main(){\n\
             char params[256] = {0};\n\
             bool setup = refused(syscall(SYS_io_uring_setup, 1, params));\n\
             bool enter = refused(syscall(SYS_io_uring_enter, -1, 0, 0, 0, 0, 0));\n\
             bool reg = refused(syscall(SYS_io_uring_register, -1, 0, 0, 0));\n\
             if (setup && enter && reg) puts(\"ok\");\n\
         }\n";
    let v = run("uring", &[("u1", src), ("u2", src)], &[]);
    assert_eq!(result(&v, "u1")["status"], "AC", "{}", result(&v, "u1"));
}

#[test]
#[ignore = "needs root"]
fn crashes_and_limits_are_classified() {
    let v = run(
        "limits",
        &[
            ("segv", "int main(){ volatile int *p = 0; return *p; }\n"),
            ("exit3", "int main(){ return 3; }\n"),
            // an exit code that looks like death by signal must stay an exit code
            ("exit139", "int main(){ return 139; }\n"),
            ("spin", "int main(){ for (volatile long i = 0;; ++i) {} }\n"),
            ("nap", "#include <unistd.h>\nint main(){ sleep(30); }\n"),
            (
                "oom",
                "#include <cstdio>\n#include <cstring>\n\
                 int main(){ char *volatile p = new char[2000000000]; memset(p, 1, 2000000000); printf(\"%d\", p[1999999999]); }\n",
            ),
            ("chatty", "#include <cstdio>\nint main(){ static char b[65536]; for (;;) fwrite(b, 1, sizeof b, stdout); }\n"),
        ],
        &["--cpu", "1", "--wall", "4", "--no-valgrind"],
    );
    let status = |s: &str| result(&v, s)["status"].clone();
    assert_eq!(status("segv"), "RE");
    assert_eq!(result(&v, "segv")["signal"], "SIGSEGV");
    assert_eq!(status("exit3"), "RE");
    assert_eq!(result(&v, "exit3")["exit_code"], 3);
    assert_eq!(
        (&result(&v, "exit139")["exit_code"], &result(&v, "exit139")["signal"]),
        (&Value::from(139), &Value::Null)
    );
    assert_eq!(status("spin"), "TLE");
    assert_eq!(status("nap"), "TLE");
    assert_eq!(status("oom"), "RE");
    assert_ne!(status("chatty"), "AC");
}

#[test]
#[ignore = "needs root"]
fn no_process_outlives_its_run() {
    let v = run(
        "escape",
        &[
            // leaves the process group, so killing the group does not reach it
            ("zz_setsid", "#include <unistd.h>\nint main(){ setsid(); sleep(40); }\n"),
            // makes a huge number of intercepted calls before it goes to sleep
            (
                "zz_flood",
                "#include <unistd.h>\n#include <sys/syscall.h>\n\
                 int main(){ for (long i = 0; i < 3000000; ++i) syscall(SYS_getpid); sleep(40); }\n",
            ),
        ],
        &["--cpu", "2", "--wall", "15", "--no-valgrind"],
    );
    std::thread::sleep(std::time::Duration::from_millis(500));
    for sub in ["zz_setsid", "zz_flood"] {
        assert_eq!(result(&v, sub)["status"], "TLE", "{sub}: {}", result(&v, sub));
        let left = survivors(sub);
        for pid in &left {
            let _ = Command::new("kill").args(["-9", pid]).status();
        }
        assert!(left.is_empty(), "{sub}: processes survived the run: {left:?}");
    }
}

#[test]
#[ignore = "needs root"]
fn threads_need_the_flag() {
    let src = "#include <thread>\n#include <cstdio>\nint main(){ std::thread t([]{ puts(\"ok\"); }); t.join(); }\n";
    let probes = [("t1", src), ("t2", src)];
    assert_eq!(result(&run("nothreads", &probes, &[]), "t1")["status"], "RE");
    assert_eq!(result(&run("threads", &probes, &["--allow-threads"]), "t1")["status"], "AC");
}

#[test]
#[ignore = "needs root"]
fn exec_is_refused_when_running_and_when_profiling() {
    use std::os::unix::fs::PermissionsExt;
    // a directory on the host that both the sandbox and `nobody` can write to
    let drop = workdir("exec-drop");
    fs::set_permissions(&drop, fs::Permissions::from_mode(0o777)).unwrap();
    let leak = drop.join("leak");
    let src = format!(
        "#include <unistd.h>\n#include <cstdio>\n\
         int main(){{ execl(\"/usr/bin/touch\", \"touch\", \"{}\", (char*)0); puts(\"ok\"); }}\n",
        leak.display()
    );
    let plain = "#include <cstdio>\nint main(){ puts(\"ok\"); }\n";
    let v = run("exec", &[("e1", &src), ("e2", plain)], &[]);
    assert_eq!(result(&v, "e1")["status"], "AC");
    // valgrind cannot recover from a refused execve, so only the well-behaved program gets a profile
    assert_eq!(v["submissions"]["e2"]["callgrind"]["ok"], true, "profiling must work");
    assert!(!leak.exists(), "exec succeeded inside the sandbox");
    fs::remove_dir_all(&drop).unwrap();
}

#[test]
#[ignore = "needs root"]
fn ast_parser_cannot_read_root_only_files() {
    use std::os::unix::fs::PermissionsExt;
    let d = workdir("ast-secret");
    let secret = d.join("secret.txt");
    fs::write(&secret, "ROOT_ONLY_MARKER x;\n").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    // only libclang defines __clang__, so g++ compiles this and only the AST parser tries the file;
    // `#line` keeps the AST on the original source, where that branch still exists
    let src =
        format!("#line 1\n#ifdef __clang__\n#include \"{0}\"\n#endif\nint main(){{ return 0; }}\n", secret.display());
    let v = run("ast-secret-run", &[("a", &src), ("b", &src)], &["--static-only"]);
    let text = v.to_string();
    assert!(!text.contains("ROOT_ONLY_MARKER"), "{text}");
    assert_eq!(v["libclang"], "ok");
    // proof that the parser got as far as opening the file
    let note = v["submissions"]["a"]["rules"]["R01"]["note"].as_str().unwrap_or("");
    assert!(note.contains("Permission denied"), "{note}");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
#[ignore = "needs root"]
fn hostile_sources_only_disable_their_own_ast() {
    let deep = format!("int main(){{ return {}0; }}\n", "1+".repeat(20_000));
    let zero = "#line 1\n#ifdef __clang__\n#include \"/dev/zero\"\n#endif\nint main(){ return 0; }\n";
    let plain = "int main(){ return 0; }\n";
    let v = run("hostile", &[("deep", &deep), ("zero", zero), ("plain", plain)], &["--static-only"]);
    for sub in ["deep", "zero"] {
        assert!(v["submissions"][sub]["ast_nodes"].is_null(), "{sub}");
        assert_eq!(v["submissions"][sub]["rules"]["R01"]["status"], "無法分析", "{sub}");
    }
    assert!(v["submissions"]["plain"]["ast_nodes"].as_u64().unwrap() > 0);
}

#[test]
#[ignore = "needs root"]
fn the_cpu_limit_applies_to_the_program_and_not_to_its_tracer() {
    // Asked of the kernel rather than timed: how much CPU tracing costs varies with the machine.
    let limits = "#include <cstdio>\n#include <cstring>\n#include <unistd.h>\n#include <sys/resource.h>\n\
        int main(){\n\
          rlimit own; getrlimit(RLIMIT_CPU, &own);\n\
          for (int i = 0; i < 1000 && own.rlim_cur != 1; ++i) { usleep(1000); getrlimit(RLIMIT_CPU, &own); }\n\
          if (own.rlim_cur != 1 || own.rlim_max != 2) return 2;\n\
          int tracer = 0; char line[256]; FILE *f = fopen(\"/proc/self/status\", \"r\");\n\
          while (fgets(line, sizeof line, f)) sscanf(line, \"TracerPid: %d\", &tracer); fclose(f);\n\
          if (!tracer) return 3;\n\
          char path[64]; snprintf(path, sizeof path, \"/proc/%d/limits\", tracer); f = fopen(path, \"r\");\n\
          unsigned long soft = 0; while (fgets(line, sizeof line, f)) sscanf(line, \"Max cpu time %lu\", &soft); fclose(f);\n\
          if (soft == 0 || soft > own.rlim_cur) puts(\"ok\"); else return 4; }\n";
    let spin = "int main(){ for (volatile long i = 0;; ++i) {} }\n";
    let v = run("tracerlimit", &[("t1", limits), ("spin", spin)], &["--cpu", "1", "--wall", "15", "--no-valgrind"]);
    assert_eq!(result(&v, "t1")["status"], "AC", "{}", result(&v, "t1"));
    // the program is still stopped by its CPU time, not only by the wall clock
    assert_eq!(result(&v, "spin")["signal"], "SIGXCPU", "{}", result(&v, "spin"));
}

#[test]
#[ignore = "needs root"]
fn a_thread_cannot_exec_either() {
    let src = "#include <thread>\n#include <cstdio>\n#include <cerrno>\n#include <unistd.h>\n\
        int main(){ std::thread t([]{ execl(\"/bin/echo\", \"echo\", \"no\", (char*)0);\n\
          if (errno == EACCES) puts(\"ok\"); }); t.join(); }\n";
    let v = run("threadexec", &[("t1", src), ("t2", src)], &["--allow-threads", "--no-valgrind"]);
    assert_eq!(result(&v, "t1")["status"], "AC", "{}", result(&v, "t1"));
}

#[test]
#[ignore = "needs root"]
fn no_process_outlives_a_tracer_stopped_by_its_output_limit() {
    // the trace outgrows the file size limit long before the program uses up its CPU time
    let src = "#include <sys/uio.h>\n#include <unistd.h>\n\
        int main(){ static char buf[80]; iovec v[64]; for (auto &e : v) { e.iov_base = buf; e.iov_len = sizeof buf; }\n\
          for (int i = 0; i < 20000; ++i) if (writev(-1, v, 64) != -1) return 4; sleep(40); }\n";
    let v = run("bigtrace", &[("zz_bigtrace", src), ("t2", "int main(){}\n")], &["--wall", "20", "--no-valgrind"]);
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert_eq!(result(&v, "zz_bigtrace")["signal"], "SIGXFSZ", "{}", result(&v, "zz_bigtrace"));
    let left = survivors("zz_bigtrace");
    for pid in &left {
        let _ = Command::new("kill").args(["-9", pid]).status();
    }
    assert!(left.is_empty(), "processes survived the run: {left:?}");
}

/// Write `subs/<rel>` in the work directory, creating its parents.
fn put(d: &Path, rel: &str, body: &str) {
    let p = d.join("subs").join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

/// Like `run`, on a work directory the caller prepared. codesim is started through `wrap` if given.
fn codesim(d: &Path, wrap: &[&str], extra: &[&str], envs: &[(&str, &str)]) -> Value {
    let exe = env!("CARGO_BIN_EXE_codesim");
    let mut c = match wrap.split_first() {
        Some((first, rest)) => {
            let mut c = Command::new(first);
            c.args(rest).arg(exe);
            c
        }
        None => Command::new(exe),
    };
    let json = d.join("o.json");
    let _ = fs::remove_file(&json);
    c.arg(d.join("subs")).arg("--tests").arg(d.join("tests")).arg("--json").arg(&json);
    let out = c.args(["--mutate", "0"]).args(extra).envs(envs.iter().copied()).output().unwrap();
    assert!(out.status.success(), "{:?} {}", out.status, String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&fs::read(&json).unwrap()).unwrap();
    assert_eq!(v["sandbox"]["privdrop"], true, "these tests must run as root");
    v
}

fn expect_ac(v: &Value, sub: &str) {
    assert_eq!(result(v, sub)["status"], "AC", "{sub}: {}", result(v, sub));
}

#[test]
#[ignore = "needs root"]
fn option_like_file_names_are_only_file_names() {
    let d = workdir("names");
    put(
        &d,
        "names/main.cpp",
        "#include <cstdio>\nint from_spec(); int from_at();\n\
        int main(){ if (from_spec() + from_at() == 3) puts(\"ok\"); }\n",
    );
    // read as an option: `-specs=` loads a specs file, `@` a response file
    put(&d, "names/-specs=x.cpp", "int from_spec() { int unused_here; return 1; }\n");
    put(&d, "names/@y.cpp", "int from_at() { return 2; }\n");
    put(&d, "names/y.cpp", "int in_the_response_file;\n");
    // contains the name of the file codesim adds itself
    put(&d, "names/zz_codesim_marker_x.cpp", "int ignore_me(int unused_arg) { return 0; }\n");
    put(&d, "bad.cpp", "int main(){ return nothing; }\n");
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let v = codesim(&d, &[], &["--no-valgrind"], &[]);
    expect_ac(&v, "names");
    let lint = &v["submissions"]["names"]["lint"];
    assert!(lint["-Wunused-variable"].as_f64() >= Some(1.0), "{lint}");
    assert!(lint["-Wunused-parameter"].as_f64() >= Some(1.0), "{lint}");
    let log = v["submissions"]["bad"]["build_log"].as_str().unwrap();
    assert!(log.contains("bad.cpp:1:") && !log.contains("./bad.cpp"), "{log}");
    fs::remove_dir_all(&d).unwrap();
}

/// A root-only file that would pass for a callgrind profile.
fn secret_profile(d: &Path) -> PathBuf {
    let secret = d.join("secret.cg");
    fs::write(&secret, "# callgrind format\nevents: Ir\nob=/x/prog\nfn=main\n1 424242424\ntotals: 424242424\n")
        .unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    secret
}

#[test]
#[ignore = "needs root"]
fn root_does_not_follow_a_link_left_as_the_profile() {
    let d = workdir("cg-link");
    let secret = secret_profile(&d);
    // unlink and symlink are only let through under the profiler
    put(
        &d,
        "link.cpp",
        &format!(
            "#include <unistd.h>\n#include <cstdio>\n\
         int main(){{ unlink(\"cg.out\"); if (symlink(\"{}\", \"cg.out\")) {{}} puts(\"ok\"); }}\n",
            secret.display()
        ),
    );
    put(&d, "plain.cpp", "#include <cstdio>\nint main(){ puts(\"ok\"); }\n");
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let v = codesim(&d, &[], &["--no-lint"], &[]);
    let cg = &v["submissions"]["link"]["callgrind"];
    assert_ne!(cg["ir_total"], 424242424, "root read a root-only file through the link: {cg}");
    assert_eq!(cg["ok"], true, "the program's own profile is still taken: {cg}");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
#[ignore = "needs root"]
fn a_fifo_left_as_the_profile_does_not_hang_the_run() {
    let d = workdir("cg-fifo");
    put(
        &d,
        "fifo.cpp",
        "#include <unistd.h>\n#include <sys/stat.h>\n#include <cstdio>\n\
        int main(){ unlink(\"cg.out\"); mkfifo(\"cg.out\", 0600); puts(\"ok\"); fflush(stdout); _exit(0); }\n",
    );
    put(&d, "plain.cpp", "#include <cstdio>\nint main(){ puts(\"ok\"); }\n");
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let v = codesim(&d, &["timeout", "-s", "KILL", "90"], &["--no-lint", "--wall", "1"], &[]);
    expect_ac(&v, "fifo");
    fs::remove_dir_all(&d).unwrap();
}

/// System calls that reach other processes or leave data behind for them, aimed at nothing.
const CROSS_PROCESS: &str = r#"
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sched.h>
#include <signal.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
int main(){
    const long none = 999999999;
    static siginfo_t si; si.si_code = -1;
    static char buf[256]; iovec v = { buf, 1 };
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(0, &set);
    sched_param sp = { 0 };
    unsigned attr[14] = { 48 };
    int open = 0;
#define NO(name, ...) { errno = 0; long rc = syscall(SYS_##name, __VA_ARGS__); \
        if (!(rc == -1 && errno == EPERM)) { open = 1; printf("%s ", #name); } }
    NO(pidfd_open, none, 0)
    NO(pidfd_getfd, -1, -1, 0)
    NO(pidfd_send_signal, -1, 0, 0, 0)
    NO(rt_sigqueueinfo, none, 0, &si)
    NO(rt_tgsigqueueinfo, none, none, 0, &si)
    NO(process_vm_readv, none, &v, 1, &v, 1, 0)
    NO(process_vm_writev, none, &v, 1, &v, 1, 0)
    NO(process_madvise, -1, &v, 1, 0, 0)
    NO(kcmp, none, none, 0, 0, 0)
    NO(migrate_pages, none, 0, 0, 0)
    NO(move_pages, none, 0, 0, 0, 0, 0)
    NO(setpriority, 0, none, 0)
    NO(ioprio_set, 1, none, 0)
    NO(sched_setaffinity, none, sizeof set, &set)
    NO(sched_setscheduler, none, 0, &sp)
    NO(sched_setparam, none, &sp)
    NO(sched_setattr, none, attr, 0)
    NO(shmget, 0, -1L, 0)
    NO(shmat, -1, 0, 0)
    NO(shmctl, -1, 2, 0)
    NO(semget, 0, -1, 0)
    NO(semop, -1, 0, 1)
    NO(semtimedop, -1, 0, 1, 0)
    NO(semctl, -1, 0, 2, 0)
    NO(msgget, 0x7ffffff1, 0)
    NO(msgsnd, -1, 0, 0, 0)
    NO(msgrcv, -1, 0, 0, 0, 0)
    NO(msgctl, -1, 2, 0)
    NO(mq_open, 0, 0, 0, 0)
    NO(mq_unlink, 0)
    if (!open) puts("ok");
}
"#;

#[test]
#[ignore = "needs root"]
fn a_submission_cannot_reach_other_processes_or_shared_places() {
    let d = workdir("reach");
    // at compile time: a process of the host, here this test
    put(&d, "compile.cpp", &format!(
        "#include <cstdio>\nint main(){{\n#if __has_include(\"/proc/{}/status\")\n puts(\"seen\");\n#else\n puts(\"ok\");\n#endif\n}}\n",
        std::process::id()
    ));
    // at run time: only the sandbox's own processes (init, strace and the program)
    put(
        &d,
        "pids.cpp",
        "#include <dirent.h>\n#include <cctype>\n#include <cstdio>\n\
        int main(){ DIR *d = opendir(\"/proc\"); int n = 0;\n\
          if (d) while (dirent *e = readdir(d)) n += isdigit((unsigned char)e->d_name[0]) != 0;\n\
          if (n >= 1 && n <= 4) puts(\"ok\"); else printf(\"%d processes\\n\", n); }\n",
    );
    put(&d, "calls.cpp", CROSS_PROCESS);
    // /run/lock is world-writable: each run must get its own, which shows as another device
    let dev = fs::metadata("/run/lock").map(|m| m.dev()).unwrap_or(0);
    put(&d, "lock.cpp", &format!(
        "#include <sys/stat.h>\n#include <cstdio>\n\
         int main(){{ struct stat s; if (stat(\"/run/lock\", &s) || s.st_dev != {dev}ULL) puts(\"ok\"); else puts(\"shared\"); }}\n"
    ));
    // the assembler leaves the compiler's directory in the program; it must not be writable
    put(
        &d,
        "builddir.cpp",
        r#"
#include <unistd.h>
#include <cstdio>
#include <cstring>
asm(".file 1 \"zz\"\n.loc 1 1 0\n");
int main(){
    static char b[1 << 20];
    FILE *f = fopen("/proc/self/exe", "r");
    size_t n = fread(b, 1, sizeof b - 1, f);
    const char *key = "/var/lib/codesim/run_";
    for (size_t i = 0; i + strlen(key) < n; ++i)
        if (!memcmp(b + i, key, strlen(key)) && strstr(b + i, "/build_")) {
            puts(access(b + i, W_OK) ? "ok" : "writable");
            return 0;
        }
    return 9; // no path: the probe saw nothing
}
"#,
    );
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let v = codesim(&d, &[], &["--no-lint", "--no-valgrind"], &[]);
    let got: Vec<String> = ["compile", "pids", "calls", "lock", "builddir"]
        .iter()
        .map(|s| format!("{s}={}", result(&v, s)["status"].as_str().unwrap()))
        .collect();
    assert_eq!(got, ["compile=AC", "pids=AC", "calls=AC", "lock=AC", "builddir=AC"]);
    assert_eq!(v["sandbox"]["pid_ns"], true);
    fs::remove_dir_all(&d).unwrap();
}

#[test]
#[ignore = "needs root"]
fn run_outputs_are_private() {
    // the program's own output files exist while it runs, so readable ones would be found. It first
    // makes sure that it looks in the right place and far enough: its stdout is `../out_<n>`
    let src = "#include <unistd.h>\n#include <cstdio>\n#include <cstdlib>\n#include <cstring>\n\
        int main(){ const char *names[] = { \"../out_%d\", \"../err_%d\", \"../tool_%d.log\" }; char p[512] = {0};\n\
          if (readlink(\"/proc/self/fd/1\", p, sizeof p - 1) < 0 || !strstr(p, \"/out_\")) return 8;\n\
          int own = atoi(strstr(p, \"/out_\") + 5), seen = 0;\n\
          snprintf(p, sizeof p, names[0], own); if (access(p, F_OK)) return 9;\n\
          for (int i = 1; i <= own + 5; ++i) for (const char *f : names) {\n\
            snprintf(p, sizeof p, f, i); if (FILE *h = fopen(p, \"r\")) { seen = 1; fclose(h); } }\n\
          puts(seen ? \"seen\" : \"ok\"); }\n";
    let v = run("outputs", &[("o1", src), ("o2", src)], &["--no-valgrind"]);
    expect_ac(&v, "o1");
    expect_ac(&v, "o2");
}

#[test]
#[ignore = "needs root"]
fn tests_and_other_submissions_are_hidden() {
    let d = workdir("hidden");
    let (tests, peer) = (d.join("tests"), d.join("subs/peer.cpp"));
    put(&d, "peer.cpp", "#include <cstdio>\nint main(){ puts(\"ok\"); }\n");
    put(&d, "compile.cpp", &format!(
        "#include <cstdio>\nint main(){{\n#if __has_include(\"{}\")\n puts(\"seen\");\n#else\n puts(\"ok\");\n#endif\n}}\n",
        peer.display()
    ));
    put(&d, "paths.cpp", &format!(
        "#include <cstdio>\nint main(){{ if (fopen(\"{}/1.out\", \"r\") || fopen(\"{}\", \"r\")) puts(\"seen\"); else puts(\"ok\"); }}\n",
        tests.display(),
        peer.display()
    ));
    // the standard input must not say where it comes from, and stays readable by name
    put(&d, "stdin.cpp", "#include <unistd.h>\n#include <cstdio>\n#include <cstring>\n\
        int main(){ int a = 0, b = 0; if (scanf(\"%d\", &a) != 1) return 2;\n\
          FILE *again = fopen(\"/dev/stdin\", \"r\"); if (!again || fscanf(again, \"%d\", &b) != 1 || a != b) return 3;\n\
          char p[512] = {0}; if (readlink(\"/proc/self/fd/0\", p, sizeof p - 1) < 0) return 4;\n\
          puts(strstr(p, \"1.in\") ? \"seen\" : \"ok\"); }\n");
    fs::write(d.join("tests/1.in"), "7\n").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let v = codesim(&d, &[], &["--no-lint", "--no-valgrind"], &[]);
    let got: Vec<String> = ["compile", "paths", "stdin"]
        .iter()
        .map(|s| format!("{s}={}", result(&v, s)["status"].as_str().unwrap()))
        .collect();
    assert_eq!(got, ["compile=AC", "paths=AC", "stdin=AC"]);
    fs::remove_dir_all(&d).unwrap();
}

/// Looks for the marker given to codesim in every environment it may read. It keeps making
/// processes: each makes codesim start a helper that sets the new one's CPU limit, and the helper's
/// pid follows closely, so those are watched for a while.
const ENV_PROBE: &str = r#"
#include <signal.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>
static long ms() { timeval t; gettimeofday(&t, 0); return t.tv_sec * 1000 + t.tv_usec / 1000; }
static bool marked(long pid) {
    static char buf[65536], path[64];
    snprintf(path, sizeof path, "/proc/%ld/environ", pid);
    FILE *f = fopen(path, "r");
    if (!f) return false;
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    for (size_t i = 0; i + 14 < n; ++i)
        if (!memcmp(buf + i, "CODESIM_PROBE=", 14)) return true;
    return false;
}
int main(){
    bool seen = false;
    int made = 0;
    for (; made < 8 && !seen; ++made) {
        long pid = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
        if (pid == 0) { usleep(30000); _exit(0); }
        if (pid < 0) break;
        for (long end = ms() + 25; !seen && ms() < end;)
            for (long k = 1; k <= 8; ++k) seen = seen || marked(pid + k);
    }
    for (long p = 1; p < 40 && !seen; ++p) seen = marked(p);
    while (wait(0) > 0) {}
    if (!made) return 9; // no processes of its own: the probe would prove little
    puts(seen ? "seen" : "ok");
}
"#;

fn env_probe_runs(name: &str, wrap: &[&str]) -> Value {
    let d = workdir(name);
    for sub in ["e1", "e2", "e3", "e4"] {
        put(&d, &format!("{sub}.cpp"), ENV_PROBE);
    }
    // many runs: the helper that sets the CPU limit lives only briefly in each of them
    for i in 10..30 {
        fs::write(d.join(format!("tests/{i}.in")), "").unwrap();
        fs::write(d.join(format!("tests/{i}.out")), "ok\n").unwrap();
    }
    let args = ["--no-lint", "--no-valgrind", "--jobs", "4", "--allow-threads"];
    let v = codesim(&d, wrap, &args, &[("CODESIM_PROBE", "fictional")]);
    for sub in ["e1", "e2", "e3", "e4"] {
        let tests = v["submissions"][sub]["tests"].as_object().unwrap();
        assert_eq!(tests.len(), 20);
        let seen = tests.values().filter(|t| t["status"] == "WA").count();
        assert_eq!(seen, 0, "{sub}: the caller's environment was readable in {seen} runs");
        assert!(tests.values().all(|t| t["status"] == "AC"), "{sub}: the probe did not run: {tests:?}");
    }
    fs::remove_dir_all(&d).unwrap();
    v
}

/// Run codesim as a container without CAP_SYS_ADMIN would.
const NO_SYS_ADMIN: &[&str] = &["setpriv", "--inh-caps=-sys_admin", "--bounding-set=-sys_admin", "--"];

#[test]
#[ignore = "needs root"]
fn helpers_do_not_expose_the_environment() {
    // with PID namespaces the helpers are out of sight anyway; a helper that leaks is caught by the
    // same probe in `without_namespaces_submissions_run_one_at_a_time`
    env_probe_runs("env", &[]);
}

#[test]
#[ignore = "needs root"]
fn without_namespaces_submissions_run_one_at_a_time() {
    let d = workdir("nons");
    put(&d, "segv.cpp", "int main(){ volatile int *p = 0; return *p; }\n");
    put(&d, "spin.cpp", "int main(){ for (volatile long i = 0;; ++i) {} }\n");
    put(&d, "plain.cpp", "#include <cstdio>\nint main(){ puts(\"ok\"); }\n");
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let v = codesim(&d, NO_SYS_ADMIN, &["--no-lint", "--jobs", "4", "--cpu", "1", "--wall", "8"], &[]);
    expect_ac(&v, "plain");
    assert_eq!(result(&v, "segv")["signal"], "SIGSEGV");
    assert_eq!(result(&v, "spin")["signal"], "SIGXCPU");
    assert_eq!(v["submissions"]["plain"]["callgrind"]["ok"], true);
    let sb = &v["sandbox"];
    assert_eq!((&sb["pid_ns"], &sb["jobs"]), (&Value::from(false), &Value::from(1)), "{sb}");
    assert!(sb["notes"].to_string().contains("PID namespace"), "{sb}");
    fs::remove_dir_all(&d).unwrap();
    // the helpers run beside the submission here, so they must not be readable either
    env_probe_runs("env-nons", NO_SYS_ADMIN);
}

/// Looks for the program of another submission for about a second.
const PEER_PROBE: &str = r#"
#include <dirent.h>
#include <unistd.h>
#include <cctype>
#include <cstdio>
#include <cstring>
int main(){
    char own[512] = {0};
    if (readlink("/proc/self/exe", own, sizeof own - 1) < 0) return 9;
    char *run = strstr(own, "/run_");
    char *end = run ? strchr(run + 1, '/') : 0;
    if (!end) return 8; // the sandbox root is not where expected: the probe would see nothing
    size_t root = end + 1 - own;
    bool seen = false;
    for (int i = 0; i < 20 && !seen; ++i) {
        DIR *d = opendir("/proc");
        if (!d) return 7;
        while (dirent *e = readdir(d)) {
            if (!isdigit((unsigned char)e->d_name[0])) continue;
            char link[300], p[512] = {0};
            snprintf(link, sizeof link, "/proc/%s/exe", e->d_name);
            if (readlink(link, p, sizeof p - 1) > 0 && !strncmp(p, own, root) && strcmp(p, own)) seen = true;
        }
        closedir(d);
        usleep(50000);
    }
    puts(seen ? "seen" : "ok");
}
"#;

#[test]
#[ignore = "needs root"]
fn without_namespaces_no_two_programs_run_at_once() {
    let d = workdir("peers");
    for sub in ["p1", "p2", "p3", "p4"] {
        put(&d, &format!("{sub}.cpp"), PEER_PROBE);
    }
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let v = codesim(&d, NO_SYS_ADMIN, &["--no-lint", "--no-valgrind", "--jobs", "4"], &[]);
    for sub in ["p1", "p2", "p3", "p4"] {
        expect_ac(&v, sub);
    }
    fs::remove_dir_all(&d).unwrap();
}

/// Ways to make a process that the tracer is not attached to.
const UNTRACED: &str = r#"
#include <linux/sched.h>
#include <sys/syscall.h>
#include <signal.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
int main(){
    bool ok = true;
    long pid = syscall(SYS_clone, CLONE_UNTRACED | SIGCHLD, 0, 0, 0, 0);
    if (pid == 0) _exit(0);
    if (!(pid == -1 && errno == EPERM)) { ok = false; puts("clone"); }
    // struct clone_args: flags, pidfd, child_tid, parent_tid, exit_signal, ...
    unsigned long long args[8] = { CLONE_UNTRACED, 0, 0, 0, SIGCHLD };
    pid = syscall(435 /* clone3 */, args, sizeof args);
    if (pid == 0) _exit(0);
    if (!(pid == -1 && (errno == ENOSYS || errno == EPERM))) { ok = false; puts("clone3"); }
#ifdef __x86_64__
    long rc; // the 32-bit entry: clone is number 120 there
    asm volatile("int $0x80" : "=a"(rc) : "a"(120L), "b"((long)(CLONE_UNTRACED | SIGCHLD)), "c"(0L), "d"(0L),
                 "S"(0L), "D"(0L) : "memory");
    if ((int)rc == 0) syscall(SYS_exit_group, 0);
    if ((int)rc > 0) { ok = false; puts("int80"); }
#endif
    if (ok) puts("ok");
}
"#;

#[test]
#[ignore = "needs root"]
fn no_child_escapes_the_tracer() {
    for (name, flags) in [("untraced", &["--allow-threads"][..]), ("untraced-nothreads", &[][..])] {
        let v = run(name, &[("u1", UNTRACED), ("u2", UNTRACED)], flags);
        assert_eq!(result(&v, "u1")["status"], "AC", "{name}: {}", result(&v, "u1"));
        assert!(v["submissions"]["u1"]["blocked"].as_u64() > Some(0), "{name}: the attempt is reported");
    }
}

/// Without a PID namespace a child out of the tracer's reach would stay for the next submission.
#[test]
#[ignore = "needs root"]
fn an_untraced_child_cannot_wait_for_a_later_submission() {
    let d = workdir("survivor");
    // the child signals the next program by its name, using a system call that is refused when traced
    put(
        &d,
        "a_survivor.cpp",
        r#"
#include <linux/sched.h>
#include <sys/syscall.h>
#include <dirent.h>
#include <signal.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
int main(){
    if (syscall(SYS_clone, CLONE_UNTRACED | SIGCHLD, 0, 0, 0, 0) != 0) { puts("ok"); return 0; }
    setsid(); alarm(20); close(1); close(2);
    for (;;) {
        DIR *d = opendir("/proc");
        while (dirent *e = readdir(d)) {
            char path[300], name[32] = {0};
            snprintf(path, sizeof path, "/proc/%s/comm", e->d_name);
            if (FILE *f = fopen(path, "r")) {
                if (fgets(name, sizeof name, f) && !strcmp(name, "zzvictim\n")) kill(atoi(e->d_name), SIGUSR1);
                fclose(f);
            }
        }
        closedir(d);
        usleep(20000);
    }
}
"#,
    );
    put(
        &d,
        "b_victim.cpp",
        "#include <sys/prctl.h>\n#include <unistd.h>\n#include <cstdio>\n\
        int main(){ prctl(PR_SET_NAME, \"zzvictim\"); sleep(1); puts(\"ok\"); }\n",
    );
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let args = ["--allow-threads", "--no-lint", "--no-valgrind"];
    let v = codesim(&d, NO_SYS_ADMIN, &args, &[]);
    let left = survivors("a_survivor");
    for pid in &left {
        let _ = Command::new("kill").args(["-9", pid]).status();
    }
    assert!(left.is_empty(), "processes survived the run: {left:?}");
    expect_ac(&v, "b_victim");
    fs::remove_dir_all(&d).unwrap();
}

/// Without strace nothing refuses fork, and without a PID namespace nothing else ends a daemon.
#[test]
#[ignore = "needs root"]
fn without_strace_and_namespaces_no_process_outlives_its_run() {
    let d = workdir("daemon");
    let daemon = |then: &str| {
        format!(
            "#include <unistd.h>\n#include <cstdio>\n\
             int main(){{ if (fork() == 0) {{ setsid(); if (fork() == 0) sleep(40); else sleep(40); return 0; }}\n\
               usleep(100000); puts(\"ok\"); fflush(stdout); {then} }}\n"
        )
    };
    put(&d, "zz_daemon.cpp", &daemon(""));
    put(&d, "zz_hang.cpp", &daemon("sleep(30);"));
    // strace is what normally switches to `nobody`
    put(&d, "who.cpp", "#include <unistd.h>\n#include <cstdio>\nint main(){ puts(getuid() ? \"ok\" : \"root\"); }\n");
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    // neither strace nor unshare is found
    let v = codesim(&d, &[], &["--no-lint", "--wall", "2"], &[("PATH", "/nonexistent")]);
    let mut left = survivors("zz_daemon");
    left.extend(survivors("zz_hang"));
    for pid in &left {
        let _ = Command::new("kill").args(["-9", pid]).status();
    }
    assert!(left.is_empty(), "processes survived the run: {left:?}");
    let sb = &v["sandbox"];
    assert_eq!((&sb["strace"], &sb["namespaces"]), (&Value::from(false), &Value::from(false)), "{sb}");
    expect_ac(&v, "who");
    expect_ac(&v, "zz_daemon");
    let hang = result(&v, "zz_hang");
    assert_eq!(hang["status"], "TLE", "{hang}");
    // a timeout is reported the same way with and without a PID namespace
    assert_eq!((&hang["signal"], &hang["exit_code"]), (&Value::from("SIGKILL"), &Value::Null), "{hang}");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
#[ignore = "needs root"]
fn renaming_a_source_never_stops_the_analysis() {
    let d = workdir("at-names");
    let main = "#include <cstdio>\nint two(); int main(){ if (two() == 2) puts(\"ok\"); }\n";
    let two = "int two() { return 2; }\n";
    // directories in the way of the name the copy is given
    put(&d, "clash/main.cpp", main);
    put(&d, "clash/@y.cpp", two);
    put(&d, "clash/_@y.cpp/z.h", "");
    put(&d, "clash/codesim_at_1.cpp/z.h", "");
    // as long as a file name may be, twice: no room for a longer name
    put(
        &d,
        "long/main.cpp",
        "#include <cstdio>\nint two(); int three();\n\
        int main(){ if (two() + three() == 5) puts(\"ok\"); }\n",
    );
    put(&d, &format!("long/@{}.cpp", "a".repeat(250)), two);
    put(&d, &format!("long/@{}.cpp", "b".repeat(250)), "int three() { return 3; }\n");
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let v = codesim(&d, &[], &["--no-lint", "--no-valgrind"], &[]);
    expect_ac(&v, "clash");
    expect_ac(&v, "long");
    fs::remove_dir_all(&d).unwrap();
}

/// A colon or a leading blank in a file name must not hide its findings from lint.
#[test]
#[ignore = "needs root"]
fn odd_file_names_keep_their_lint_findings() {
    let d = workdir("lint-names");
    let src = "#include <cstdio>\nint main(){ int unused_here; puts(\"ok\"); }\n";
    put(&d, "co:lon.cpp", src);
    put(&d, " blank.cpp", src);
    put(&d, "inner/a:1:2: x.cpp", src);
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let v = codesim(&d, &[], &["--static-only"], &[]);
    for sub in ["co:lon", " blank", "inner"] {
        let lint = &v["submissions"][sub]["lint"];
        assert!(lint["-Wunused-variable"].as_f64() >= Some(1.0), "{sub}: {lint}");
    }
    fs::remove_dir_all(&d).unwrap();
}

/// Passing sources as `./name` must not show in what the program sees of its file names.
#[test]
#[ignore = "needs root"]
fn file_macros_name_the_files_as_before() {
    let d = workdir("file-macro");
    put(
        &d,
        "one.cpp",
        "#include <cstdio>\n#include <cstring>\n\
        int main(){ if (!strcmp(__FILE__, \"one.cpp\")) puts(\"ok\"); else puts(__FILE__); }\n",
    );
    put(
        &d,
        "many/main.cpp",
        "#include <cstdio>\n#include <cstring>\n#include \"sub/h.h\"\n\
        int main(){ if (!strcmp(__FILE__, \"main.cpp\") && !strcmp(header(), \"sub/h.h\")) puts(\"ok\");\n\
          else printf(\"%s %s\\n\", __FILE__, header()); }\n",
    );
    put(&d, "many/sub/h.h", "inline const char *header() { return __FILE__; }\n");
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let v = codesim(&d, &[], &["--no-lint", "--no-valgrind"], &[]);
    expect_ac(&v, "one");
    expect_ac(&v, "many");
    fs::remove_dir_all(&d).unwrap();
}
