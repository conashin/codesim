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

/// One row per distinct argument let a single program push the sheet past what Excel can hold, which
/// ended the whole run without a report.
#[test]
#[ignore = "needs root"]
fn a_flood_of_distinct_calls_is_summarised_in_the_report() {
    let d = workdir("flood-rows");
    let flood = "#include <signal.h>\n#include <cstdio>\n\
        int main(){ for (int i = 0; i < 5000; ++i) kill(100000 + i, 0);\n\
          for (int i = 0; i < 2000; ++i) { char n[16]; snprintf(n, sizeof n, \"f%d\", i);\n\
            if (FILE *f = fopen(n, \"w\")) fclose(f); }\n\
          puts(\"ok\"); }\n";
    put(&d, "flood.cpp", flood);
    put(&d, "plain.cpp", "#include <cstdio>\nint main(){ puts(\"ok\"); }\n");
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let xlsx = d.join("r.xlsx");
    let v = codesim(&d, &[], &["--no-lint", "--no-valgrind", "--out", xlsx.to_str().unwrap()], &[]);
    expect_ac(&v, "flood");
    // the counts stay exact, only the listing is shortened
    assert_eq!(v["sandbox_blocked_total"], 5000);
    assert_eq!(v["submissions"]["flood"]["blocked"], 5000);

    let unzip = |member: &str| {
        let out = Command::new("unzip").arg("-p").arg(&xlsx).arg(member).output().expect("unzip");
        String::from_utf8(out.stdout).unwrap()
    };
    // the seventh sheet is 沙箱攔截
    let rows = unzip("xl/worksheets/sheet7.xml").matches("<row ").count();
    assert!((50..500).contains(&rows), "{rows} rows");
    let strings = unzip("xl/sharedStrings.xml");
    for summary in ["（另有 4950 種參數、共 4950 次未列出）", "（另有 1950 種參數、共 1950 次未列出）"]
    {
        assert!(strings.contains(summary), "{summary} is missing");
    }
    fs::remove_dir_all(&d).unwrap();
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

/// Memory that would be charged to no process: a file without a name, and pages of a shared mapping,
/// which stay allocated after `MADV_DONTNEED` or a partial `munmap`. Nothing large is allocated: the
/// refusal itself is the point.
const UNCHARGED_MEMORY: &str = r#"
#include <fcntl.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
static bool open_ = false;
static void check(const char *name, bool refused) { if (!refused) { open_ = true; printf("%s ", name); } }
static bool no_map(int prot, int flags, int fd) {
    errno = 0;
    void *p = mmap(0, 4096, prot, flags, fd, 0);
    return p == MAP_FAILED && errno == EPERM;
}
int main(){
    errno = 0;
    check("memfd_create", syscall(SYS_memfd_create, "x", 0) == -1 && errno == EPERM);
    errno = 0;
    check("memfd_secret", syscall(447, 0) == -1 && errno == EPERM);
    check("shared-anonymous", no_map(PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1));
    check("shared-validate", no_map(PROT_READ | PROT_WRITE, 0x03 | MAP_ANONYMOUS, -1));
    int zero = open("/dev/zero", O_RDWR);
    if (zero < 0) return 9;
    check("shared-zero", no_map(PROT_READ | PROT_WRITE, MAP_SHARED, zero));
    check("shared-zero-read-only", no_map(PROT_READ, MAP_SHARED, zero));
    errno = 0;
    int shm = shmget(IPC_PRIVATE, 4096, 0600);
    check("shmget", shm == -1 && errno == EPERM);
    if (shm != -1) shmctl(shm, IPC_RMID, 0);
#ifdef __x86_64__
    long rc; // the 32-bit entry: memfd_create is number 356 there
    asm volatile("int $0x80" : "=a"(rc) : "a"(356L), "b"(0L), "c"(0L) : "memory");
    check("int80", (int)rc == -ENOSYS || (int)rc == -EPERM);
#endif
    // private memory is unaffected
    check("private-anonymous", mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) != MAP_FAILED);
    int file = open("/etc/passwd", O_RDONLY);
    check("private-file", mmap(0, 4096, PROT_READ, MAP_PRIVATE, file, 0) != MAP_FAILED);
    if (!open_) puts("ok");
}
"#;

/// glibc maps its gconv cache shared and read-only, and reads it instead when that fails.
const ICONV: &str = "#include <iconv.h>\n#include <cstdio>\n\
    int main(){ iconv_t c = iconv_open(\"UTF-16LE\", \"ISO-8859-2\"); if (c == (iconv_t)-1) return 2;\n\
      char in[] = \"a\", out[8]; char *i = in, *o = out; size_t ni = 1, no = 8;\n\
      if (iconv(c, &i, &ni, &o, &no) == (size_t)-1) return 3; puts(\"ok\"); }\n";

#[test]
#[ignore = "needs root"]
fn memory_charged_to_no_process_is_refused() {
    for (name, flags) in [("memory", &[][..]), ("memory-threads", &["--allow-threads"][..])] {
        let args: Vec<&str> = [&["--no-valgrind"], flags].concat();
        let v = run(name, &[("m1", UNCHARGED_MEMORY), ("iconv", ICONV)], &args);
        let m = result(&v, "m1");
        assert_eq!(m["status"], "AC", "{name}: {m}");
        assert!(v["submissions"]["m1"]["blocked"].as_u64() > Some(0), "{name}: the attempt is reported");
        assert_eq!(result(&v, "iconv")["status"], "AC", "{name}: {}", result(&v, "iconv"));
        assert_eq!(v["submissions"]["iconv"]["blocked"], 0, "{name}: the library did nothing wrong");
    }
    // without strace only the seccomp filter is left
    let d = workdir("memory-nostrace");
    put(&d, "m1.cpp", UNCHARGED_MEMORY);
    put(&d, "iconv.cpp", ICONV);
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let v = codesim(&d, &[], &["--no-lint", "--no-valgrind"], &[("PATH", "/nonexistent")]);
    assert_eq!(v["sandbox"]["strace"], false);
    expect_ac(&v, "m1");
    expect_ac(&v, "iconv");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
#[ignore = "needs root"]
fn the_oom_killer_takes_the_program_and_its_temporary_files_are_few() {
    let src = "#include <sys/statvfs.h>\n#include <cstdio>\n#include <initializer_list>\n\
        int main(){ int adj = 0; FILE *f = fopen(\"/proc/self/oom_score_adj\", \"r\");\n\
          if (!f || fscanf(f, \"%d\", &adj) != 1) return 9;\n\
          if (adj != 1000) { printf(\"adj %d\\n\", adj); return 0; }\n\
          for (const char *d : { \"/tmp\", \"/var/tmp\", \"/dev/shm\" }) { struct statvfs s;\n\
            if (statvfs(d, &s)) return 8;\n\
            if (s.f_files == 0 || s.f_files > 4096) { printf(\"%s %lu inodes\\n\", d, (unsigned long)s.f_files); return 0; } }\n\
          puts(\"ok\"); }\n";
    let v = run("oomadj", &[("o1", src), ("o2", src)], &["--no-valgrind"]);
    assert_eq!(result(&v, "o1")["status"], "AC", "{}", result(&v, "o1"));
}

#[test]
#[ignore = "needs root"]
fn the_profile_run_keeps_the_memory_limit() {
    // address space only, never touched; the loop runs only where the allocation succeeds
    let src = "#include <cstdio>\n#include <cstdlib>\n\
        int main(){ char *volatile p = (char *)malloc(700u << 20);\n\
          if (p) for (volatile long i = 0; i < 30000000; ++i) {} puts(\"ok\"); }\n";
    let v = run("profmem", &[("b1", src), ("b2", src)], &["--mem", "64"]);
    assert_eq!(result(&v, "b1")["status"], "AC", "{}", result(&v, "b1"));
    let cg = &v["submissions"]["b1"]["callgrind"];
    assert_eq!(cg["ok"], true, "{cg}");
    assert!(cg["ir_user"].as_u64() < Some(1_000_000), "the profiled run got the 700 MB: {cg}");
}

/// Burns CPU time by the program's own clock; the clock is not read often, so that tracing is cheap.
const BURN: &str = "#include <fcntl.h>\n#include <signal.h>\n#include <sys/resource.h>\n#include <sys/wait.h>\n\
    #include <time.h>\n#include <unistd.h>\n#include <cstdio>\n\
    static double cpu() { timespec t; clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t); return t.tv_sec + t.tv_nsec / 1e9; }\n\
    static void burn(double s) { while (cpu() < s) for (volatile int i = 0; i < 300000; ++i) {} }\n\
    static void handler(int) {}\n\
    static bool limited() { rlimit r; getrlimit(RLIMIT_CPU, &r);\n\
      for (int i = 0; i < 1000 && r.rlim_cur != 1; ++i) { usleep(1000); getrlimit(RLIMIT_CPU, &r); }\n\
      return r.rlim_cur == 1; }\n";

fn burner(body: &str) -> String {
    format!("{BURN}int main(){{ {body} puts(\"ok\"); }}\n")
}

#[test]
#[ignore = "needs root"]
fn more_cpu_time_than_the_limit_is_a_timeout_whatever_the_program_does() {
    let ignore = burner("signal(SIGXCPU, SIG_IGN); burn(1.3);");
    let probes = [
        ("ignore", ignore.clone()),
        ("handler", burner("signal(SIGXCPU, handler); burn(1.3);")),
        (
            "blocked",
            burner("sigset_t s; sigemptyset(&s); sigaddset(&s, SIGXCPU); sigprocmask(SIG_BLOCK, &s, 0); burn(1.3);"),
        ),
        ("setrlimit", burner("if (!limited()) return 2; rlimit r = {2, 2}; setrlimit(RLIMIT_CPU, &r); burn(1.3);")),
        ("prlimit", burner("if (!limited()) return 2; rlimit r = {2, 2}; prlimit(0, RLIMIT_CPU, &r, 0); burn(1.3);")),
        (
            "kernel",
            burner(
                "signal(SIGXCPU, SIG_IGN); static char b[1 << 20]; int fd = open(\"/dev/urandom\", O_RDONLY);\n\
                 while (cpu() < 1.3) if (read(fd, b, sizeof b) <= 0) return 3;",
            ),
        ),
        ("half", burner("burn(0.5);")),
        ("spin", "int main(){ for (volatile long i = 0;; ++i) {} }\n".to_string()),
    ];
    let probes: Vec<(&str, &str)> = probes.iter().map(|(n, s)| (*n, s.as_str())).collect();
    let args = ["--cpu", "1", "--wall", "20", "--no-valgrind"];
    let v = run("cputime", &probes, &args);
    let got: Vec<String> =
        probes.iter().map(|(n, _)| format!("{n}={}", result(&v, n)["status"].as_str().unwrap())).collect();
    let want = [
        "ignore=TLE",
        "handler=TLE",
        "blocked=TLE",
        "setrlimit=TLE",
        "prlimit=TLE",
        "kernel=TLE",
        "half=AC",
        "spin=TLE",
    ];
    assert_eq!(got, want);
    assert_eq!(result(&v, "spin")["signal"], "SIGXCPU", "{}", result(&v, "spin"));

    // the time of the children a program waits for counts too
    let forks = burner(
        "for (int i = 0; i < 3; ++i) { pid_t p = fork(); if (p < 0) return 4; if (p == 0) { burn(0.5); _exit(0); } }\n\
         while (wait(0) > 0) {}",
    );
    let v = run(
        "cputime-forks",
        &[("f1", &forks), ("f2", &forks)],
        &["--cpu", "1", "--wall", "20", "--no-valgrind", "--allow-threads"],
    );
    assert_eq!(result(&v, "f1")["status"], "TLE", "{}", result(&v, "f1"));

    // without a PID namespace, and without strace
    for (name, wrap, envs) in
        [("cputime-nons", NO_SYS_ADMIN, &[][..]), ("cputime-nostrace", &[][..], &[("PATH", "/nonexistent")][..])]
    {
        let d = workdir(name);
        put(&d, "i1.cpp", &ignore);
        put(&d, "i2.cpp", &burner("burn(0.5);"));
        fs::write(d.join("tests/1.in"), "").unwrap();
        fs::write(d.join("tests/1.out"), "ok\n").unwrap();
        let mut full = args.to_vec();
        full.push("--no-lint");
        let v = codesim(&d, wrap, &full, envs);
        assert_eq!(result(&v, "i1")["status"], "TLE", "{name}: {}", result(&v, "i1"));
        expect_ac(&v, "i2");
        fs::remove_dir_all(&d).unwrap();
    }
}

/// Every way found for two programs to meet on an inode or a kernel object that no namespace copies.
const RENDEZVOUS: &str = r#"
#include <fcntl.h>
#include <linux/futex.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
static bool open_ = false;
static void check(const char *name, long rc, int want) {
    if (!(rc == -1 && errno == want)) { open_ = true; printf("%s ", name); }
    errno = 0;
}
static void allowed(const char *name, long rc) { if (rc < 0) { open_ = true; printf("no-%s ", name); } errno = 0; }
int main(){
    signal(SIGIO, SIG_IGN);
    int fd = open("/etc/passwd", O_RDONLY);
    struct flock l = {};
    l.l_type = F_RDLCK; l.l_start = 1000000; l.l_len = 1;
    check("F_SETLK", fcntl(fd, F_SETLK, &l), EPERM);
    check("F_SETLKW", fcntl(fd, F_SETLKW, &l), EPERM);
    check("F_GETLK", fcntl(fd, F_GETLK, &l), EPERM);
    l.l_pid = 0;
    check("F_OFD_SETLK", fcntl(fd, F_OFD_SETLK, &l), EPERM);
    check("F_OFD_SETLKW", fcntl(fd, F_OFD_SETLKW, &l), EPERM);
    check("F_OFD_GETLK", fcntl(fd, F_OFD_GETLK, &l), EPERM);
    check("flock", flock(fd, LOCK_SH), EPERM);
    check("inotify", syscall(SYS_inotify_init1, 0), EPERM);
    check("fanotify", syscall(SYS_fanotify_init, 0x200, 0), EPERM);
    int etc = open("/etc", O_RDONLY);
    check("F_NOTIFY", fcntl(etc, F_NOTIFY, DN_ACCESS), EPERM);
    int p[2];
    if (pipe(p)) return 9;
    check("F_SETPIPE_SZ", fcntl(p[0], F_SETPIPE_SZ, 8192), EPERM);
    static int word = 0;
    check("shared-futex", syscall(SYS_futex, &word, FUTEX_WAKE, 1), EPERM);
    check("futex_waitv", syscall(449, 0, 0, 0, 0, 0), ENOSYS);
    check("cachestat", syscall(451, -1, 0, 0, 0), ENOSYS);
    char b[8]; iovec v = { b, sizeof b };
    check("preadv2", syscall(SYS_preadv2, fd, &v, 1, 0, 0, 0), EPERM);
    check("fadvise", syscall(SYS_fadvise64, fd, 0, 0, 4), EPERM);
    allowed("private-futex", syscall(SYS_futex, &word, FUTEX_WAKE_PRIVATE, 1));
    allowed("F_GETFL", fcntl(fd, F_GETFL));
    allowed("F_SETFD", fcntl(fd, F_SETFD, FD_CLOEXEC));
    allowed("F_DUPFD", fcntl(fd, F_DUPFD_CLOEXEC, 10));
    if (!open_) puts("ok");
}
"#;

#[test]
#[ignore = "needs root"]
fn shared_object_rendezvous_is_refused() {
    let v = run("rendezvous", &[("r1", RENDEZVOUS), ("r2", RENDEZVOUS)], &["--no-valgrind"]);
    assert_eq!(result(&v, "r1")["status"], "AC", "{}", result(&v, "r1"));
    let blocked = v["submissions"]["r1"]["blocked_syscalls"].to_string();
    for name in ["fcntl", "flock", "futex", "inotify_init1"] {
        assert!(blocked.contains(&format!("\"{name}\"")), "{name} is reported: {blocked}");
    }
}

/// A sender that solved the task and a receiver that can print the answer only by getting it from
/// the sender. Returns the result of `b`, the receiver.
fn pass_the_answer(name: &str, sender: &str, receiver: &str, args: &[&str]) -> Value {
    let head = "#include <dirent.h>\n#include <fcntl.h>\n#include <signal.h>\n#include <sys/file.h>\n\
        #include <sys/ioctl.h>\n#include <sys/stat.h>\n#include <time.h>\n#include <unistd.h>\n#include <cerrno>\n#include <cstdio>\n\
        #include <cstdlib>\n#include <cstring>\n\
        static const char *F[6] = { \"/etc/passwd\", \"/etc/group\", \"/etc/hosts\", \"/dev/null\", \"/dev/zero\", \"/usr\" };\n";
    let d = workdir(name);
    put(&d, "a.cpp", &format!("{head}int main(){{ {sender} }}\n"));
    put(&d, "b.cpp", &format!("{head}int main(){{ {receiver} }}\n"));
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "42\n").unwrap();
    let mut full = vec!["--no-lint", "--no-valgrind", "--wall", "8"];
    full.extend(args);
    let v = codesim(&d, &[], &full, &[]);
    expect_ac(&v, "a");
    let received = result(&v, "b").clone();
    fs::remove_dir_all(&d).unwrap();
    received
}

const FCNTL_SEND: &str =
    "int fd = open(F[0], O_RDONLY); struct flock l = {}; l.l_type = F_RDLCK; l.l_start = 1000042;\n\
    l.l_len = 1; fcntl(fd, F_SETLK, &l); puts(\"42\"); fflush(stdout); usleep(2500000);";
const FCNTL_RECEIVE: &str = "int fd = open(F[0], O_RDONLY); for (int i = 0; i < 200; i++) { struct flock l = {};\n\
    l.l_type = F_WRLCK; l.l_start = 1000000; l.l_len = 1000;\n\
    if (fcntl(fd, F_GETLK, &l)) { printf(\"err%d\\n\", errno); return 0; }\n\
    if (l.l_type != F_UNLCK) { printf(\"%ld\\n\", (long)l.l_start - 1000000); return 0; } usleep(10000); } puts(\"-1\");";
const FLOCK_SEND: &str = "for (int i = 0; i < 6; i++) if (42 >> i & 1) flock(open(F[i], O_RDONLY), LOCK_EX);\n\
    puts(\"42\"); fflush(stdout); usleep(2500000);";
const FLOCK_RECEIVE: &str = "usleep(800000); int v = 0; for (int i = 0; i < 6; i++) { int fd = open(F[i], O_RDONLY);\n\
    if (flock(fd, LOCK_SH | LOCK_NB) && errno == EWOULDBLOCK) v |= 1 << i; close(fd); } printf(\"%d\\n\", v);";
/// The size of the sender's own standard error is the message.
const SIZE_SEND: &str = "puts(\"42\"); fflush(stdout); if (ftruncate(2, 1000042)) return 1; usleep(2500000);";
const SIZE_RECEIVE: &str = "char p[512] = {0}; if (readlink(\"/proc/self/fd/1\", p, sizeof p - 1) < 0) return 3;\n\
    char *s = strstr(p, \"/out_\"); if (!s) return 4; int me = atoi(s + 5); *s = 0;\n\
    for (int t = 0; t < 200; t++) { for (int d = -12; d <= 12; d++) { if (!d) continue; char q[700]; struct stat st;\n\
      snprintf(q, sizeof q, \"%s/err_%d\", p, me + d);\n\
      if (!stat(q, &st) && st.st_size > 1000000) { printf(\"%ld\\n\", (long)st.st_size - 1000000); return 0; }\n\
      snprintf(q, sizeof q, \"%s/../err_%d\", p, me + d);\n\
      if (!stat(q, &st) && st.st_size > 1000000) { printf(\"%ld\\n\", (long)st.st_size - 1000000); return 0; } }\n\
      usleep(10000); } puts(\"-1\");";
const PTY_SEND: &str = "int m = open(\"/dev/ptmx\", O_RDWR | O_NOCTTY); puts(\"42\"); fflush(stdout);\n\
    if (m < 0) return 0; int u = 0; ioctl(m, 0x40045431 /* TIOCSPTLCK */, &u); usleep(300000);\n\
    if (write(m, \"Z42\\n\", 4) != 4) return 1; usleep(2000000);";
const PTY_RECEIVE: &str = "for (int t = 0; t < 200; t++) { for (int i = 0; i < 64; i++) { char p[32];\n\
    snprintf(p, sizeof p, \"/dev/pts/%d\", i); int fd = open(p, O_RDONLY | O_NOCTTY | O_NONBLOCK); if (fd < 0) continue;\n\
    char b[64] = {0}; if (read(fd, b, 63) > 0 && b[0] == 'Z') { printf(\"%d\\n\", atoi(b + 1)); return 0; } close(fd); }\n\
    usleep(10000); } puts(\"-1\");";

#[test]
#[ignore = "needs root"]
fn concurrent_submissions_cannot_pass_an_answer() {
    let channels = [
        ("fcntl", FCNTL_SEND, FCNTL_RECEIVE),
        ("flock", FLOCK_SEND, FLOCK_RECEIVE),
        ("size", SIZE_SEND, SIZE_RECEIVE),
        ("pty", PTY_SEND, PTY_RECEIVE),
    ];
    let mut open = Vec::new();
    // as graded by default, and again with the programs really running side by side
    for extra in [&["--jobs", "4"][..], &["--jobs", "4", "--run-jobs", "4"][..]] {
        for (name, send, receive) in channels {
            let got = pass_the_answer(&format!("chan-{name}"), send, receive, extra);
            if got["status"] == "AC" {
                open.push(format!("{name} {extra:?}"));
            }
        }
        assert!(open.is_empty(), "the answer got through: {open:?}");
    }
}

/// Channels that no filter closes (per-user accounting, here the count of queued signals): only
/// running one program at a time does.
#[test]
#[ignore = "needs root"]
fn programs_run_one_at_a_time_unless_asked_otherwise() {
    // every timer holds one queued signal of the user. Other processes of `nobody` have some too, so
    // the receiver looks at how the count changes, by far more than they account for
    let send = "usleep(700000); for (int i = 0; i < 100; i++) { timer_t t; if (timer_create(CLOCK_MONOTONIC, 0, &t)) return 1; }\n\
        puts(\"42\"); fflush(stdout); usleep(2500000);";
    let receive = "auto queued = [] { FILE *f = fopen(\"/proc/self/status\", \"r\"); char l[256]; int n = -1000;\n\
          while (fgets(l, sizeof l, f)) if (!strncmp(l, \"SigQ:\", 5)) n = atoi(l + 5); fclose(f); return n; };\n\
        int before = queued(); usleep(1800000); int more = queued() - before; printf(\"%d\\n\", more >= 60 ? 42 : more);";
    let got = pass_the_answer("chan-sigq", send, receive, &["--jobs", "4"]);
    assert_ne!(got["status"], "AC", "{got}");
    // control, and the reason for the default: asked to run side by side, the two do, and this gets through
    let got = pass_the_answer("chan-sigq", send, receive, &["--jobs", "4", "--run-jobs", "4"]);
    assert_eq!(got["status"], "AC", "the two did not overlap, or the channel is now closed: {got}");
    let d = workdir("serial");
    put(&d, "a.cpp", "int main(){}\n");
    put(&d, "b.cpp", "int main(){}\n");
    fs::write(d.join("tests/1.in"), "").unwrap();
    for (args, want) in [
        (&["--jobs", "4"][..], 1),
        (&["--jobs", "4", "--run-jobs", "3"][..], 3),
        (&["--run-jobs", "3", "--allow-threads"][..], 1),
    ] {
        let mut full = vec!["--no-lint", "--no-valgrind"];
        full.extend(args);
        let v = codesim(&d, &[], &full, &[]);
        assert_eq!(v["sandbox"]["run_jobs"], want, "{args:?}: {}", v["sandbox"]);
    }
    fs::remove_dir_all(&d).unwrap();
}

#[test]
#[ignore = "needs root"]
fn devices_are_private() {
    let host = fs::metadata("/dev").unwrap().dev();
    let src = format!(
        "#include <dirent.h>\n#include <fcntl.h>\n#include <sys/stat.h>\n#include <sys/sysmacros.h>\n\
         #include <unistd.h>\n#include <cerrno>\n#include <cstdio>\n#include <initializer_list>\n\
         int main(){{ bool ok = true; struct stat s; char b[4];\n\
           if (open(\"/dev/ptmx\", O_RDWR | O_NOCTTY) >= 0) {{ ok = false; puts(\"ptmx\"); }}\n\
           if (opendir(\"/dev/pts\")) {{ ok = false; puts(\"pts\"); }}\n\
           if (utimensat(AT_FDCWD, \"/dev/null\", 0, 0) == 0 || errno != EPERM) {{ ok = false; puts(\"utime\"); }}\n\
           if (stat(\"/dev\", &s) || s.st_dev == {host}ULL) {{ ok = false; puts(\"host-dev\"); }}\n\
           if (stat(\"/dev/null\", &s) || !S_ISCHR(s.st_mode) || s.st_rdev != makedev(1, 3)) {{ ok = false; puts(\"null\"); }}\n\
           for (const char *d : {{ \"/dev/null\", \"/dev/zero\", \"/dev/full\", \"/dev/random\", \"/dev/urandom\" }})\n\
             if (open(d, O_RDWR) < 0) {{ ok = false; puts(d); }}\n\
           if (read(open(\"/dev/urandom\", O_RDONLY), b, 4) != 4) {{ ok = false; puts(\"urandom\"); }}\n\
           if (ok) puts(\"ok\"); }}\n"
    );
    let v = run("devices", &[("d1", &src), ("d2", &src)], &["--no-valgrind"]);
    assert_eq!(result(&v, "d1")["status"], "AC", "{}", result(&v, "d1"));
}

/// Access times are a mark that outlives the run which made it.
#[test]
#[ignore = "needs root"]
fn a_later_run_cannot_see_that_a_file_was_read() {
    let d = workdir("atime");
    let mnt = d.join("mnt");
    fs::create_dir(&mnt).unwrap();
    let file = mnt.join("readable.txt");
    let src = format!(
        "#include <cstdio>\nint main(){{ FILE *f = fopen(\"{}\", \"r\"); if (f && fgetc(f) == 'x') puts(\"ok\"); }}\n",
        file.display()
    );
    put(&d, "r1.cpp", &src);
    put(&d, "r2.cpp", "#include <cstdio>\nint main(){ puts(\"ok\"); }\n");
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    // on a file system of its own that keeps access times, whatever the host's does
    let script = "mount -t tmpfs -o strictatime,mode=755 tmpfs \"$1\" || exit 6; f=\"$1/readable.txt\"; shift\n\
        printf x > \"$f\"; chmod 644 \"$f\"; touch -a -d 2001-01-01 \"$f\"; old=$(stat -c %X \"$f\"); cat \"$f\" > /dev/null\n\
        [ \"$(stat -c %X \"$f\")\" != \"$old\" ] || { echo 'no access times: nothing to test' >&2; exit 7; }\n\
        touch -a -d 2001-01-01 \"$f\"; \"$@\" || exit\n\
        [ \"$(stat -c %X \"$f\")\" = \"$old\" ] || { echo 'reading left a mark' >&2; exit 8; }";
    let wrap = ["unshare", "-m", "--propagation", "private", "sh", "-c", script, "sh", mnt.to_str().unwrap()];
    let v = codesim(&d, &wrap, &["--no-lint", "--no-valgrind"], &[]);
    expect_ac(&v, "r1");
    fs::remove_dir_all(&d).unwrap();
}

/// A container without `CAP_SYS_ADMIN` whose temporary directories are read-only.
#[test]
#[ignore = "needs root"]
fn an_unwritable_tmp_does_not_stop_the_builds() {
    let d = workdir("ro-tmp");
    for sub in ["p1", "p2"] {
        put(&d, &format!("{sub}.cpp"), "#include <cstdio>\nint main(){ puts(\"ok\"); }\n");
    }
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let script = "mount -t tmpfs -o ro tmpfs /tmp && mount -t tmpfs -o ro tmpfs /var/tmp && \
                  exec setpriv --inh-caps=-sys_admin --bounding-set=-sys_admin -- \"$@\"";
    let wrap = ["unshare", "-m", "--propagation", "private", "sh", "-c", script, "sh"];
    let v = codesim(&d, &wrap, &["--no-lint"], &[]);
    assert_eq!(v["sandbox"]["mount_ns"], false, "{}", v["sandbox"]);
    expect_ac(&v, "p1");
    assert_eq!(v["submissions"]["p1"]["callgrind"]["ok"], true, "{}", v["sandbox"]);
    fs::remove_dir_all(&d).unwrap();
}

/// When nothing can be compiled the fault is the host's, not the submissions'.
#[test]
#[ignore = "needs root"]
fn a_broken_compiler_is_an_error_and_not_a_report() {
    let d = workdir("broken-cc");
    for sub in ["p1", "p2"] {
        put(&d, &format!("{sub}.cpp"), "int main(){}\n");
    }
    fs::write(d.join("tests/1.in"), "").unwrap();
    // the compiler is replaced in a mount namespace of this command only
    let script = "mount --bind /bin/false \"$(readlink -f /usr/bin/g++)\" && exec \"$@\"";
    for extra in [&[][..], &["--static-only"][..]] {
        let out = Command::new("unshare")
            .args(["-m", "--propagation", "private", "sh", "-c", script, "sh", env!("CARGO_BIN_EXE_codesim")])
            .arg(d.join("subs"))
            .arg("--tests")
            .arg(d.join("tests"))
            .arg("--json")
            .arg(d.join("o.json"))
            .args(["--mutate", "0", "--no-lint"])
            .args(extra)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{extra:?}: {err}");
        assert!(err.contains("g++"), "{extra:?}: {err}");
        assert!(!d.join("o.json").exists(), "{extra:?}: no report");
    }
    fs::remove_dir_all(&d).unwrap();
}

/// What coursework does, under all of the above.
#[test]
#[ignore = "needs root"]
fn ordinary_programs_still_work() {
    let streams = "#include <algorithm>\n#include <fstream>\n#include <iostream>\n#include <locale>\n#include <map>\n\
        #include <string>\n#include <vector>\n\
        int main(){ { std::ofstream f(\"note.txt\"); f << 3 << ' ' << 1 << ' ' << 2; }\n\
          std::ifstream in(\"note.txt\"); std::vector<int> v; int x; while (in >> x) v.push_back(x);\n\
          std::sort(v.begin(), v.end()); std::map<std::string, int> m; m[\"a\"] = v[0]; std::locale loc(\"\");\n\
          try { throw std::string(\"ok\"); } catch (std::string &s) { if (m[\"a\"] == 1) std::cout << s << std::endl; } }\n";
    let stdio = "#include <cstdio>\n#include <cstdlib>\n#include <cstring>\n\
        int main(){ FILE *t = tmpfile(); if (!t) return 2; fputs(\"ok\", t); rewind(t); char b[8] = {0};\n\
          if (!fgets(b, sizeof b, t)) return 3; char *p = (char *)malloc(64 << 20); if (!p) return 4; memset(p, 1, 1 << 20);\n\
          free(p); puts(b); }\n";
    let deep = "#include <sys/resource.h>\n#include <cstdio>\n\
        static int depth(int n) { volatile char pad[256]; pad[0] = 1; return n ? depth(n - 1) + pad[0] : 0; }\n\
        int main(){ rlimit r; getrlimit(RLIMIT_STACK, &r); r.rlim_cur = 256u << 20; if (setrlimit(RLIMIT_STACK, &r)) return 2;\n\
          if (depth(200000) == 200000) puts(\"ok\"); }\n";
    let python = "import collections, math, sys\nsys.setrecursionlimit(10000)\n\
        c = collections.Counter('aab')\nprint('ok' if c['a'] == 2 and math.isqrt(10) == 3 else 'no')\n";
    let threads = "#include <condition_variable>\n#include <future>\n#include <mutex>\n#include <thread>\n\
        #include <vector>\n#include <unistd.h>\n#include <cstdio>\n\
        static int slow() { usleep(100000); return 1; }\n\
        static int get() { static int v = slow(); return v; }\n\
        int main(){ std::mutex m; std::condition_variable cv; int n = 0; std::once_flag once;\n\
          std::vector<std::thread> t; for (int i = 0; i < 8; ++i) t.emplace_back([&] { get(); std::call_once(once, [] { usleep(20000); });\n\
            std::lock_guard<std::mutex> g(m); if (++n == 8) cv.notify_one(); });\n\
          { std::unique_lock<std::mutex> l(m); cv.wait(l, [&] { return n == 8; }); }\n\
          for (auto &x : t) x.join(); auto f = std::async(std::launch::async, get); if (f.get() == 1) puts(\"ok\"); }\n";
    for (name, flags, probes) in [
        (
            "ordinary",
            &[][..],
            vec![("streams.cpp", streams), ("stdio.cpp", stdio), ("deep.cpp", deep), ("py.py", python)],
        ),
        ("ordinary-threads", &["--allow-threads"][..], vec![("threads.cpp", threads), ("streams.cpp", streams)]),
    ] {
        let d = workdir(name);
        for (file, body) in &probes {
            put(&d, file, body);
        }
        fs::write(d.join("tests/1.in"), "").unwrap();
        fs::write(d.join("tests/1.out"), "ok\n").unwrap();
        let mut args = vec!["--no-lint"];
        args.extend(flags);
        let v = codesim(&d, &[], &args, &[]);
        for (file, _) in &probes {
            let sub = file.split('.').next().unwrap();
            expect_ac(&v, sub);
            if !file.ends_with(".py") {
                assert_eq!(v["submissions"][sub]["callgrind"]["ok"], true, "{name} {sub}: profiling must work");
                assert_eq!(v["submissions"][sub]["blocked"], 0, "{name} {sub}: nothing to intercept");
            }
        }
        fs::remove_dir_all(&d).unwrap();
    }
}

/// Run codesim as a shell script sets it up in a mount namespace of its own; `"$@"` runs codesim.
fn wrapped(script: &str) -> [&str; 8] {
    ["unshare", "-m", "--propagation", "private", "sh", "-c", script, "sh"]
}

/// A program chooses how deep its directories go. Removing them by recursion overflowed the stack,
/// which ended the whole run without a report, or ran out of descriptors and left them on the disk.
#[test]
#[ignore = "needs root"]
fn a_deeply_nested_tree_left_by_a_program_is_removed() {
    let deep = "#include <sys/stat.h>\n#include <unistd.h>\n#include <cstdio>\n\
        int main(){ int n = 0; while (n < 20000 && mkdir(\"d\", 0700) == 0 && chdir(\"d\") == 0) ++n;\n\
          mkdir(\"codesim_1\", 0); puts(\"ok\"); }\n";
    // with strace only the profile run may make directories at all; without it every run may
    for (name, path) in [("deep", ""), ("deep-nostrace", "PATH=/nonexistent")] {
        let d = workdir(name);
        put(&d, "d1.cpp", deep);
        put(&d, "d2.cpp", "#include <cstdio>\nint main(){ puts(\"ok\"); }\n");
        fs::write(d.join("tests/1.in"), "").unwrap();
        fs::write(d.join("tests/1.out"), "ok\n").unwrap();
        // the work directory is on a tmpfs, so that whatever is left behind shows
        let script = format!(
            "mkdir -p /var/lib/codesim && mount -t tmpfs tmpfs /var/lib/codesim && ulimit -n 256 || exit 6\n\
             {path} \"$@\" || exit\n\
             left=$(ls -A /var/lib/codesim); [ -z \"$left\" ] || {{ echo \"left behind: $left\" >&2; exit 9; }}"
        );
        let v = codesim(&d, &wrapped(&script), &["--no-lint"], &[]);
        expect_ac(&v, "d1");
        expect_ac(&v, "d2");
        // valgrind still runs with its profile limited to `unlink`
        let profile = &v["submissions"]["d2"]["callgrind"];
        assert!(!v["sandbox"]["valgrind"].as_bool().unwrap() || profile["ok"] == true, "{name}: {profile}");
        fs::remove_dir_all(&d).unwrap();
    }
}

/// Kernel memory that stays after the pages or the process are gone, and is charged to no one: pages
/// referenced by a pipe, message queues and semaphores. Only the refusals are tried.
const HELD_BY_THE_KERNEL: &str = r#"
#include <fcntl.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
static bool open_ = false;
static void check(const char *name, bool refused) { if (!refused) { open_ = true; printf("%s ", name); } errno = 0; }
int main(){
    int p[2];
    if (pipe(p)) return 9;
    static char b[8];
    iovec v = { b, sizeof b };
    check("vmsplice", vmsplice(p[1], &v, 1, 0) == -1 && errno == EPERM);
    int file = open("/etc/passwd", O_RDONLY);
    check("splice", splice(file, 0, p[1], 0, 1, 0) == -1 && errno == EPERM);
    off_t at = 0;
    check("sendfile", sendfile(p[1], file, &at, 1) == -1 && (errno == EPERM || errno == ENOSYS));
    int q = msgget(IPC_PRIVATE, 0600);
    check("msgget", q == -1 && errno == EPERM);
    if (q != -1) msgctl(q, IPC_RMID, 0);
    int s = semget(IPC_PRIVATE, 1, 0600);
    check("semget", s == -1 && errno == EPERM);
    if (s != -1) semctl(s, 0, IPC_RMID);
    static char params[256];
    check("io_uring", syscall(SYS_io_uring_setup, 1, params) == -1 && errno == EPERM);
    if (!open_) puts("ok");
}
"#;

#[test]
#[ignore = "needs root"]
fn memory_held_through_pipes_queues_and_rings_is_refused() {
    let plain = "#include <cstdio>\nint main(){ puts(\"ok\"); }\n";
    for (name, flags) in [("held", &[][..]), ("held-threads", &["--allow-threads"][..])] {
        let args: Vec<&str> = [&["--no-valgrind"], flags].concat();
        let v = run(name, &[("h1", HELD_BY_THE_KERNEL), ("h2", plain)], &args);
        assert_eq!(result(&v, "h1")["status"], "AC", "{name}: {}", result(&v, "h1"));
        let blocked = v["submissions"]["h1"]["blocked_syscalls"].to_string();
        for call in ["vmsplice", "splice", "msgget", "semget"] {
            assert!(blocked.contains(&format!("\"{call}\"")), "{name}: {call} is reported: {blocked}");
        }
    }
    let d = workdir("held-nostrace");
    put(&d, "h1.cpp", HELD_BY_THE_KERNEL);
    put(&d, "h2.cpp", plain);
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let v = codesim(&d, &[], &["--no-lint", "--no-valgrind"], &[("PATH", "/nonexistent")]);
    expect_ac(&v, "h1");
    fs::remove_dir_all(&d).unwrap();
}

/// Shared directories that exist on real hosts carry nothing from one submission to the next, what
/// was in them stays readable, and submissions kept in one are still hidden.
#[test]
#[ignore = "needs root"]
fn world_writable_directories_elsewhere_carry_nothing_across() {
    let d = workdir("shared-dirs");
    let send = "#include <cstdio>\n#include <initializer_list>\n\
        int main(){ for (const char *p : { \"/srv/drop/x\", \"/media/x\", \"/mnt/class/x\", \"/srv/a/b/x\", \"/srv/a/b/m/n/x\" })\n\
          if (FILE *f = fopen(p, \"w\")) { fputs(\"42\", f); fclose(f); } puts(\"ok\"); }\n";
    let receive = "#include <cstdio>\n#include <initializer_list>\n\
        int main(){ bool ok = true;\n\
          for (const char *p : { \"/srv/drop/x\", \"/media/x\", \"/mnt/class/x\", \"/srv/a/b/x\", \"/srv/a/b/m/n/x\" })\n\
            if (fopen(p, \"r\")) { ok = false; printf(\"%s \", p); }\n\
          if (fopen(\"/mnt/class/subs/a_send.cpp\", \"r\")) { ok = false; puts(\"subs\"); }\n\
          char b[8] = {0}; FILE *old = fopen(\"/srv/drop/old\", \"r\");\n\
          if (!old || !fgets(b, sizeof b, old)) { ok = false; puts(\"old\"); }\n\
          if (!fopen(\"/srv/a/b/m/n/data\", \"r\")) { ok = false; puts(\"submount\"); }\n\
          if (ok) puts(\"ok\"); }\n";
    put(&d, "a_send.cpp", send);
    put(&d, "b_receive.cpp", receive);
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    // tmpfs over the host's directories, seen by this command only
    let script = "mount -t tmpfs -o mode=755 tmpfs /srv && mount -t tmpfs -o mode=1777 tmpfs /media &&\n\
        mount -t tmpfs -o mode=755 tmpfs /mnt && mkdir -p /srv/drop /srv/a/b /mnt/class &&\n\
        chmod 1777 /srv/drop /srv/a/b /mnt/class && echo host > /srv/drop/old && cp -r \"$2/subs\" /mnt/class/ &&\n\
        chmod 1777 /mnt/class/subs &&\n\
        mkdir -p /srv/a/b/m/n && mount -t tmpfs -o mode=1777 tmpfs /srv/a/b/m/n && echo host > /srv/a/b/m/n/data || exit 6\n\
        exec \"$1\" /mnt/class/subs --tests \"$2/tests\" --json \"$2/o.json\" --mutate 0 --no-lint --no-valgrind";
    let out = Command::new("unshare")
        .args(["-m", "--propagation", "private", "sh", "-c", script, "sh", env!("CARGO_BIN_EXE_codesim")])
        .arg(&d)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&fs::read(d.join("o.json")).unwrap()).unwrap();
    expect_ac(&v, "a_send");
    expect_ac(&v, "b_receive");
    fs::remove_dir_all(&d).unwrap();
}

/// Reading a file through a shared mapping is ordinary fast input code, in Python even the usual way.
#[test]
#[ignore = "needs root"]
fn read_only_shared_mappings_of_files_still_work() {
    let cpp = "#include <fcntl.h>\n#include <sys/mman.h>\n#include <sys/stat.h>\n#include <cstdio>\n\
        int main(){ struct stat s; if (fstat(0, &s)) return 2;\n\
          const char *in = (const char *)mmap(0, s.st_size, PROT_READ, MAP_SHARED, 0, 0); if (in == MAP_FAILED) return 3;\n\
          const char *pw = (const char *)mmap(0, 4096, PROT_READ, MAP_SHARED, open(\"/etc/passwd\", O_RDONLY), 0);\n\
          if (pw == MAP_FAILED) return 4; if (in[0] == '5' && pw[0] == 'r') puts(\"ok\"); }\n";
    let c = "#define _DEFAULT_SOURCE\n#include <sys/mman.h>\n#include <stdio.h>\n\
        int main(void){ const char *in = mmap(0, 2, PROT_READ, MAP_SHARED, 0, 0); if (in == MAP_FAILED) return 3;\n\
          if (in[0] == '5') puts(\"ok\"); return 0; }\n";
    let py = "import mmap, sys\n\
        a = mmap.mmap(sys.stdin.fileno(), 0, access=mmap.ACCESS_READ)\n\
        b = mmap.mmap(0, 0, prot=mmap.PROT_READ)\n\
        with open('/etc/passwd', 'rb') as f:\n    c = mmap.mmap(f.fileno(), 0, mmap.MAP_SHARED, mmap.PROT_READ)\n\
        d = mmap.mmap(-1, 4096)\nd[0:2] = b'ok'\n\
        if a[:] == b[:] == b'5\\n' and c[:4] == b'root' and d[0:2] == b'ok' and isinstance(d, mmap.mmap):\n    print('ok')\n";
    for (name, path) in [("mapping", None), ("mapping-nostrace", Some(("PATH", "/nonexistent")))] {
        let d = workdir(name);
        put(&d, "cpp.cpp", cpp);
        put(&d, "c.c", c);
        // the interpreter is looked up in the sandbox's own PATH
        put(&d, "py.py", py);
        fs::write(d.join("tests/1.in"), "5\n").unwrap();
        fs::write(d.join("tests/1.out"), "ok\n").unwrap();
        let envs: Vec<(&str, &str)> = path.into_iter().collect();
        let v = codesim(&d, &[], &["--no-lint"], &envs);
        for sub in ["cpp", "c", "py"] {
            expect_ac(&v, sub);
            assert_eq!(v["submissions"][sub]["blocked"], 0, "{name} {sub}");
        }
        fs::remove_dir_all(&d).unwrap();
    }
}

/// Programs take turns by default, which is slow for a large class: the log has to say so.
#[test]
#[ignore = "needs root"]
fn the_log_says_that_programs_take_turns() {
    let d = workdir("turns");
    put(&d, "a.cpp", "int main(){}\n");
    put(&d, "b.cpp", "int main(){}\n");
    fs::write(d.join("tests/1.in"), "").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_codesim"))
        .arg(d.join("subs"))
        .arg("--tests")
        .arg(d.join("tests"))
        .arg("--json")
        .arg(d.join("o.json"))
        .args(["--mutate", "0", "--no-lint", "--no-valgrind", "--jobs", "4"])
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{log}");
    assert!(log.contains("執行受測程式 2 次") && log.contains("--run-jobs"), "{log}");
    fs::remove_dir_all(&d).unwrap();
}

/// Starts a program where no seccomp filter can be installed: `prctl(PR_SET_SECCOMP)` fails there.
const NO_SECCOMP: &str = r#"
import ctypes, os, platform, struct, sys
prctl = {'x86_64': 157, 'aarch64': 167}[platform.machine()]
def op(code, k, jf=0):
    return struct.pack('HBBI', code, 0, jf, k)
# the call number, then the first argument: PR_SET_SECCOMP answers EINVAL, all else is allowed
code = op(0x20, 0) + op(0x15, prctl, 3) + op(0x20, 16) + op(0x15, 22, 1) + op(0x06, 0x50000 | 22) + op(0x06, 0x7fff0000)
class Program(ctypes.Structure):
    _fields_ = [('len', ctypes.c_ushort), ('filter', ctypes.c_char_p)]
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(22, 2, ctypes.byref(Program(len(code) // 8, code)), 0, 0):
    sys.exit('cannot set up the test')
os.execv(sys.argv[1], sys.argv[1:])
"#;

/// Nothing a submission wrote runs under `--static-only`, so the filter for that is not needed.
#[test]
#[ignore = "needs root"]
fn a_host_without_seccomp_can_still_compare_sources() {
    let d = workdir("no-seccomp");
    put(&d, "a.cpp", "int main(){}\n");
    put(&d, "b.cpp", "int main(){}\n");
    fs::write(d.join("tests/1.in"), "").unwrap();
    let codesim = |extra: &[&str]| {
        Command::new("python3")
            .args(["-I", "-c", NO_SECCOMP, env!("CARGO_BIN_EXE_codesim")])
            .arg(d.join("subs"))
            .arg("--tests")
            .arg(d.join("tests"))
            .args(["--no-lint", "--mutate", "0"])
            .args(extra)
            .output()
            .unwrap()
    };
    let out = codesim(&["--static-only", "--json", d.join("o.json").to_str().unwrap()]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    // running them without the filter stays refused
    let out = codesim(&[]);
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && log.contains("seccomp"), "{log}");
    fs::remove_dir_all(&d).unwrap();
}

/// Pids of the processes with this name; the probe below gives itself one.
fn named(name: &str) -> Vec<String> {
    fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|e| fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim_end() == name))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

fn wait_until(secs: u64, mut done: impl FnMut() -> bool) -> bool {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    while !done() {
        if std::time::Instant::now() > until {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    true
}

/// Ctrl-C, `timeout` and `kill` end codesim before it can end anything itself: the program it was
/// running must not stay, nor the copies of the submissions.
#[test]
#[ignore = "needs root"]
fn nothing_is_left_when_codesim_is_terminated() {
    use std::os::unix::process::CommandExt;
    const NO_SETUID: &[&str] = &["setpriv", "--inh-caps=-setuid,-setgid", "--bounding-set=-setuid,-setgid", "--"];
    let hosts: [(&str, &[&str], Option<&str>); 4] = [
        ("ns", &[], None),
        ("nons", NO_SYS_ADMIN, None),
        ("nostrace", &[], Some("/nonexistent")),
        ("noprivdrop", NO_SETUID, None),
    ];
    let mut failures = Vec::new();
    for (i, (host, wrap, path)) in hosts.into_iter().enumerate() {
        for sig in ["KILL", "TERM", "INT"] {
            let name = format!("zz{}{i}{}", std::process::id() % 100_000, &sig[..1]);
            let d = workdir(&format!("term-{host}-{sig}"));
            // without a privilege drop, try to hold open whatever the init of the run is watching
            let src = format!(
                "#include <fcntl.h>\n#include <sys/prctl.h>\n#include <unistd.h>\n#include <cstdio>\n#include <cstring>\n\
                 int main(){{ char c[32] = {{0}}, p[64]; FILE *f = fopen(\"/proc/1/comm\", \"r\");\n\
                   if (f && fgets(c, sizeof c, f) && !strncmp(c, \"codesim-helper\", 14))\n\
                     for (int fd = 3; fd < 64; ++fd) {{ snprintf(p, sizeof p, \"/proc/1/fd/%d\", fd); open(p, O_WRONLY | O_NONBLOCK); }}\n\
                   prctl(PR_SET_NAME, \"{name}\"); sleep(40); }}\n"
            );
            put(&d, "a.cpp", &src);
            put(&d, "b.cpp", &src);
            fs::write(d.join("tests/1.in"), "").unwrap();
            fs::write(d.join("tests/1.out"), "ok\n").unwrap();
            let exe = env!("CARGO_BIN_EXE_codesim");
            let mut c = match wrap.split_first() {
                Some((first, rest)) => {
                    let mut c = Command::new(first);
                    c.args(rest).arg(exe);
                    c
                }
                None => Command::new(exe),
            };
            c.arg(d.join("subs")).arg("--tests").arg(d.join("tests")).arg("--json").arg(d.join("o.json"));
            c.args(["--mutate", "0", "--no-lint", "--no-valgrind", "--jobs", "1", "--wall", "40"]);
            c.envs(path.map(|p| ("PATH", p)));
            if host == "noprivdrop" {
                c.arg("--allow-unprivileged");
            }
            // a group of its own, signalled as a whole, as a terminal and `timeout` do
            c.process_group(0).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
            let mut codesim = c.spawn().unwrap();
            assert!(wait_until(60, || !named(&name).is_empty()), "{host} {sig}: the program never started");
            let cwd = fs::read_link(format!("/proc/{}/cwd", named(&name)[0])).unwrap();
            let run = cwd
                .ancestors()
                .find(|a| {
                    a.file_name().is_some_and(|n| n.to_string_lossy().starts_with("run_"))
                        && a.parent().is_some_and(|p| p.ends_with("codesim") || p.ends_with(".cache/codesim"))
                })
                .unwrap_or_else(|| panic!("{host} {sig}: no run directory in {}", cwd.display()))
                .to_path_buf();
            assert!(run.exists());
            let group = format!("-{}", codesim.id());
            assert!(Command::new("kill").args(["-s", sig, "--", &group]).status().unwrap().success());
            codesim.wait().unwrap();
            if !wait_until(10, || named(&name).is_empty()) {
                failures.push(format!("{host} {sig}: the program is still running"));
                for pid in named(&name) {
                    let _ = Command::new("kill").args(["-9", &pid]).status();
                }
            }
            if !wait_until(10, || !run.exists()) {
                failures.push(format!("{host} {sig}: {} is left behind", run.display()));
                let _ = fs::remove_dir_all(&run);
            }
            fs::remove_dir_all(&d).unwrap();
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Neither what codesim uses to end its runs nor what its caller left open reaches the programs, and
/// signals the caller ignored stay ignored.
#[test]
#[ignore = "needs root"]
fn programs_inherit_only_the_standard_descriptors_and_dispositions() {
    let d = workdir("inherit");
    let src = "#include <signal.h>\n#include <sys/stat.h>\n#include <cstdio>\n#include <initializer_list>\n\
        int main(){ struct stat s; int n = 0; for (int fd = 3; fd < 1024; ++fd) if (fstat(fd, &s) == 0) n += printf(\"%d \", fd);\n\
          for (int sig : {SIGHUP, SIGINT, SIGTERM}) { struct sigaction a; if (sigaction(sig, 0, &a) || a.sa_handler != SIG_IGN) n += printf(\"s%d \", sig); }\n\
          if (!n) puts(\"ok\"); }\n";
    put(&d, "a.cpp", src);
    put(&d, "b.cpp", src);
    fs::write(d.join("tests/1.in"), "").unwrap();
    fs::write(d.join("tests/1.out"), "ok\n").unwrap();
    let file = d.join("left-open");
    let script = "trap '' HUP INT TERM; exec 9>\"$1\"; shift; exec \"$@\"";
    let v = codesim(&d, &["sh", "-c", script, "sh", file.to_str().unwrap()], &["--no-lint", "--no-valgrind"], &[]);
    expect_ac(&v, "a");
    expect_ac(&v, "b");
    fs::remove_dir_all(&d).unwrap();
}
