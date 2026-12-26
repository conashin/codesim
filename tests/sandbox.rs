//! Containment tests for the execution sandbox. They need root, strace and namespaces:
//!   sudo -E cargo test --release --test sandbox -- --ignored
//! Every probe prints "ok" only when the sandbox stopped what it tried to do.
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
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
