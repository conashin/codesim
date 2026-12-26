//! Sandbox: compile & run untrusted submissions with syscall interception.
//!
//! Layers (each is used when the host supports it, and reported in the Excel '設定' sheet):
//!  1. rlimits      CPU time, address space, output file size, open files, no core dumps; under
//!     strace the CPU limit is set on the tracees only, so tracing does not use it up
//!  2. wall clock   timeout; the whole process group is killed
//!  3. namespaces   `unshare -n -i -m`: empty network namespace, private IPC, private mount namespace
//!     where /tmp, /var/tmp and /dev/shm are replaced by throw-away tmpfs
//!  4. privileges   the tracee runs as `nobody` (strace -u); compilers and linters via setpriv
//!  5. syscalls     `strace -f` records every syscall; dangerous ones are *intercepted* by fault
//!     injection (they return EPERM and never reach the kernel)
//!  6. filesystem   fresh working directory per run; trace files live where the tracee cannot reach
use crate::lang::{Lang, Submission};
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const CPP_STD: &str = "c++11";
pub const C_STD: &str = "c11";
/// Link the same shared libraries into every program so the loader start-up is uniform.
pub const LINK_UNIFORM: &[&str] = &["-Wl,--no-as-needed", "-lstdc++", "-lm", "-Wl,--as-needed"];
const LINK_UNIFORM_C: &[&str] = &["-Wl,--no-as-needed", "-lm", "-Wl,--as-needed"];

/// uid and gid of `nobody`
const NOBODY: u32 = 65534;

const BLOCK_PROCESS: &[&str] = &["fork", "vfork", "clone", "clone3"];
const BLOCK_NETWORK: &[&str] = &[
    "socket",
    "socketpair",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
    "sendto",
    "sendmsg",
    "recvfrom",
    "recvmsg",
];
const BLOCK_SYSTEM: &[&str] = &[
    "ptrace",
    "kill",
    "tkill",
    "tgkill",
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "reboot",
    "setuid",
    "setgid",
    "setreuid",
    "setregid",
    "setresuid",
    "setresgid",
    "init_module",
    "finit_module",
    "delete_module",
    "bpf",
    "perf_event_open",
    "personality",
    "unshare",
    "setns",
    "keyctl",
    "add_key",
    "request_key",
    // a ring does file and network I/O without the syscalls intercepted here
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
];
const BLOCK_FS: &[&str] = &[
    "unlink",
    "unlinkat",
    "rename",
    "renameat",
    "renameat2",
    "rmdir",
    "mkdir",
    "mkdirat",
    "chmod",
    "fchmod",
    "fchmodat",
    "chown",
    "fchown",
    "fchownat",
    "lchown",
    "link",
    "linkat",
    "symlink",
    "symlinkat",
    "truncate",
    "mknod",
    "mknodat",
];

/// Start-of-program marker: a constructor that runs after every shared-library initialiser and before
/// the student's own code. Everything before its syscall is loader noise and is cut from the trace.
pub const MARKER_PATH: &str = "/codesim-marker";
const MARKER_FILE: &str = "zz_codesim_marker.c";
const MARKER_SRC: &str = "#include <unistd.h>\n#include <fcntl.h>\n\
__attribute__((constructor(101))) static void codesim_marker(void) { (void)access(\"/codesim-marker\", F_OK); }\n";
const PY_LAUNCH: &str = "import os,sys;os.access('/codesim-marker',0);sys.argv=['main.py'];\
exec(compile(open('main.py',encoding='utf-8').read(),'main.py','exec'),{'__name__':'__main__'})";
const MOUNT_SCRIPT: &str = "for d in /tmp /var/tmp /dev/shm; do [ -d \"$d\" ] && \
mount -t tmpfs -o size=32m,mode=1777 tmpfs \"$d\" 2>/dev/null || true; done; exec \"$@\"";

#[derive(Clone, Debug)]
pub struct Limits {
    pub cpu_sec: u64,
    pub wall_sec: f64,
    pub mem_mb: u64,
    pub fsize_mb: u64,
    pub nofile: u64,
    pub out_cap: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { cpu_sec: 2, wall_sec: 6.0, mem_mb: 512, fsize_mb: 64, nofile: 64, out_cap: 1 << 20 }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SandboxInfo {
    pub strace: bool,
    pub namespaces: bool,
    pub mount_ns: bool,
    pub privdrop: bool,
    pub valgrind: bool,
    pub blocked: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Build {
    pub ok: bool,
    pub dir: PathBuf,
    pub log: String,
    pub exe: String,
    /// sources relative to `dir`
    pub rel_sources: Vec<String>,
    /// every submission file copied into `dir`
    pub files: Vec<CopiedFile>,
}

#[derive(Clone, Debug)]
pub struct CopiedFile {
    pub copy: PathBuf,
    pub original: PathBuf,
    pub is_source: bool,
}

#[derive(Clone, Debug, Default)]
pub struct RunResult {
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
    pub timed_out: bool,
    pub wall_ms: f64,
    pub stdout: Vec<u8>,
    pub stderr_tail: String,
    pub trace: Option<PathBuf>,
}

pub struct Sandbox {
    pub root: PathBuf,
    trace_dir: PathBuf,
    pub limits: Limits,
    pub info: SandboxInfo,
    ns_prefix: Vec<String>,
    kill_on_exit: bool,
    /// the tracees' CPU limit can be set from outside, leaving strace out of it
    tracee_limit: bool,
    /// first execve to refuse under valgrind (None: profiling is not possible here)
    valgrind_exec_from: Option<u32>,
    counter: AtomicUsize,
}

pub fn which(tool: &str) -> bool {
    std::env::var_os("PATH").map(|p| std::env::split_paths(&p).any(|d| d.join(tool).is_file())).unwrap_or(false)
}

fn probe(cmd: &[&str]) -> bool {
    Command::new(cmd[0])
        .args(&cmd[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn supports_kill_on_exit() -> bool {
    Command::new("strace")
        .arg("--help")
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("--kill-on-exit"))
}

/// Count the execve calls valgrind itself makes: some distributions ship `valgrind` as a shell
/// script, so the number differs. The result is the first execve the program may not make.
fn probe_valgrind(dir: &Path) -> Option<u32> {
    let log = dir.join("valgrind-probe.trace");
    let ok = Command::new("strace")
        .args(["-f", "-qq", "-e", "trace=execve", "-o"])
        .arg(&log)
        .args(["valgrind", "--tool=callgrind", "--callgrind-out-file=/dev/null", "/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let text = fs::read_to_string(&log).ok()?;
    let _ = fs::remove_file(&log);
    // the launching execve is in the log but not counted by strace's injection
    let execs = text.lines().filter(|l| l.contains("execve(") && l.ends_with("= 0")).count();
    (ok && execs > 0).then_some(execs as u32)
}

fn chmod(p: &Path, mode: u32) {
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(mode));
}

fn rand_hex() -> String {
    let mut b = [0u8; 8];
    if File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).is_err() {
        b = (std::process::id() as u64 ^ Instant::now().elapsed().as_nanos() as u64).to_le_bytes();
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn safe(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).take(40).collect()
}

fn signal_name(sig: i32) -> String {
    match sig {
        libc::SIGSEGV => "SIGSEGV".into(),
        libc::SIGABRT => "SIGABRT".into(),
        libc::SIGFPE => "SIGFPE".into(),
        libc::SIGKILL => "SIGKILL".into(),
        libc::SIGXCPU => "SIGXCPU".into(),
        libc::SIGXFSZ => "SIGXFSZ".into(),
        libc::SIGBUS => "SIGBUS".into(),
        libc::SIGILL => "SIGILL".into(),
        libc::SIGPIPE => "SIGPIPE".into(),
        libc::SIGSYS => "SIGSYS".into(),
        libc::SIGTERM => "SIGTERM".into(),
        n => format!("SIG{n}"),
    }
}

struct ExecSpec<'a> {
    cmd: &'a [String],
    cwd: &'a Path,
    stdin: Option<&'a Path>,
    stdout: Option<&'a Path>,
    stderr: Option<&'a Path>,
    wall_sec: f64,
    cpu_sec: u64,
    mem_mb: u64,
    fsize_mb: u64,
    /// `cmd` runs strace, so `cpu_sec` is meant for its tracees and not for strace itself
    traced: bool,
}

/// Lower the CPU limit of another process. `prlimit` runs as that process's user, which is all it
/// takes; reaching another user's process needs CAP_SYS_RESOURCE, which containers often lack.
fn limit_cpu(pid: u32, secs: u64, user: Option<u32>) -> bool {
    let mut c = Command::new("prlimit");
    c.arg(format!("--pid={pid}")).arg(format!("--cpu={secs}:{}", secs + 1));
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if let Some(u) = user {
        c.uid(u).gid(u);
    }
    c.status().is_ok_and(|s| s.success())
}

fn real_uid(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status.lines().find_map(|l| l.strip_prefix("Uid:"))?.split_ascii_whitespace().next()?.parse().ok()
}

fn children(pid: u32) -> Vec<u32> {
    let list = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap_or_default();
    list.split_ascii_whitespace().filter_map(|c| c.parse().ok()).collect()
}

/// Apply the CPU limit to every tracee below `root` that does not have it yet. `root` is strace (or
/// becomes strace through a chain of execs), and it is single-threaded. A child that has not yet
/// switched to the tracee's user is picked up on a later call.
fn limit_tracees(root: u32, secs: u64, user: Option<u32>, done: &mut HashSet<u32>) {
    let tracee_uid = user.or_else(|| real_uid(std::process::id()));
    let mut todo = children(root);
    while let Some(pid) = todo.pop() {
        if !done.contains(&pid) && real_uid(pid) == tracee_uid {
            limit_cpu(pid, secs, user);
            done.insert(pid);
        }
        todo.extend(children(pid));
    }
}

/// Whether the limit of a sandboxed process can be set from outside on this host.
fn can_limit_from_outside(user: Option<u32>) -> bool {
    let own = std::process::id();
    if !Path::new(&format!("/proc/{own}/task/{own}/children")).exists() {
        return false;
    }
    let mut c = Command::new("sleep");
    c.arg("5");
    if let Some(u) = user {
        c.uid(u).gid(u);
    }
    let Ok(mut child) = c.spawn() else { return false };
    let ok = limit_cpu(child.id(), 1, user);
    let _ = child.kill();
    let _ = child.wait();
    ok
}

impl Sandbox {
    pub fn new(limits: Limits, allow_threads: bool) -> Result<Sandbox> {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let is_root = unsafe { libc::geteuid() } == 0;
        // Must NOT live under /tmp (hidden by a tmpfs inside the sandbox) and must be traversable by nobody.
        let workroot = if is_root {
            PathBuf::from("/var/lib/codesim")
        } else {
            PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".cache/codesim")
        };
        fs::create_dir_all(&workroot).with_context(|| format!("無法建立工作目錄 {}", workroot.display()))?;
        if is_root {
            chmod(&workroot, 0o711);
        }
        let root = workroot.join(format!("run_{}", rand_hex()));
        fs::create_dir(&root)?;
        chmod(&root, 0o711);
        let trace_dir = root.join("traces");
        fs::create_dir(&trace_dir)?;
        chmod(&trace_dir, 0o700);

        let mut info = SandboxInfo { strace: which("strace"), valgrind: which("valgrind"), ..Default::default() };
        if !info.strace {
            info.notes.push("找不到 strace：無法攔截 syscall，行為比對只剩輸出等價性".into());
        }
        let kill_on_exit = info.strace && supports_kill_on_exit();
        if info.strace && !kill_on_exit {
            info.notes.push("strace 不支援 --kill-on-exit：追蹤器中止時受測程式可能脫離沙箱".into());
        }
        let mut ns_prefix: Vec<String> = Vec::new();
        if which("unshare") {
            for base in [&["unshare", "-n", "-i"][..], &["unshare", "-r", "-n", "-i"][..]] {
                let mut mnt: Vec<&str> = base.to_vec();
                mnt.extend(["-m", "--propagation", "private"]);
                let mut test = mnt.clone();
                test.extend(["sh", "-c", "mount -t tmpfs tmpfs /tmp"]);
                if probe(&test) {
                    ns_prefix = mnt.iter().map(|s| s.to_string()).collect();
                    ns_prefix.extend(["--", "sh", "-c", MOUNT_SCRIPT, "sh"].map(String::from));
                    info.namespaces = true;
                    info.mount_ns = true;
                    break;
                }
                let mut t2 = base.to_vec();
                t2.push("true");
                if probe(&t2) {
                    ns_prefix = base.iter().map(|s| s.to_string()).collect();
                    ns_prefix.push("--".into());
                    info.namespaces = true;
                    info.notes.push("無法建立 mount namespace：/tmp 等可寫目錄未隔離（僅偵測開檔寫入）".into());
                    break;
                }
            }
        }
        if !info.namespaces {
            info.notes.push("無法建立 network namespace：網路僅靠 syscall 攔截封鎖".into());
        }
        info.privdrop = is_root && probe(&["id", "nobody"]) && which("setpriv");
        if !info.privdrop {
            info.notes.push("未降權：受測程式與執行者同一使用者，可讀取執行者能讀的任何檔案".into());
        }
        let tracee_limit = info.strace && can_limit_from_outside(info.privdrop.then_some(NOBODY));
        if info.strace && !tracee_limit {
            info.notes
                .push("無法從外部設定受測程式的 CPU 上限：strace 一併受限，系統呼叫極多的程式可能被誤判超時".into());
        }
        let mut blocked: Vec<&str> = if allow_threads {
            info.notes.push("允許執行緒：clone/clone3 不攔截".into());
            vec!["fork", "vfork"]
        } else {
            BLOCK_PROCESS.to_vec()
        };
        blocked.extend(BLOCK_NETWORK.iter().chain(BLOCK_SYSTEM).chain(BLOCK_FS));
        info.blocked = blocked.iter().map(|s| s.to_string()).collect();
        let valgrind_exec_from = (info.strace && info.valgrind).then(|| probe_valgrind(&trace_dir)).flatten();
        if info.strace && info.valgrind && valgrind_exec_from.is_none() {
            info.notes.push("valgrind 無法在 strace 下啟動：不做 callgrind 剖析".into());
        }
        Ok(Sandbox {
            root,
            trace_dir,
            limits,
            info,
            ns_prefix,
            kill_on_exit,
            tracee_limit,
            valgrind_exec_from,
            counter: AtomicUsize::new(1),
        })
    }

    pub fn new_dir(&self, tag: &str) -> Result<(PathBuf, usize)> {
        let seq = self.counter.fetch_add(1, Ordering::SeqCst);
        let d = self.root.join(format!("{}_{}_{}", safe(tag), seq, rand_hex())); // unguessable name
        fs::create_dir(&d)?;
        chmod(&d, 0o777);
        Ok((d, seq))
    }

    fn exec(&self, s: &ExecSpec) -> Result<(Option<i32>, Option<i32>, bool, f64)> {
        let mut c = Command::new(&s.cmd[0]);
        c.args(&s.cmd[1..])
            .current_dir(s.cwd)
            .env_clear()
            .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LANG", "C.UTF-8")
            .env("LC_ALL", "C.UTF-8")
            .env("HOME", s.cwd)
            .stdin(match s.stdin {
                Some(p) => Stdio::from(File::open(p)?),
                None => Stdio::null(),
            });
        let out = s.stdout.map(File::create).transpose()?;
        let err = match (s.stderr, s.stdout, &out) {
            (Some(e), Some(o), Some(f)) if e == o => Some(f.try_clone()?),
            (e, _, _) => e.map(File::create).transpose()?,
        };
        c.stdout(out.map_or_else(Stdio::null, Stdio::from)).stderr(err.map_or_else(Stdio::null, Stdio::from));
        let from_outside = s.traced && self.tracee_limit;
        let cpu = if from_outside { s.cpu_sec.max(s.wall_sec.ceil() as u64 + 1) } else { s.cpu_sec };
        let (mem, fsz, nofile) = (s.mem_mb << 20, s.fsize_mb << 20, self.limits.nofile);
        // SAFETY: only async-signal-safe libc calls between fork and exec.
        unsafe {
            c.pre_exec(move || {
                libc::setsid();
                let set = |res, soft: u64, hard: u64| {
                    let r = libc::rlimit { rlim_cur: soft as libc::rlim_t, rlim_max: hard as libc::rlim_t };
                    libc::setrlimit(res, &r);
                };
                set(libc::RLIMIT_CPU, cpu, cpu + 1);
                set(libc::RLIMIT_AS, mem, mem);
                set(libc::RLIMIT_FSIZE, fsz, fsz);
                set(libc::RLIMIT_NOFILE, nofile, nofile);
                set(libc::RLIMIT_CORE, 0, 0);
                Ok(())
            });
        }
        let t0 = Instant::now();
        let mut child = c.spawn().with_context(|| format!("無法啟動 {}", s.cmd[0]))?;
        let deadline = t0 + Duration::from_secs_f64(s.wall_sec);
        // tracees inherit strace's limit and are then lowered to their own; strace, being
        // single-threaded, cannot reach the outer one before the wall clock ends the run
        let mut timed_out = false;
        let mut limited = HashSet::new();
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                // SAFETY: the child called setsid(), so its pid is its process-group id.
                unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                break child.wait()?;
            }
            if from_outside {
                limit_tracees(child.id(), s.cpu_sec, self.tracee_user(), &mut limited);
            }
            std::thread::sleep(Duration::from_millis(3));
        };
        Ok((status.code(), status.signal(), timed_out, t0.elapsed().as_secs_f64() * 1000.0))
    }

    /// The user the tracees run as, when it is not our own.
    fn tracee_user(&self) -> Option<u32> {
        self.info.privdrop.then_some(NOBODY)
    }

    fn drop_priv(&self) -> Vec<String> {
        if self.info.privdrop {
            ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--"].map(String::from).to_vec()
        } else {
            vec![]
        }
    }

    /// Run a compiler / linter on untrusted sources: no network, unprivileged, resource-limited.
    /// Returns (exit code, stdout and stderr interleaved).
    pub fn run_tool(&self, cmd: &[&str], cwd: &Path, wall_sec: f64) -> (Option<i32>, String) {
        let (rc, out) = self.tool(cmd, cwd, wall_sec, true);
        (rc, String::from_utf8_lossy(&out).into_owned())
    }

    /// Like `run_tool`, but returns stdout only (for tools whose output is parsed as data).
    pub fn run_capture(&self, cmd: &[&str], cwd: &Path, wall_sec: f64) -> (Option<i32>, Vec<u8>) {
        self.tool(cmd, cwd, wall_sec, false)
    }

    fn tool(&self, cmd: &[&str], cwd: &Path, wall_sec: f64, with_stderr: bool) -> (Option<i32>, Vec<u8>) {
        let seq = self.counter.fetch_add(1, Ordering::SeqCst);
        let log = self.root.join(format!("tool_{seq}.log"));
        let mut full = self.ns_prefix.clone();
        full.extend(self.drop_priv());
        full.extend(cmd.iter().map(|s| s.to_string()));
        let spec = ExecSpec {
            cmd: &full,
            cwd,
            stdin: None,
            stdout: Some(&log),
            stderr: with_stderr.then_some(&log),
            wall_sec,
            cpu_sec: wall_sec as u64,
            mem_mb: 4096,
            fsize_mb: 256,
            traced: false,
        };
        let rc = match self.exec(&spec) {
            Ok((code, _, false, _)) => code,
            _ => None,
        };
        let out = fs::read(&log).unwrap_or_default();
        let _ = fs::remove_file(&log);
        (rc, out)
    }

    pub fn build(&self, sub: &Submission) -> Result<Build> {
        let (d, _) = self.new_dir(&format!("build_{}", sub.name))?;
        let mut rel_sources = Vec::new();
        let mut files = Vec::new();
        for (p, is_src) in sub.headers.iter().map(|p| (p, false)).chain(sub.sources.iter().map(|p| (p, true))) {
            let rel =
                p.strip_prefix(&sub.base).map(Path::to_path_buf).unwrap_or_else(|_| p.file_name().unwrap().into());
            let dst = d.join(&rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
                chmod(parent, 0o777);
            }
            fs::copy(p, &dst)?;
            chmod(&dst, 0o644);
            files.push(CopiedFile { copy: dst, original: p.clone(), is_source: is_src });
            if is_src {
                rel_sources.push(rel.to_string_lossy().into_owned());
            }
        }
        Ok(Build { files, ..self.compile(sub.lang, d, rel_sources) })
    }

    pub fn build_baseline(&self, lang: Lang) -> Result<Build> {
        let (d, _) = self.new_dir(&format!("baseline_{}", lang.name()))?;
        let (fname, code) = match lang {
            Lang::Cpp => ("main.cpp", "#include <iostream>\nint main() { return 0; }\n"),
            Lang::C => ("main.c", "int main(void) { return 0; }\n"),
            Lang::Python => ("main.py", "pass\n"),
        };
        fs::write(d.join(fname), code)?;
        chmod(&d.join(fname), 0o644);
        Ok(self.compile(lang, d, vec![fname.to_string()]))
    }

    fn compile(&self, lang: Lang, d: PathBuf, rel_sources: Vec<String>) -> Build {
        let mut b =
            Build { ok: false, dir: d.clone(), log: String::new(), exe: "prog".into(), rel_sources, files: Vec::new() };
        let mut cmd: Vec<String> = Vec::new();
        match lang {
            Lang::Python => {
                if b.rel_sources.len() != 1 {
                    b.log = "Python 提交目前只支援單一檔案".into();
                    return b;
                }
                if b.rel_sources[0] != "main.py" {
                    let _ = fs::copy(d.join(&b.rel_sources[0]), d.join("main.py"));
                    chmod(&d.join("main.py"), 0o644);
                }
                b.exe = "main.py".into();
                cmd.extend(["python3", "-I", "-B", "-c"].map(String::from));
                cmd.push("import ast,sys; ast.parse(open(sys.argv[1],encoding='utf-8').read())".into());
                cmd.push("main.py".into());
            }
            Lang::Cpp | Lang::C => {
                let _ = fs::write(d.join(MARKER_FILE), MARKER_SRC);
                chmod(&d.join(MARKER_FILE), 0o644);
                let (cc, std, link) =
                    if lang == Lang::Cpp { ("g++", CPP_STD, LINK_UNIFORM) } else { ("gcc", C_STD, LINK_UNIFORM_C) };
                cmd.extend([
                    cc.to_string(),
                    format!("-std={std}"),
                    "-O2".into(),
                    "-pipe".into(),
                    "-o".into(),
                    "prog".into(),
                ]);
                cmd.extend(b.rel_sources.iter().cloned());
                cmd.push(MARKER_FILE.into());
                cmd.extend(link.iter().map(|s| s.to_string()));
            }
        }
        let refs: Vec<&str> = cmd.iter().map(String::as_str).collect();
        let (rc, log) = self.run_tool(&refs, &d, 60.0);
        b.ok = rc == Some(0) && d.join(&b.exe).exists();
        let tail: String = log.chars().rev().take(4000).collect::<Vec<_>>().into_iter().rev().collect();
        b.log = if rc.is_none() { format!("{tail}\n[codesim] 編譯逾時或無法啟動") } else { tail };
        b
    }

    /// `exec_from`: the first execve to refuse, counted per tracee. strace does not count the execve
    /// that launches the command, so 1 refuses every exec made by the program itself. valgrind execs
    /// its own binaries first, see `probe_valgrind`.
    fn strace_prefix(&self, trace: &Path, blocked: &[String], exec_from: u32) -> Vec<String> {
        let mut cmd = self.ns_prefix.clone();
        cmd.extend(["strace", "-f", "-qq", "-s", "80"].map(String::from));
        if self.kill_on_exit {
            // whatever ends strace (wall-clock kill, its own CPU limit) also ends every tracee,
            // including ones that left the process group with setsid()
            cmd.push("--kill-on-exit".into());
        }
        cmd.push("-o".into());
        cmd.push(trace.to_string_lossy().into_owned());
        if self.info.privdrop {
            cmd.extend(["-u", "nobody"].map(String::from));
        }
        // '?' = tolerate syscalls that do not exist on this architecture (e.g. fork/unlink on arm64)
        let list = blocked.iter().map(|s| format!("?{s}")).collect::<Vec<_>>().join(",");
        cmd.extend(["-e".to_string(), format!("inject={list}:error=EPERM")]);
        cmd.extend(["-e".to_string(), format!("inject=?execve,?execveat:error=EACCES:when={exec_from}+"), "--".into()]);
        cmd
    }

    pub fn run(&self, build: &Build, lang: Lang, stdin: Option<&Path>, tag: &str) -> Result<RunResult> {
        let lim = &self.limits;
        let (w, seq) = self.new_dir(&format!("run_{tag}"))?;
        fs::copy(build.dir.join(&build.exe), w.join(&build.exe))?;
        chmod(&w.join(&build.exe), 0o755);
        let prog: Vec<String> = if lang == Lang::Python {
            ["python3", "-I", "-B", "-S", "-c", PY_LAUNCH].map(String::from).to_vec()
        } else {
            vec![format!("./{}", build.exe)]
        };
        let trace = self.info.strace.then(|| self.trace_dir.join(format!("{}_{seq}.trace", safe(tag))));
        let mut cmd = match &trace {
            Some(t) => self.strace_prefix(t, &self.info.blocked, 1),
            None => self.ns_prefix.clone(),
        };
        cmd.extend(prog);
        let out = self.root.join(format!("out_{seq}"));
        let err = self.root.join(format!("err_{seq}"));
        let spec = ExecSpec {
            cmd: &cmd,
            cwd: &w,
            stdin,
            stdout: Some(&out),
            stderr: Some(&err),
            wall_sec: lim.wall_sec,
            cpu_sec: lim.cpu_sec,
            mem_mb: lim.mem_mb + 64,
            fsize_mb: lim.fsize_mb,
            traced: trace.is_some(),
        };
        let (code, sig, timed_out, wall_ms) = self.exec(&spec)?;
        let mut stdout = Vec::new();
        File::open(&out)?.take(lim.out_cap as u64).read_to_end(&mut stdout)?;
        let errb = fs::read(&err).unwrap_or_default();
        let stderr_tail = String::from_utf8_lossy(&errb[errb.len().saturating_sub(1500)..]).into_owned();
        for p in [&out, &err] {
            let _ = fs::remove_file(p);
        }
        let _ = fs::remove_dir_all(&w);
        Ok(RunResult { exit_code: code, signal: sig.map(signal_name), timed_out, wall_ms, stdout, stderr_tail, trace })
    }

    /// Run once under valgrind/callgrind — still inside the namespaces, as nobody, with the
    /// process/network syscalls intercepted. Returns the callgrind output file.
    pub fn profile(&self, build: &Build, lang: Lang, stdin: Option<&Path>, tag: &str) -> Result<Option<PathBuf>> {
        let Some(exec_from) = self.valgrind_exec_from.filter(|_| lang != Lang::Python) else {
            return Ok(None);
        };
        let (w, seq) = self.new_dir(&format!("prof_{tag}"))?;
        fs::copy(build.dir.join(&build.exe), w.join("prog"))?;
        chmod(&w.join("prog"), 0o755);
        let trace = self.trace_dir.join(format!("prof_{}_{seq}.trace", safe(tag)));
        // valgrind unlinks its own temp files, so the filesystem group is not intercepted here
        let blocked: Vec<String> =
            self.info.blocked.iter().filter(|b| !BLOCK_FS.contains(&b.as_str())).cloned().collect();
        let mut cmd = self.strace_prefix(&trace, &blocked, exec_from);
        cmd.extend(
            [
                "valgrind",
                "--tool=callgrind",
                "--callgrind-out-file=cg.out",
                "--dump-instr=no",
                "--compress-strings=no",
                "--compress-pos=no",
                "./prog",
            ]
            .map(String::from),
        );
        let spec = ExecSpec {
            cmd: &cmd,
            cwd: &w,
            stdin,
            stdout: None,
            stderr: None,
            wall_sec: self.limits.wall_sec * 15.0,
            cpu_sec: self.limits.cpu_sec * 15,
            mem_mb: 8192,
            fsize_mb: self.limits.fsize_mb,
            traced: true,
        };
        self.exec(&spec)?;
        let out = self.root.join(format!("cg_{}_{seq}.out", safe(tag)));
        let ok = fs::copy(w.join("cg.out"), &out).is_ok();
        let _ = fs::remove_dir_all(&w);
        let _ = fs::remove_file(&trace);
        Ok(ok.then_some(out))
    }

    pub fn write_input(&self, name: &str, data: &[u8]) -> Result<PathBuf> {
        let d = self.root.join("mutants");
        if !d.exists() {
            fs::create_dir(&d)?;
            chmod(&d, 0o700);
        }
        let p = d.join(name);
        fs::write(&p, data)?;
        Ok(p)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
