//! Sandbox: compile & run untrusted submissions with syscall interception.
//!
//! Layers (each is used when the host supports it, and reported in the Excel '設定' sheet):
//!  1. rlimits      CPU time, address space, output file size, open files, no core dumps; under
//!     strace the CPU limit is set on the tracees only, so tracing does not use it up. The CPU time
//!     actually used is measured as well: a program may get past the signal the rlimit sends
//!  2. wall clock   timeout; the whole process group is killed
//!  3. namespaces   `unshare -n -i -m -p`: empty network namespace, private IPC, a PID namespace and
//!     /proc of its own for every compile and run, and a private mount namespace where the world-
//!     writable directories are throw-away tmpfs and the submissions and tests are covered up. The
//!     mount namespace also gets a `/dev` of its own and keeps no access times.
//!     Without the PID namespace submissions are handled one at a time.
//!  4. privileges   the tracee runs as `nobody` (strace -u); compilers and linters via setpriv
//!  5. syscalls     `strace -f` records every syscall; dangerous ones are *intercepted* by fault
//!     injection (they return EPERM and never reach the kernel). What depends on the arguments is
//!     refused by a seccomp filter on every run: memory charged to no process, locks and other
//!     meeting places on shared files, and with `--allow-threads` (where `clone` goes through) a
//!     child the tracer does not see
//!  6. filesystem   fresh working directory per run; outputs and trace files are readable by root
//!     only and out of reach of other runs; whatever a tracee could have written is read back
//!     without following links
//!  7. lifeline     a socket pair of which only codesim holds one end. However codesim ends, the init
//!     of every run sees it close and ends its processes, and a janitor removes the run directory.
//!     A socket, unlike a pipe, cannot be opened again through /proc by another process
use crate::lang::{Lang, Submission};
use anyhow::{bail, ensure, Context, Result};
use std::collections::HashSet;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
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
const SETPRIV: &[&str] = &["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--"];
/// `codesim __sandbox-init <report> <filter> <dev stage> <mount ns> <lifeline> <command>...`: see
/// `init_main`
pub const INIT_SUBCOMMAND: &str = "__sandbox-init";
/// `codesim __sandbox-janitor <run directory>`, the lifeline on its stdin: see `janitor_main`
pub const JANITOR_SUBCOMMAND: &str = "__sandbox-janitor";
/// PATH of everything started here, the probes included
const SANDBOX_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// largest program taken over from the compiler
const MAX_BINARY: u64 = 256 << 20;
/// longest file name Linux accepts, in bytes
const NAME_MAX: usize = 255;
/// how long processes left behind by a command get to die, without a PID namespace
const LEFTOVER_GRACE: Duration = Duration::from_secs(5);
/// `AUDIT_ARCH_*` of the system calls this program makes itself
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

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
    // files without a name: their pages are charged to no process, so no limit counts them
    "memfd_create",
    "memfd_secret",
    // a pipe keeps the pages it is handed this way, also when their file or process has let go of them
    "vmsplice",
    "splice",
    // the kernel log is one for the whole host
    "syslog",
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
    // reach into, signal or retune another process
    "pidfd_open",
    "pidfd_getfd",
    "pidfd_send_signal",
    "rt_sigqueueinfo",
    "rt_tgsigqueueinfo",
    "process_vm_readv",
    "process_vm_writev",
    "process_madvise",
    "kcmp",
    "migrate_pages",
    "move_pages",
    "setpriority",
    "ioprio_set",
    "sched_setaffinity",
    "sched_setscheduler",
    "sched_setparam",
    "sched_setattr",
    // objects that outlive the process when there is no private IPC namespace
    "shmget",
    "shmat",
    "shmctl",
    "semget",
    "semop",
    "semtimedop",
    "semctl",
    "msgget",
    "msgsnd",
    "msgrcv",
    "msgctl",
    "mq_open",
    "mq_unlink",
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
/// Ways for two runs to meet, or to leave a mark, on something that no namespace copies. Intercepted
/// while profiling too, unlike `BLOCK_FS`.
const BLOCK_SHARED: &[&str] = &[
    // locks and file notifications are attached to the inode of a system file, which every run sees
    "flock",
    "inotify_init",
    "inotify_init1",
    "inotify_add_watch",
    "fanotify_init",
    "fanotify_mark",
    // timestamps of files anyone may write to
    "utime",
    "utimes",
    "utimensat",
    "futimesat",
    // empty and probe the page cache
    "fadvise64",
    "preadv2",
];
/// The device nodes of the private `/dev`: nothing that hands data to another process.
const DEVICES: &[(&str, u32, u32)] =
    &[("null", 1, 3), ("zero", 1, 5), ("full", 1, 7), ("random", 1, 8), ("urandom", 1, 9)];
/// address space valgrind needs for itself, on top of the program's limit
const VALGRIND_MEM_MB: u64 = 448;

/// Start-of-program marker: a constructor that runs after every shared-library initialiser and before
/// the student's own code. Everything before its syscall is loader noise and is cut from the trace.
pub const MARKER_PATH: &str = "/codesim-marker";
const MARKER_FILE: &str = "zz_codesim_marker.c";
/// Also turns a read-only shared mapping of a regular file, an ordinary way to read input, into a
/// private one: nothing can be written through either, and the filter refuses shared mappings. A
/// `mmap` of the program's own takes precedence over these weak ones. They are kept out of `.text`,
/// so that the opcode comparison does not see them.
const MARKER_SRC: &str = r#"#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#define OWN __attribute__((section("codesim_marker_text")))
__attribute__((constructor(101))) static void codesim_marker(void) { (void)access("/codesim-marker", F_OK); }
OWN static void *codesim_marker_map(void *a, size_t n, int prot, int flags, int fd, long off) {
    struct stat s;
    if (prot == PROT_READ && (flags & MAP_SHARED) && !(flags & MAP_ANONYMOUS) && fstat(fd, &s) == 0 && S_ISREG(s.st_mode))
        flags = (flags & ~MAP_SHARED) | MAP_PRIVATE;
    return (void *)syscall(SYS_mmap, a, n, prot, flags, fd, off);
}
#ifdef __cplusplus
#define NOTHROW __THROW
extern "C" {
#else
#define NOTHROW
#endif
OWN __attribute__((weak)) void *mmap(void *a, size_t n, int prot, int flags, int fd, off_t off) NOTHROW {
    return codesim_marker_map(a, n, prot, flags, fd, off);
}
OWN __attribute__((weak)) void *mmap64(void *a, size_t n, int prot, int flags, int fd, off64_t off) NOTHROW {
    return codesim_marker_map(a, n, prot, flags, fd, off);
}
#ifdef __cplusplus
}
#endif
"#;
/// The same for Python, where `access=ACCESS_READ` alone asks for a shared mapping; an anonymous one
/// is shared with nobody in a program that cannot fork.
const PY_LAUNCH: &str = "import os,sys,mmap
class _mmap(mmap.mmap):
    def __new__(cls, fileno, length, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE,
                access=mmap.ACCESS_DEFAULT, offset=0, **more):
        usual = access == mmap.ACCESS_DEFAULT
        reads = access == mmap.ACCESS_READ or (usual and prot == mmap.PROT_READ)
        if flags & mmap.MAP_SHARED and (reads or fileno == -1) and (usual or flags == mmap.MAP_SHARED):
            flags = flags & ~mmap.MAP_SHARED | mmap.MAP_PRIVATE
            if not usual:
                prot = mmap.PROT_READ if reads else mmap.PROT_READ | mmap.PROT_WRITE
                access = mmap.ACCESS_DEFAULT
        return super().__new__(cls, fileno, length, flags, prot, access, offset, **more)
_mmap.__name__ = _mmap.__qualname__ = 'mmap'
_mmap.__module__ = 'mmap'
mmap.mmap = _mmap
os.access('/codesim-marker', 0)
sys.argv = ['main.py']
exec(compile(open('main.py', encoding='utf-8').read(), 'main.py', 'exec'), {'__name__': '__main__'})
";
/// Arguments: `w<dir>` (throw-away writable tmpfs), `r<dir>` (the same content, read-only) and
/// `h<dir>` (empty, read-only), then `--` and the command. A mount that fails ends the script, so the
/// probe notices.
const MOUNT_SCRIPT: &str = "while [ \"$1\" != -- ]; do k=$1; d=${1#?}; shift; [ -e \"$d\" ] || continue; \
case $k in w*) mount -t tmpfs -o size=32m,nr_inodes=4096,mode=1777 tmpfs \"$d\" ;; \
r*) mount --rbind \"$d\" \"$d\" && mount -o remount,bind,ro \"$d\" ;; \
s*) mount -o remount,bind,ro \"$d\" || mount -t tmpfs -o ro,size=4k,mode=755 tmpfs \"$d\" ;; \
*) mount -t tmpfs -o ro,size=4k,mode=755 tmpfs \"$d\" ;; esac || exit 125; done; shift; exec \"$@\"";
/// World-writable directories that are replaced whether or not the scan finds them.
const WRITABLE_DIRS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm", "/run/lock", "/dev/mqueue"];
/// Where else hosts keep shared directories. One found there, or at the top of `/`, may hold things a
/// toolchain or a user needs: it becomes read-only instead of empty.
const SHARED_PARENTS: &[&str] = &["/srv", "/opt", "/home", "/usr/local", "/mnt", "/media"];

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
    /// every compile and run has a PID namespace of its own
    pub pid_ns: bool,
    /// submissions actually handled at the same time
    pub jobs: usize,
    /// untrusted programs that actually run at the same time
    pub run_jobs: usize,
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
    /// copy of this executable that `nobody` can reach (init of every command and AST worker)
    helper: PathBuf,
    /// `clone` goes through, see `run_filter`
    allow_threads: bool,
    /// whether the seccomp filter can be installed here
    can_confine: bool,
    /// every command in a mount namespace gets a `/dev` of its own, assembled on `dev_stage`
    private_dev: bool,
    dev_stage: PathBuf,
    /// `/tmp` in the sandbox is a tmpfs of its own, so compilers can use it
    private_tmp: bool,
    /// the mount namespace we are in: `init_main` must not rearrange the mounts of this one
    mount_ns_id: OsString,
    /// compiled into every program, see `MARKER_PATH`
    marker: PathBuf,
    kill_on_exit: bool,
    /// the tracees' CPU limit can be set from outside, leaving strace out of it
    tracee_limit: bool,
    /// nothing is ever written: it closes when codesim is gone, however that happens
    lifeline: (UnixStream, UnixStream),
    _janitor: std::process::Child,
    /// first execve to refuse under valgrind (None: profiling is not possible here)
    valgrind_exec_from: Option<u32>,
    counter: AtomicUsize,
}

pub fn which(tool: &str) -> bool {
    std::env::var_os("PATH").map(|p| std::env::split_paths(&p).any(|d| d.join(tool).is_file())).unwrap_or(false)
}

/// A command that sees nothing of the caller's environment.
fn clean_command(program: &str) -> Command {
    let mut c = Command::new(program);
    c.env_clear().env("PATH", SANDBOX_PATH).env("LANG", "C.UTF-8").env("LC_ALL", "C.UTF-8");
    c
}

fn probe(cmd: &[&str]) -> bool {
    clean_command(cmd[0])
        .args(&cmd[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn supports_kill_on_exit() -> bool {
    clean_command("strace")
        .arg("--help")
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("--kill-on-exit"))
}

/// Ignore `.valgrindrc` and `VALGRIND_OPTS`, and open no debugger pipes.
const VALGRIND_OPTS: &[&str] = &["--tool=callgrind", "--command-line-only=yes", "--vgdb=no"];

/// Count the execve calls valgrind itself makes: some distributions ship `valgrind` as a shell
/// script, so the number differs. The result is the first execve the program may not make.
fn probe_valgrind(dir: &Path) -> Option<u32> {
    let log = dir.join("valgrind-probe.trace");
    let ok = clean_command("strace")
        .env("TMPDIR", dir)
        .args(["-f", "-qq", "-e", "trace=execve", "-o"])
        .arg(&log)
        .arg("valgrind")
        .args(VALGRIND_OPTS)
        .args(["--callgrind-out-file=/dev/null", "/bin/true"])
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

/// Open a directory, never through a link, and let its owner change it.
fn own_dir(p: &Path) -> io::Result<File> {
    let open = || OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(p);
    let dir = open().or_else(|e| {
        if e.kind() != io::ErrorKind::PermissionDenied {
            return Err(e);
        }
        // only happens without root, where a tracee has no more rights than this process
        chmod(p, 0o700);
        open()
    })?;
    let _ = dir.set_permissions(fs::Permissions::from_mode(0o700));
    Ok(dir)
}

/// Remove a tree that a sandboxed program may have written to. Its depth is the program's choice, so
/// nothing here recurses: directories are moved up to `root` before they are emptied, which also keeps
/// every path short. Entries are reached through the descriptor of their directory, so that a process
/// which outlived its run cannot lead the removal elsewhere with a link.
fn remove_tree(root: &Path) {
    let below = |dir: &File, name: &OsStr| PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name);
    let Ok(top) = own_dir(root) else { return };
    let mut moved = 0u64;
    // names in `root` still to be emptied; None is `root` itself
    let mut left: Vec<Option<OsString>> = vec![None];
    while let Some(name) = left.pop() {
        let opened = match &name {
            Some(name) => own_dir(&below(&top, name)).map(Some),
            None => Ok(None),
        };
        let Ok(opened) = opened else { continue };
        let dir = opened.as_ref().unwrap_or(&top);
        let here = below(dir, OsStr::new("."));
        for entry in fs::read_dir(here).into_iter().flatten().flatten() {
            let path = below(dir, &entry.file_name());
            // of the entry itself: links are removed, not followed
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                let _ = fs::remove_file(path);
            } else if opened.is_none() {
                left.push(Some(entry.file_name()));
            } else {
                let (up, to) = loop {
                    moved += 1;
                    let up = OsString::from(format!("codesim_{moved}"));
                    let to = below(&top, &up);
                    if fs::symlink_metadata(&to).is_err() {
                        break (up, to);
                    }
                };
                // a directory that its owner may not write to cannot get another parent
                let _ = own_dir(&path);
                if fs::rename(path, to).is_ok() {
                    left.push(Some(up));
                }
            }
        }
        if let Some(name) = &name {
            let _ = fs::remove_dir(below(&top, name));
        }
    }
    let _ = fs::remove_dir(root);
}

/// A new file only its owner can read: the tracees can reach into the sandbox root.
fn create_private(p: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(p)
}

/// Read a file that an unprivileged process may have written: never through a symbolic link, never
/// waiting for a FIFO, only a regular file with a single name, and at most `cap` bytes.
pub fn read_untrusted(p: &Path, cap: u64) -> io::Result<Vec<u8>> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::Error::other("不是一般檔案"));
    }
    let mut data = Vec::new();
    f.take(cap + 1).read_to_end(&mut data)?;
    if data.len() as u64 > cap {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(data)
}

fn copy_program(from: &Path, to: &Path) -> io::Result<()> {
    let data = read_untrusted(from, MAX_BINARY)?;
    create_private(to)?.write_all(&data)?;
    fs::set_permissions(to, fs::Permissions::from_mode(0o755))
}

/// GCC names the files the way they were given to it: take our `./` off its location prefixes.
fn bare_names(log: &str) -> String {
    let lines = log.split_inclusive('\n').map(|l| l.strip_prefix("./").unwrap_or(l).replace("from ./", "from "));
    lines.collect()
}

/// The GCC driver also hands the base name of a source to cc1plus on its own (`-dumpbase <name>`),
/// where a leading `@` still makes it a response file. Such a file is copied under another name, one
/// that nothing in `taken` (the submission's files and directories) has.
fn compile_name(rel: &Path, taken: &mut HashSet<PathBuf>) -> PathBuf {
    let Some(name) = rel.file_name().filter(|n| n.as_bytes().starts_with(b"@")) else { return rel.to_path_buf() };
    let longer = |n: &OsString| Some([OsStr::new("_"), n].into_iter().collect::<OsString>());
    let prefixed = std::iter::successors(longer(&name.into()), longer).take_while(|n| n.len() <= NAME_MAX);
    // for a name that is as long as it may be
    let short = (1u32..).map(|i| {
        let mut n = OsString::from(format!("codesim_at_{i}."));
        n.push(rel.extension().unwrap_or_default());
        n
    });
    let mut candidates = prefixed.chain(short).map(|n| rel.with_file_name(n));
    let new = candidates.find(|c| !taken.contains(c)).expect("the short names do not run out");
    taken.insert(new.clone());
    new
}

/// Source file names are untrusted: `-specs=x.cpp` would be read as an option and `@x.cpp` as a
/// response file, so no argument made of one may start with anything but `./`.
pub fn source_args(rel_sources: &[String]) -> Vec<String> {
    rel_sources.iter().map(|s| format!("./{s}")).collect()
}

/// The parent of every command. In a PID namespace it is PID 1: the kernel does not deliver signals
/// with their default action to that process, so neither strace nor the program may be it, and
/// everything left in the namespace dies with us. Without one it takes over the orphans, and ends
/// whatever the command leaves behind. How the command ended and the CPU time it used are written to
/// `report`, which only root can reach.
pub fn init_main(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let report = PathBuf::from(args.next().context("缺少狀態檔路徑")?);
    let filter = match args.next().context("缺少過濾器種類")?.to_str() {
        Some("single") => Some(run_filter(false)),
        Some("threads") => Some(run_filter(true)),
        _ => None,
    };
    let stage = args.next().context("缺少 /dev 路徑")?;
    let outer_ns = args.next().context("缺少 mount namespace")?;
    let lifeline: RawFd = args.next().and_then(|a| a.to_str()?.parse().ok()).context("缺少生命線描述子")?;
    // SAFETY: fcntl with integer arguments only.
    ensure!(unsafe { libc::fcntl(lifeline, libc::F_GETFD) } >= 0, "生命線描述子無效");
    // nothing else that is open may reach the command, the lifeline and what our caller left included
    close_on_exec_above_stderr().context("無法整理描述子")?;
    // a `pkill codesim` must not end us before the processes we watch over
    outlive_termination();
    let program = args.next().context("缺少指令")?;
    let is_init = std::process::id() == 1;
    if !is_init {
        // SAFETY: prctl with integer arguments only.
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1 as libc::c_ulong) };
    }
    // when memory runs out the kernel takes what is run here rather than codesim, which stays at 0
    let _ = fs::write("/proc/self/oom_score_adj", "1000");
    if stage != "-" {
        // never the mounts of the host: this must be a mount namespace of our own
        if outer_ns.is_empty()
            || fs::read_link("/proc/self/ns/mnt").context("讀不到 mount namespace")?.as_os_str() == outer_ns
        {
            bail!("不在獨立的 mount namespace 中");
        }
        private_dev(Path::new(&stage)).context("無法建立私有 /dev")?;
        quiet_mounts();
    }
    let mut command = Command::new(&program);
    command.args(args);
    if let Some(filter) = filter {
        // SAFETY: `install_filter` is async-signal-safe.
        unsafe { command.pre_exec(move || install_filter(&filter)) };
    }
    if closed_within(lifeline, 0) {
        bail!("codesim 已結束");
    }
    let mut child = command.spawn().context("無法啟動指令")?;
    // read while the command is a zombie: what it used itself and what its children did stay apart
    let ended = wait_for_exit(child.id(), lifeline, is_init);
    let (own, children) = ended.and_then(|()| cpu_ms(child.id())).unwrap_or((0, 0));
    let status = child.wait().context("無法等待指令")?;
    let orphans = if is_init { reap_exited() } else { end_leftovers() };
    let line = match status.signal() {
        Some(sig) => format!("signal {sig}"),
        None => format!("exit {}", status.code().unwrap_or(1)),
    };
    fs::write(&report, format!("{line}\ncpu {own} {}\n", children + orphans))
        .with_context(|| format!("無法寫入 {}", report.display()))
}

/// Every descriptor but the standard three is closed by the next `execve`.
fn close_on_exec_above_stderr() -> io::Result<()> {
    for entry in fs::read_dir("/proc/self/fd")? {
        let fd = entry?.file_name().to_str().and_then(|n| n.parse::<RawFd>().ok());
        if let Some(fd) = fd.filter(|&fd| fd > 2) {
            // SAFETY: fcntl with integer arguments only.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
    }
    Ok(())
}

/// Handle the signals that ask codesim to end, so that they do not end this process. A handler,
/// unlike `SIG_IGN`, is not passed on to what we execute; a signal already ignored stays ignored.
fn outlive_termination() {
    extern "C" fn nothing(_: libc::c_int) {}
    let handler: extern "C" fn(libc::c_int) = nothing;
    for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
        // SAFETY: the handler does nothing, which is async-signal-safe.
        unsafe {
            if libc::signal(signal, handler as libc::sighandler_t) == libc::SIG_IGN {
                libc::signal(signal, libc::SIG_IGN);
            }
        }
    }
}

/// Wait at most `ms` for the other end of the socket to be closed. Only closing is reported when no
/// event is asked for.
fn closed_within(socket: RawFd, ms: i32) -> bool {
    let mut fd = libc::pollfd { fd: socket, events: 0, revents: 0 };
    // SAFETY: one pollfd, which lives through the call.
    unsafe { libc::poll(&mut fd, 1, ms) > 0 && fd.revents & libc::POLLHUP != 0 }
}

/// Wait until our child has ended, leaving it to be reaped. Should codesim go away first, nothing
/// else would end the command at its time limit: end everything now.
fn wait_for_exit(pid: u32, lifeline: RawFd, is_init: bool) -> Option<()> {
    loop {
        // SAFETY: `info` is a plain structure that waitid fills in, and leaves zeroed while the
        // child runs; WNOWAIT leaves the child be.
        let (rc, ended) = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let options = libc::WEXITED | libc::WNOWAIT | libc::WNOHANG;
            let rc = libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, options);
            (rc, info.si_pid() != 0)
        };
        if rc == 0 && ended {
            return Some(());
        }
        if rc != 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return None;
        }
        if closed_within(lifeline, 3) {
            // the init of a PID namespace takes everything in it along
            if !is_init {
                end_leftovers();
            }
            std::process::exit(1);
        }
    }
}

/// Start the process that removes the run directory when we cannot: killed, interrupted or crashed.
/// It has a session of its own, out of reach of what is sent to our process group.
fn start_janitor(helper: &Path, root: &Path, lifeline: UnixStream) -> Result<std::process::Child> {
    let mut c = Command::new(helper);
    c.arg(JANITOR_SUBCOMMAND).arg(root).env_clear().current_dir("/");
    c.stdin(OwnedFd::from(lifeline)).stdout(Stdio::null()).stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe.
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    c.spawn().context("無法啟動清理行程")
}

/// Wait until codesim is gone, then remove what it left of its run directory.
pub fn janitor_main(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let root = PathBuf::from(args.next().context("缺少工作目錄")?);
    ensure!(root.file_name().is_some_and(|n| n.as_bytes().starts_with(b"run_")), "不是執行目錄");
    outlive_termination();
    // returns when the other end is closed
    let _ = io::stdin().read_to_end(&mut Vec::new());
    // the runs are being ended at this same moment and may still add files
    let until = Instant::now() + LEFTOVER_GRACE;
    loop {
        remove_tree(&root);
        if fs::symlink_metadata(&root).is_err() || Instant::now() >= until {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// (own, waited-for children) CPU time of a process in milliseconds
fn cpu_ms(pid: u32) -> Option<(u64, u64)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // SAFETY: sysconf has no preconditions.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    parse_stat(&stat, u64::try_from(ticks).ok().filter(|&t| t > 0)?)
}

/// utime + stime and cutime + cstime of a `/proc/<pid>/stat` line. The command name, which the
/// program chooses, is in parentheses and may hold anything: fields are counted after the last one.
fn parse_stat(stat: &str, ticks: u64) -> Option<(u64, u64)> {
    let mut fields = stat.rsplit_once(')')?.1.split_ascii_whitespace().skip(11);
    let mut next = || fields.next()?.parse::<u64>().ok();
    let (own, children) = (next()? + next()?, next()? + next()?);
    Some((own * 1000 / ticks, children * 1000 / ticks))
}

/// Reap one child without waiting, adding the CPU time it used to `ms`. Returns what `wait4` does.
fn reap_one(ms: &mut u64) -> libc::pid_t {
    // SAFETY: `usage` is a plain structure that wait4 fills in; no status is asked for.
    let (pid, usage) = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        (libc::wait4(-1, std::ptr::null_mut(), libc::WNOHANG | libc::__WALL, &mut usage), usage)
    };
    if pid > 0 {
        let of = |t: libc::timeval| t.tv_sec as u64 * 1000 + t.tv_usec as u64 / 1000;
        *ms += of(usage.ru_utime) + of(usage.ru_stime);
    }
    pid
}

/// CPU time of the orphans that have ended.
fn reap_exited() -> u64 {
    let mut ms = 0;
    while reap_one(&mut ms) > 0 {}
    ms
}

fn c_path(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(io::Error::other)
}

fn mount(source: &Path, target: &Path, fstype: &str, flags: libc::c_ulong, data: &str) -> io::Result<()> {
    let (source, target) = (c_path(source)?, c_path(target)?);
    let (fstype, data) =
        (CString::new(fstype).map_err(io::Error::other)?, CString::new(data).map_err(io::Error::other)?);
    // SAFETY: all four pointers are NUL-terminated strings that outlive the call.
    let rc = unsafe { libc::mount(source.as_ptr(), target.as_ptr(), fstype.as_ptr(), flags, data.as_ptr().cast()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Replace `/dev`, which is the host's, with one that holds `DEVICES` and an empty `shm`: no
/// pseudo-terminals, and inodes of its own, so that nothing done to them shows elsewhere.
fn private_dev(stage: &Path) -> io::Result<()> {
    let tmpfs = Path::new("tmpfs");
    mount(tmpfs, stage, "tmpfs", libc::MS_NOSUID | libc::MS_NOEXEC, "size=64k,nr_inodes=64,mode=755")?;
    for &(name, major, minor) in DEVICES {
        let node = stage.join(name);
        let path = c_path(&node)?;
        // SAFETY: a NUL-terminated path that outlives the call.
        if unsafe { libc::mknod(path.as_ptr(), libc::S_IFCHR | 0o666, libc::makedev(major, minor)) } != 0 {
            // a user namespace may not make device nodes: the host's one then, which is the same
            // for every run
            File::create(&node)?;
            mount(&Path::new("/dev").join(name), &node, "", libc::MS_BIND, "")?;
        } else {
            chmod(&node, 0o666);
        }
    }
    for (name, to) in [("fd", "/proc/self/fd"), ("stdin", "fd/0"), ("stdout", "fd/1"), ("stderr", "fd/2")] {
        std::os::unix::fs::symlink(to, stage.join(name))?;
    }
    let shm = stage.join("shm");
    fs::create_dir(&shm)?;
    mount(tmpfs, &shm, "tmpfs", libc::MS_NOSUID | libc::MS_NODEV, "size=32m,nr_inodes=4096,mode=1777")?;
    mount(stage, Path::new("/dev"), "", libc::MS_MOVE, "")
}

/// Undo the octal escapes of `/proc/self/mountinfo`.
fn unescape(field: &str) -> PathBuf {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let code = (bytes[i] == b'\\')
            .then(|| bytes.get(i + 1..i + 4))
            .flatten()
            .and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok());
        out.push(code.unwrap_or(bytes[i]));
        i += if code.is_some() { 4 } else { 1 };
    }
    PathBuf::from(OsStr::from_bytes(&out))
}

/// Stop recording access times, which would tell a later run what an earlier one has read, and cover
/// further mounts of the devices left out of `/dev`. Best effort: a locked mount stays as it is.
fn quiet_mounts() {
    let Ok(info) = fs::read_to_string("/proc/self/mountinfo") else { return };
    for line in info.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let (Some(point), Some(options)) = (fields.get(4), fields.get(5)) else { continue };
        let point = unescape(point);
        // ours, and a per-namespace one
        if point.starts_with("/dev") || point.starts_with("/proc") {
            continue;
        }
        let kind = line.split_once(" - ").and_then(|(_, rest)| rest.split(' ').next());
        if matches!(kind, Some("devpts" | "devtmpfs" | "mqueue")) {
            let _ = mount(Path::new("tmpfs"), &point, "tmpfs", libc::MS_RDONLY, "size=4k,mode=755");
            continue;
        }
        // a remount sets the flags anew: the others have to be given again
        let mut flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOATIME;
        for option in options.split(',') {
            flags |= match option {
                "ro" => libc::MS_RDONLY,
                "nosuid" => libc::MS_NOSUID,
                "nodev" => libc::MS_NODEV,
                "noexec" => libc::MS_NOEXEC,
                "nosymfollow" => 256, // MS_NOSYMFOLLOW
                _ => 0,
            };
        }
        let _ = mount(Path::new("none"), &point, "", flags, "");
    }
}

/// Kill every child of `parent`.
fn kill_children(parent: u32) {
    for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        let status = fs::read_to_string(entry.path().join("status")).unwrap_or_default();
        if status.lines().find_map(|l| l.strip_prefix("PPid:")?.trim().parse().ok()) == Some(parent) {
            // SAFETY: a positive pid names one process, never a group.
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        }
    }
}

/// Kill and reap the processes a command left behind. As their subreaper we are their parent, or
/// become it when their own parent dies. Returns the CPU time they used.
fn end_leftovers() -> u64 {
    let until = Instant::now() + LEFTOVER_GRACE;
    let mut ms = 0;
    while Instant::now() < until {
        match reap_one(&mut ms) {
            -1 => break, // none left
            0 => {
                kill_children(std::process::id());
                std::thread::sleep(Duration::from_millis(1));
            }
            _ => {}
        }
    }
    ms
}

/// seccomp filter of every run, for what strace cannot tell apart or what has to hold without it:
/// - memory charged to no process: files without a name, and shared mappings, whose pages stay
///   allocated after `MADV_DONTNEED` or a partial `munmap` (a seccomp filter cannot see that a
///   descriptor is `/dev/zero`, so every shared mapping is refused);
/// - meeting places on files that every run sees: record locks, leases, directory notifications and
///   futexes keyed on a file. The `fcntl` commands are an allow-list;
/// - with `--allow-threads`, where `clone` goes through: a child made with `CLONE_UNTRACED` is not
///   traced, so nothing it did would be intercepted. The flags of `clone3` are behind a pointer a
///   filter cannot follow: it is reported as missing and glibc falls back to `clone`. Threads wake
///   each other through futexes that are not marked private (libstdc++ static initialisation), so
///   those are left alone and the runs take turns instead.
///
/// The 32-bit and x32 entries have numbers of their own and are refused as a whole.
fn run_filter(allow_threads: bool) -> Vec<libc::sock_filter> {
    let op = |code: u32, k: u32, jt: u8, jf: u8| libc::sock_filter { code: code as u16, jt, jf, k };
    let load = |offset| op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, offset, 0, 0);
    let jump = |test, k, jt, jf| op(libc::BPF_JMP | test | libc::BPF_K, k, jt, jf);
    let ret = |k| op(libc::BPF_RET | libc::BPF_K, k, 0, 0);
    let allow = ret(libc::SECCOMP_RET_ALLOW);
    let errno = |e: i32| ret(libc::SECCOMP_RET_ERRNO | e as u32);
    // offsets into `struct seccomp_data` (the low half of an argument); jump targets count from the
    // next instruction
    let argument = |n: u32| 16 + 8 * n;
    let mut filter = vec![
        load(4),
        jump(libc::BPF_JEQ, AUDIT_ARCH, 1, 0),
        errno(libc::ENOSYS),
        load(0),
        // -1 is what strace puts in place of a call it refuses
        jump(libc::BPF_JEQ, u32::MAX, 0, 1),
        allow,
        jump(libc::BPF_JGE, 0x4000_0000, 0, 1),
        errno(libc::EPERM),
    ];
    // every block ends the filter, so the next test still has the system call number loaded
    let mut on = |nr: libc::c_long, block: &[libc::sock_filter]| {
        filter.push(jump(libc::BPF_JEQ, nr as u32, 0, block.len() as u8));
        filter.extend_from_slice(block);
    };
    let if_set = |n, bits| [load(argument(n)), jump(libc::BPF_JSET, bits, 0, 1), errno(libc::EPERM), allow];
    let unless_set = |n, bits| [load(argument(n)), jump(libc::BPF_JSET, bits, 1, 0), errno(libc::EPERM), allow];

    let refused = [
        libc::SYS_memfd_create,
        libc::SYS_memfd_secret,
        libc::SYS_shmget,
        // pipes that keep pages of files and of the process alive after those are gone
        libc::SYS_vmsplice,
        libc::SYS_splice,
        // what a queue or a set of semaphores holds is kernel memory of no process
        libc::SYS_msgget,
        libc::SYS_semget,
        // without strace too: a ring makes the calls refused here without making them
        libc::SYS_io_uring_setup,
    ];
    for nr in refused {
        on(nr, &[errno(libc::EPERM)]);
    }
    // the same hold on pages as `splice`; programs copy by hand when told the call does not exist
    on(libc::SYS_sendfile, &[errno(libc::ENOSYS)]);
    // MAP_SHARED and MAP_SHARED_VALIDATE are the kinds with the lowest bit set
    on(libc::SYS_mmap, &if_set(3, libc::MAP_SHARED as u32));

    let commands = [
        libc::F_DUPFD,
        libc::F_GETFD,
        libc::F_SETFD,
        libc::F_GETFL,
        libc::F_SETFL,
        libc::F_DUPFD_CLOEXEC,
        libc::F_GETPIPE_SZ,
    ];
    let mut fcntl = vec![load(argument(1))];
    let tests = commands.iter().enumerate();
    fcntl.extend(tests.map(|(i, &c)| jump(libc::BPF_JEQ, c as u32, (commands.len() - i) as u8, 0)));
    fcntl.extend([errno(libc::EPERM), allow]);
    on(libc::SYS_fcntl, &fcntl);

    if allow_threads {
        on(libc::SYS_clone3, &[errno(libc::ENOSYS)]);
        on(libc::SYS_clone, &if_set(0, libc::CLONE_UNTRACED as u32));
    } else {
        on(libc::SYS_futex, &unless_set(1, libc::FUTEX_PRIVATE_FLAG as u32));
    }
    // futex_waitv, cachestat (says what is in the page cache), futex_wake, futex_wait and
    // futex_requeue: newer than anything here needs, and numbered alike on all architectures
    for nr in [449, 451, 454, 455, 456] {
        on(nr, &[errno(libc::ENOSYS)]);
    }
    filter.push(allow);
    filter
}

/// Install a seccomp filter in this process and all it starts. Async-signal-safe, so that it can run
/// between fork and exec.
fn install_filter(filter: &[libc::sock_filter]) -> io::Result<()> {
    let program = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr().cast_mut() };
    let (yes, no): (libc::c_ulong, libc::c_ulong) = (1, 0);
    let mode = libc::SECCOMP_MODE_FILTER as libc::c_ulong;
    // SAFETY: `program` points at `filter`, and both outlive the calls, which only read them.
    let failed = unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, yes, no, no, no) != 0
            || libc::prctl(libc::PR_SET_SECCOMP, mode, &program as *const libc::sock_fprog) != 0
    };
    if failed {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether the filter can be installed on this host.
fn can_filter(filter: Vec<libc::sock_filter>) -> bool {
    let mut c = clean_command("true");
    // SAFETY: `install_filter` is async-signal-safe.
    unsafe { c.pre_exec(move || install_filter(&filter)) };
    c.status().is_ok_and(|s| s.success())
}

/// (own, children) CPU milliseconds: the second line written by `init_main`
fn parse_cpu(text: &str) -> Option<(u64, u64)> {
    let (own, children) = text.strip_prefix("cpu ")?.split_once(' ')?;
    Some((own.parse().ok()?, children.parse().ok()?))
}

/// (exit code, signal) as written by `init_main`
fn parse_report(text: &str) -> Option<(Option<i32>, Option<i32>)> {
    let (kind, n) = text.split_once(' ')?;
    let n = n.parse().ok()?;
    match kind {
        "exit" => Some((Some(n), None)),
        "signal" => Some((None, Some(n))),
        _ => None,
    }
}

/// Directories anyone may write to, down to `depth` levels below `dir`. Without a private copy, a
/// file left there carries data from one run to the next.
fn world_writable(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        // of the entry itself: links are not followed
        let Ok(meta) = e.metadata() else { continue };
        if !meta.is_dir() {
            continue;
        }
        if meta.permissions().mode() & 0o002 != 0 {
            out.push(e.path());
        } else if depth > 0 {
            world_writable(&e.path(), depth - 1, out);
        }
    }
}

/// Covering `dir` would not take away anything the sandbox itself needs.
fn can_cover(dir: &Path, root: &Path) -> bool {
    let needed = ["/usr/bin", "/usr/lib", "/bin", "/lib", "/etc", "/proc/self", "/dev/null"];
    !root.starts_with(dir) && !needed.iter().any(|n| Path::new(n).starts_with(dir))
}

/// Mount points strictly below `dir`: a read-only remount reaches only the mount it names.
fn submounts(dir: &Path) -> Vec<PathBuf> {
    let info = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mut found: Vec<PathBuf> = info
        .lines()
        .filter_map(|l| l.split(' ').nth(4).map(unescape))
        .filter(|p| p != dir && p.starts_with(dir))
        .collect();
    found.sort();
    found.dedup();
    found
}

/// `w<dir>` / `r<dir>` / `s<mount below it>` / `h<dir>` arguments of `MOUNT_SCRIPT`, the directories that cannot be hidden,
/// and the writable ones that cannot be replaced because the sandbox works below them.
fn mount_args(root: &Path, hide: &[PathBuf]) -> (Vec<String>, Vec<PathBuf>, Vec<PathBuf>) {
    let mut writable: Vec<PathBuf> = WRITABLE_DIRS.iter().map(PathBuf::from).collect();
    for top in ["/run", "/var", "/dev"] {
        world_writable(Path::new(top), 2, &mut writable);
    }
    let mut shared = Vec::new();
    world_writable(Path::new("/"), 0, &mut shared);
    for top in SHARED_PARENTS {
        world_writable(Path::new(top), 2, &mut shared);
    }
    shared.retain(|d| !writable.contains(d));
    // sorted by path, so that a directory is mounted before the ones below it
    let mut found: Vec<(&PathBuf, char)> =
        writable.iter().map(|d| (d, 'w')).chain(shared.iter().map(|d| (d, 'r'))).collect();
    found.sort();
    found.dedup();
    let mut args = Vec::new();
    let mut kept = Vec::new();
    for (dir, kind) in found {
        match dir.to_str().filter(|_| can_cover(dir, root)) {
            Some(d) => {
                args.push(format!("{kind}{d}"));
                if kind == 'r' {
                    args.extend(submounts(dir).iter().filter_map(|m| Some(format!("s{}", m.to_str()?))));
                }
            }
            None => kept.push(dir.clone()),
        }
    }
    let mut shown = Vec::new();
    for dir in hide {
        let real = match fs::canonicalize(dir) {
            Ok(real) => real,
            // nothing to hide; `--static-only` does not check that the tests directory exists
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                shown.push(dir.clone());
                continue;
            }
        };
        // already replaced by an empty tmpfs, which must stay writable
        if writable.contains(&real) {
            continue;
        }
        match real.to_str().filter(|_| can_cover(&real, root)) {
            Some(d) => args.push(format!("h{d}")),
            None => shown.push(real),
        }
    }
    (args, shown, kept)
}

#[derive(Clone, Copy, PartialEq)]
enum Isolation {
    Pid,
    Mount,
    Network,
}

impl Isolation {
    fn prefix(self, base: &[&str], mounts: &[String]) -> Vec<String> {
        let mut cmd: Vec<String> = base.iter().map(|s| s.to_string()).collect();
        if self != Isolation::Network {
            cmd.extend(["-m", "--propagation", "private"].map(String::from));
        }
        if self == Isolation::Pid {
            cmd.extend(["-p", "-f", "--kill-child", "--mount-proc"].map(String::from));
        }
        cmd.push("--".into());
        if self != Isolation::Network {
            cmd.extend(["sh", "-c", MOUNT_SCRIPT, "sh"].map(String::from));
            cmd.extend_from_slice(mounts);
            cmd.push("--".into());
        }
        cmd
    }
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
    /// `cmd` runs a submission: it gets `run_filter`
    confine: bool,
    /// `TMPDIR`, where `/tmp` cannot be counted on
    tmp: Option<&'a Path>,
}

/// How a command ended.
struct Ended {
    code: Option<i32>,
    signal: Option<i32>,
    timed_out: bool,
    wall_ms: f64,
    /// CPU time of the command, without the tracer's own; None when it was not measured
    cpu_ms: Option<u64>,
}

/// Lower the CPU limit of another process, as that process's user, which is all it takes; reaching
/// another user's process needs CAP_SYS_RESOURCE, which containers often lack. The helper is a fork
/// that never execs: it stays non-dumpable, so a tracee of the same user cannot read the
/// environment it inherited from us or write to its memory.
fn limit_cpu(pid: u32, secs: u64, user: Option<u32>) -> bool {
    // never executed: the forked child does the work and exits
    let mut c = Command::new("/bin/true");
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if let Some(u) = user {
        c.uid(u).gid(u);
    }
    let limit = libc::rlimit { rlim_cur: secs as libc::rlim_t, rlim_max: (secs + 1) as libc::rlim_t };
    // SAFETY: only async-signal-safe libc calls in the forked child, which then exits without exec.
    unsafe {
        c.pre_exec(move || {
            libc::prctl(libc::PR_SET_DUMPABLE, 0);
            let rc = libc::prlimit(pid as libc::pid_t, libc::RLIMIT_CPU, &limit, std::ptr::null_mut());
            libc::_exit(i32::from(rc != 0))
        });
    }
    c.status().is_ok_and(|s| s.success())
}

/// (real uid, tracer pid) of a process
fn ids(pid: u32) -> Option<(u32, u32)> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name))?.split_ascii_whitespace().next();
    Some((field("Uid:")?.parse().ok()?, field("TracerPid:")?.parse().ok()?))
}

fn children(pid: u32) -> Vec<u32> {
    let list = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap_or_default();
    list.split_ascii_whitespace().filter_map(|c| c.parse().ok()).collect()
}

/// Apply the CPU limit to every traced process below `root` that does not have it yet; strace and
/// whatever starts it are not traced. All of them are single-threaded. A child that has not yet
/// switched to the tracee's user is picked up on a later call.
fn limit_tracees(root: u32, secs: u64, user: Option<u32>, done: &mut HashSet<u32>) {
    let tracee_uid = user.or_else(|| ids(std::process::id()).map(|i| i.0));
    let mut todo = children(root);
    while let Some(pid) = todo.pop() {
        if !done.contains(&pid) && ids(pid).is_some_and(|(uid, tracer)| tracer != 0 && Some(uid) == tracee_uid) {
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
    let mut c = clean_command("sleep");
    c.arg("5").current_dir("/");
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
    /// `hide`: directories that sandboxed processes must not see (submissions, tests).
    /// `runs`: submissions will be run, not only compiled.
    pub fn new(limits: Limits, allow_threads: bool, hide: &[PathBuf], runs: bool) -> Result<Sandbox> {
        let can_confine = can_filter(run_filter(allow_threads));
        if runs && !can_confine {
            bail!("無法安裝 seccomp 過濾器：受測程式可用不計入任何行程的記憶體拖垮主機，無法安全執行");
        }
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
        // tools get paths below it while running elsewhere, and `$HOME` may be relative or a link
        let root = fs::canonicalize(&root)?;
        let trace_dir = root.join("traces");
        fs::create_dir(&trace_dir)?;
        chmod(&trace_dir, 0o700);
        // either may live where `nobody` cannot reach or where the sandbox covers it up
        let helper = root.join("codesim-helper");
        fs::copy("/proc/self/exe", &helper).context("無法複製執行檔供沙箱使用")?;
        chmod(&helper, 0o755);
        // nobody removes the directory for us before the janitor is there
        let (lifeline, janitor) = UnixStream::pair()
            .context("無法建立生命線")
            .and_then(|pair| {
                let janitor = start_janitor(&helper, &root, pair.0.try_clone()?)?;
                Ok((pair, janitor))
            })
            .inspect_err(|_| remove_tree(&root))?;
        let marker = root.join(MARKER_FILE);
        fs::write(&marker, MARKER_SRC)?;
        chmod(&marker, 0o644);
        let dev_stage = root.join("dev");
        fs::create_dir(&dev_stage)?;
        let mount_ns_id = fs::read_link("/proc/self/ns/mnt").unwrap_or_default().into_os_string();

        let mut info = SandboxInfo { strace: which("strace"), valgrind: which("valgrind"), ..Default::default() };
        if !info.strace {
            info.notes.push("找不到 strace：無法攔截 syscall，行為比對只剩輸出等價性".into());
        }
        let kill_on_exit = info.strace && supports_kill_on_exit();
        if info.strace && !kill_on_exit {
            info.notes.push("strace 不支援 --kill-on-exit：追蹤器中止時受測程式可能脫離沙箱".into());
        }
        // probed, not assumed: a user namespace may not map `nobody`
        let mut drop = SETPRIV.to_vec();
        drop.push("true");
        info.privdrop = is_root && probe(&["id", "nobody"]) && probe(&drop);
        if !info.privdrop {
            info.notes.push("未降權：受測程式與執行者同一使用者，可讀取執行者能讀的任何檔案".into());
        }
        let mut blocked: Vec<&str> = if allow_threads {
            info.notes.push("允許執行緒：clone 不攔截（CLONE_UNTRACED 除外）；clone3 回報不支援，改用 clone".into());
            vec!["fork", "vfork"]
        } else {
            BLOCK_PROCESS.to_vec()
        };
        blocked.extend(BLOCK_NETWORK.iter().chain(BLOCK_SYSTEM).chain(BLOCK_FS).chain(BLOCK_SHARED));
        info.blocked = blocked.iter().map(|s| s.to_string()).collect();
        let mut sb = Sandbox {
            root,
            trace_dir,
            limits,
            info,
            ns_prefix: Vec::new(),
            helper,
            allow_threads,
            can_confine,
            private_dev: false,
            dev_stage,
            private_tmp: false,
            mount_ns_id,
            marker,
            kill_on_exit,
            tracee_limit: false,
            lifeline,
            _janitor: janitor,
            valgrind_exec_from: None,
            counter: AtomicUsize::new(1),
        };
        sb.isolate(hide);
        sb.tracee_limit = sb.info.strace && can_limit_from_outside(sb.tracee_user());
        if sb.info.strace && !sb.tracee_limit {
            sb.info
                .notes
                .push("無法從外部設定受測程式的 CPU 上限：strace 一併受限，系統呼叫極多的程式可能被誤判超時".into());
        }
        sb.valgrind_exec_from = (sb.info.strace && sb.info.valgrind).then(|| probe_valgrind(&sb.trace_dir)).flatten();
        if sb.info.strace && sb.info.valgrind && sb.valgrind_exec_from.is_none() {
            sb.info.notes.push("valgrind 無法在 strace 下啟動：不做 callgrind 剖析".into());
        }
        Ok(sb)
    }

    /// Take the strongest namespaces in which the whole chain of a compile and of a run works.
    fn isolate(&mut self, hide: &[PathBuf]) {
        let traces = self.info.strace && self.works(true);
        if self.info.strace && !traces {
            self.info.notes.push("strace 無法追蹤行程（可能缺少 ptrace 權限）：執行結果不可信".into());
        }
        let (mounts, shown, kept) = mount_args(&self.root, hide);
        // `-r` (a user namespace) maps only the caller: with it there is no `nobody` to drop to
        let mut bases: Vec<&[&str]> = vec![&["unshare", "-n", "-i"]];
        if !self.info.privdrop {
            bases.push(&["unshare", "-r", "-n", "-i"]);
        }
        // (namespaces, private /dev): without the latter only when the former cannot be had with it
        let levels = [
            (Isolation::Pid, true),
            (Isolation::Pid, false),
            (Isolation::Mount, true),
            (Isolation::Mount, false),
            (Isolation::Network, false),
        ];
        let found = levels.iter().flat_map(|&l| bases.iter().map(move |&b| (l, b))).find(|&((level, dev), base)| {
            self.ns_prefix = level.prefix(base, &mounts);
            self.info.pid_ns = level == Isolation::Pid;
            self.private_dev = dev;
            which("unshare") && self.works(false) && (!traces || self.works(true))
        });
        let level = found.map(|f| f.0 .0);
        if level.is_none() {
            self.ns_prefix.clear();
            self.private_dev = false;
        }
        self.info.namespaces = level.is_some();
        self.info.mount_ns = matches!(level, Some(Isolation::Pid | Isolation::Mount));
        self.info.pid_ns = level == Some(Isolation::Pid);
        self.private_tmp = self.info.mount_ns && !kept.iter().any(|d| d == Path::new("/tmp"));
        if self.info.mount_ns && !self.private_dev {
            self.info.notes.push("無法建立私有 /dev：提交可經由裝置節點傳遞資料".into());
        }
        if !self.info.namespaces {
            self.info.notes.push("無法建立 network namespace：網路僅靠 syscall 攔截封鎖".into());
        }
        if !self.info.mount_ns {
            let note = "無法建立 mount namespace：/tmp 等可寫目錄未隔離（僅偵測開檔寫入），提交與測資目錄未遮蔽";
            self.info.notes.push(note.into());
        } else {
            let note = |d: &PathBuf| format!("無法對受測程式遮蔽 {}（沙箱本身需要該目錄下的檔案）", d.display());
            self.info.notes.extend(shown.iter().map(note));
            let note = |d: &PathBuf| {
                format!("無法以拋棄式 tmpfs 取代 {}（沙箱的工作目錄在其下）：提交可經由它傳遞資料", d.display())
            };
            self.info.notes.extend(kept.iter().map(note));
        }
        if !self.info.pid_ns {
            self.info.notes.push(
                "無法建立 PID namespace：受測程式看得到主機的行程，提交之間無法隔離，改為逐一處理（jobs=1）".into(),
            );
        }
    }

    /// Whether `true` runs through the current prefix as a tool does, or under strace as a run does.
    fn works(&self, traced: bool) -> bool {
        let trace = self.trace_dir.join("probe.trace");
        let mut cmd = if traced { self.strace_prefix(&trace, &self.info.blocked, 1) } else { self.drop_priv() };
        cmd.push("true".into());
        let spec = ExecSpec {
            cmd: &cmd,
            cwd: &self.root,
            stdin: None,
            stdout: None,
            stderr: None,
            wall_sec: 10.0,
            cpu_sec: 10,
            mem_mb: 512,
            fsize_mb: 16,
            traced: false,
            confine: traced && self.can_confine,
            tmp: None,
        };
        let ok = matches!(self.exec(&spec), Ok(Ended { code: Some(0), timed_out: false, .. }));
        let _ = fs::remove_file(&trace);
        ok
    }

    /// Where the copy of this executable that the sandbox can run is.
    pub fn helper(&self) -> &Path {
        &self.helper
    }

    /// Whether every command gets a `/dev` of its own.
    pub fn private_dev(&self) -> bool {
        self.private_dev
    }

    fn make_dir(&self, tag: &str, mode: u32) -> Result<(PathBuf, usize)> {
        let seq = self.counter.fetch_add(1, Ordering::SeqCst);
        let d = self.root.join(format!("{}_{}_{}", safe(tag), seq, rand_hex())); // unguessable name
        fs::create_dir(&d)?;
        chmod(&d, mode);
        Ok((d, seq))
    }

    /// A directory that the sandboxed processes can read but not change.
    pub fn new_dir(&self, tag: &str) -> Result<(PathBuf, usize)> {
        self.make_dir(tag, 0o755)
    }

    /// A directory that a sandboxed process writes to: its working directory or its output.
    pub fn scratch_dir(&self, tag: &str) -> Result<(PathBuf, usize)> {
        self.make_dir(tag, 0o777)
    }

    /// The input of a run: a private copy, already unlinked, so that the descriptor does not tell
    /// where the tests are. Mode 444 keeps `/dev/stdin` openable and the content unwritable.
    fn input(&self, path: &Path) -> Result<File> {
        let seq = self.counter.fetch_add(1, Ordering::SeqCst);
        let copy = self.trace_dir.join(format!("stdin_{seq}"));
        io::copy(&mut File::open(path)?, &mut create_private(&copy)?)?;
        chmod(&copy, 0o444);
        let file = File::open(&copy)?;
        fs::remove_file(&copy)?;
        Ok(file)
    }

    /// Run `s.cmd` inside the namespaces.
    fn exec(&self, s: &ExecSpec) -> Result<Ended> {
        let seq = self.counter.fetch_add(1, Ordering::SeqCst);
        let report = self.trace_dir.join(format!("status_{seq}"));
        let mut cmd: Vec<OsString> = self.ns_prefix.iter().map(OsString::from).collect();
        cmd.extend([self.helper.clone().into(), INIT_SUBCOMMAND.into(), report.clone().into()]);
        let filter = match (s.confine, self.allow_threads) {
            (false, _) => "-",
            (true, false) => "single",
            (true, true) => "threads",
        };
        let stage = if self.private_dev { self.dev_stage.clone().into() } else { OsString::from("-") };
        let lifeline = self.lifeline.0.as_raw_fd();
        cmd.extend([filter.into(), stage, self.mount_ns_id.clone(), lifeline.to_string().into()]);
        cmd.extend(s.cmd.iter().map(OsString::from));
        let mut c = Command::new(&cmd[0]);
        c.args(&cmd[1..])
            .current_dir(s.cwd)
            .env_clear()
            .env("PATH", SANDBOX_PATH)
            .env("LANG", "C.UTF-8")
            .env("LC_ALL", "C.UTF-8")
            .env("HOME", s.cwd)
            .envs(s.tmp.map(|t| ("TMPDIR", t)))
            .stdin(match s.stdin {
                Some(p) => Stdio::from(self.input(p)?),
                None => Stdio::null(),
            });
        let out = s.stdout.map(create_private).transpose()?;
        let err = match (s.stderr, s.stdout, &out) {
            (Some(e), Some(o), Some(f)) if e == o => Some(f.try_clone()?),
            (e, _, _) => e.map(create_private).transpose()?,
        };
        c.stdout(out.map_or_else(Stdio::null, Stdio::from)).stderr(err.map_or_else(Stdio::null, Stdio::from));
        let from_outside = s.traced && self.tracee_limit;
        let cpu = if from_outside { s.cpu_sec.max(s.wall_sec.ceil() as u64 + 1) } else { s.cpu_sec };
        let (mem, fsz, nofile) = (s.mem_mb << 20, s.fsize_mb << 20, self.limits.nofile);
        // SAFETY: only async-signal-safe libc calls between fork and exec.
        unsafe {
            c.pre_exec(move || {
                libc::setsid();
                // inherited as far as the init helper, which closes it for the command
                libc::fcntl(lifeline, libc::F_SETFD, 0);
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
        let mut child = c.spawn().with_context(|| format!("無法啟動 {}", cmd[0].to_string_lossy()))?;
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
                if !self.info.pid_ns {
                    // `child` is the init helper: leave it to end what the command leaves behind
                    kill_children(child.id());
                    let until = Instant::now() + LEFTOVER_GRACE;
                    while child.try_wait()?.is_none() && Instant::now() < until {
                        std::thread::sleep(Duration::from_millis(3));
                    }
                    if let Some(st) = child.try_wait()? {
                        break st;
                    }
                }
                // SAFETY: the child called setsid(), so its pid is its process-group id.
                unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                break child.wait()?;
            }
            if from_outside {
                limit_tracees(child.id(), s.cpu_sec, self.tracee_user(), &mut limited);
            }
            std::thread::sleep(Duration::from_millis(3));
        };
        let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
        // `status` is that of the init helper or of unshare. A timeout ends everything with SIGKILL,
        // and whatever was still reported does not count
        let text = fs::read_to_string(&report).unwrap_or_default();
        let mut lines = text.lines();
        let reported = lines.next().and_then(parse_report);
        let cpu = lines.next().and_then(parse_cpu);
        let cpu_ms = cpu.map(|(own, children)| if s.traced { children } else { own + children });
        let (code, signal) =
            if timed_out { (None, Some(libc::SIGKILL)) } else { reported.unwrap_or((status.code(), status.signal())) };
        let _ = fs::remove_file(&report);
        Ok(Ended { code, signal, timed_out, wall_ms, cpu_ms })
    }

    /// The user the tracees run as, when it is not our own.
    fn tracee_user(&self) -> Option<u32> {
        self.info.privdrop.then_some(NOBODY)
    }

    fn drop_priv(&self) -> Vec<String> {
        if self.info.privdrop {
            SETPRIV.iter().map(|s| s.to_string()).collect()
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
        let log = self.trace_dir.join(format!("tool_{seq}.log"));
        let tmp = if self.private_tmp {
            None
        } else {
            match self.scratch_dir("tmp") {
                Ok((dir, _)) => Some(dir),
                Err(e) => return (None, format!("[codesim] 無法建立暫存目錄：{e}").into_bytes()),
            }
        };
        let mut full = self.drop_priv();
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
            confine: false,
            tmp: tmp.as_deref(),
        };
        let rc = match self.exec(&spec) {
            Ok(Ended { code, timed_out: false, .. }) => code,
            _ => None,
        };
        let out = fs::read(&log).unwrap_or_default();
        let _ = fs::remove_file(&log);
        if let Some(dir) = &tmp {
            remove_tree(dir);
        }
        (rc, out)
    }

    pub fn build(&self, sub: &Submission) -> Result<Build> {
        let (d, _) = self.new_dir(&format!("build_{}", sub.name))?;
        let mut rel_sources = Vec::new();
        let mut files = Vec::new();
        let relative = |p: &PathBuf| {
            p.strip_prefix(&sub.base).map(Path::to_path_buf).unwrap_or_else(|_| p.file_name().unwrap().into())
        };
        let mut taken: HashSet<PathBuf> = sub
            .headers
            .iter()
            .chain(&sub.sources)
            .flat_map(|p| relative(p).ancestors().map(Path::to_path_buf).collect::<Vec<_>>())
            .collect();
        for (p, is_src) in sub.headers.iter().map(|p| (p, false)).chain(sub.sources.iter().map(|p| (p, true))) {
            // headers are never arguments, and `#include` needs their names
            let rel = if is_src { compile_name(&relative(p), &mut taken) } else { relative(p) };
            let dst = d.join(&rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
                parent.ancestors().take_while(|a| *a != d).for_each(|a| chmod(a, 0o755));
            }
            fs::copy(p, &dst)?;
            chmod(&dst, 0o644);
            files.push(CopiedFile { copy: dst, original: p.clone(), is_source: is_src });
            if is_src {
                rel_sources.push(rel.to_string_lossy().into_owned());
            }
        }
        Ok(Build { files, ..self.compile(sub.lang, d, rel_sources)? })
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
        self.compile(lang, d, vec![fname.to_string()])
    }

    fn compile(&self, lang: Lang, d: PathBuf, rel_sources: Vec<String>) -> Result<Build> {
        let mut b =
            Build { ok: false, dir: d.clone(), log: String::new(), exe: "prog".into(), rel_sources, files: Vec::new() };
        let mut cmd: Vec<String> = Vec::new();
        // the compiler gets one place to write to; the sources stay read-only
        let mut out_dir = None;
        match lang {
            Lang::Python => {
                if b.rel_sources.len() != 1 {
                    b.log = "Python 提交目前只支援單一檔案".into();
                    return Ok(b);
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
                let (cc, std, link) =
                    if lang == Lang::Cpp { ("g++", CPP_STD, LINK_UNIFORM) } else { ("gcc", C_STD, LINK_UNIFORM_C) };
                let out = self.scratch_dir("cc_out")?.0;
                cmd.extend([cc.to_string(), format!("-std={std}"), "-O2".into(), "-pipe".into()]);
                // `__FILE__` names the sources without the `./` they are passed with
                cmd.extend(["-fmacro-prefix-map=./=", "-o"].map(String::from));
                cmd.push(out.join(&b.exe).to_string_lossy().into_owned());
                cmd.extend(source_args(&b.rel_sources));
                cmd.push(self.marker.to_string_lossy().into_owned());
                cmd.extend(link.iter().map(|s| s.to_string()));
                out_dir = Some(out);
            }
        }
        let refs: Vec<&str> = cmd.iter().map(String::as_str).collect();
        let (rc, mut log) = self.run_tool(&refs, &d, 60.0);
        b.ok = rc == Some(0);
        if let Some(out) = &out_dir {
            if b.ok {
                if let Err(e) = copy_program(&out.join(&b.exe), &d.join(&b.exe)) {
                    b.ok = false;
                    log.push_str(&format!("\n[codesim] 無法取得編譯結果：{e}"));
                }
            }
            remove_tree(out);
            // the throw-away directories must not reach the report
            log = bare_names(&log.replace(&format!("{}/", out.display()), ""));
            log = log.replace(&format!("{}/", self.root.display()), "");
        }
        let tail: String = log.chars().rev().take(4000).collect::<Vec<_>>().into_iter().rev().collect();
        b.log = if rc.is_none() { format!("{tail}\n[codesim] 編譯逾時或無法啟動") } else { tail };
        Ok(b)
    }

    /// `exec_from`: the first execve to refuse, counted per tracee. strace does not count the execve
    /// that launches the command, so 1 refuses every exec made by the program itself. valgrind execs
    /// its own binaries first, see `probe_valgrind`.
    fn strace_prefix(&self, trace: &Path, blocked: &[String], exec_from: u32) -> Vec<String> {
        let mut cmd: Vec<String> = ["strace", "-f", "-qq", "-s", "80"].map(String::from).to_vec();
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
        // the output files are next to the working directory, in a directory that only this run knows
        // the name of: not even their sizes can be seen by another
        let (holder, seq) = self.make_dir(&format!("run_{tag}"), 0o711)?;
        let w = holder.join("w");
        fs::create_dir(&w)?;
        chmod(&w, 0o777);
        copy_program(&build.dir.join(&build.exe), &w.join(&build.exe))?;
        let prog: Vec<String> = if lang == Lang::Python {
            ["python3", "-I", "-B", "-S", "-c", PY_LAUNCH].map(String::from).to_vec()
        } else {
            vec![format!("./{}", build.exe)]
        };
        let trace = self.info.strace.then(|| self.trace_dir.join(format!("{}_{seq}.trace", safe(tag))));
        let mut cmd = match &trace {
            Some(t) => self.strace_prefix(t, &self.info.blocked, 1),
            // without strace, its `-u` does not switch the user
            None => self.drop_priv(),
        };
        cmd.extend(prog);
        let out = holder.join(format!("out_{seq}"));
        let err = holder.join(format!("err_{seq}"));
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
            confine: true,
            tmp: (!self.private_tmp).then_some(w.as_path()),
        };
        let Ended { mut code, mut signal, timed_out, wall_ms, cpu_ms } = self.exec(&spec)?;
        // the program may have ignored, caught or blocked SIGXCPU, or raised its own soft limit
        if !timed_out && cpu_ms.is_some_and(|c| c >= lim.cpu_sec * 1000) {
            (code, signal) = (None, Some(libc::SIGXCPU));
        }
        let mut stdout = Vec::new();
        File::open(&out)?.take(lim.out_cap as u64).read_to_end(&mut stdout)?;
        let errb = fs::read(&err).unwrap_or_default();
        let stderr_tail = String::from_utf8_lossy(&errb[errb.len().saturating_sub(1500)..]).into_owned();
        remove_tree(&holder);
        let signal = signal.map(signal_name);
        Ok(RunResult { exit_code: code, signal, timed_out, wall_ms, stdout, stderr_tail, trace })
    }

    /// Run once under valgrind/callgrind — still inside the namespaces, as nobody, with the
    /// process/network syscalls intercepted. Returns the callgrind output file.
    pub fn profile(&self, build: &Build, lang: Lang, stdin: Option<&Path>, tag: &str) -> Result<Option<PathBuf>> {
        let Some(exec_from) = self.valgrind_exec_from.filter(|_| lang != Lang::Python) else {
            return Ok(None);
        };
        let (w, seq) = self.scratch_dir(&format!("prof_{tag}"))?;
        copy_program(&build.dir.join(&build.exe), &w.join("prog"))?;
        // callgrind writes into a file made here, in a directory the program cannot change: it can
        // neither replace it nor leave a link or a FIFO under its name
        let (cg_dir, _) = self.new_dir("callgrind")?;
        let cg = cg_dir.join("cg.out");
        create_private(&cg)?;
        chmod(&cg, 0o622);
        let trace = self.trace_dir.join(format!("prof_{}_{seq}.trace", safe(tag)));
        // valgrind unlinks its own temp files, so that one call is not intercepted here
        let blocked: Vec<String> =
            self.info.blocked.iter().filter(|b| !["unlink", "unlinkat"].contains(&b.as_str())).cloned().collect();
        let mut cmd = self.strace_prefix(&trace, &blocked, exec_from);
        cmd.push("valgrind".into());
        cmd.extend(VALGRIND_OPTS.iter().map(|s| s.to_string()));
        // `%` starts a placeholder in this option
        cmd.push(format!("--callgrind-out-file={}", cg.to_string_lossy().replace('%', "%%")));
        cmd.extend(["--dump-instr=no", "--compress-strings=no", "--compress-pos=no", "./prog"].map(String::from));
        let spec = ExecSpec {
            cmd: &cmd,
            cwd: &w,
            stdin,
            stdout: None,
            stderr: None,
            wall_sec: self.limits.wall_sec * 15.0,
            cpu_sec: self.limits.cpu_sec * 15,
            mem_mb: self.limits.mem_mb + 64 + VALGRIND_MEM_MB,
            fsize_mb: self.limits.fsize_mb,
            traced: true,
            confine: true,
            tmp: (!self.private_tmp).then_some(w.as_path()),
        };
        let Ended { signal, timed_out, .. } = self.exec(&spec)?;
        // killed before valgrind could write its result: whatever is there is not from valgrind
        let killed = timed_out || matches!(signal, Some(libc::SIGKILL | libc::SIGXCPU));
        let data = if killed { Ok(Vec::new()) } else { read_untrusted(&cg, self.limits.fsize_mb << 20) };
        let out = self.trace_dir.join(format!("cg_{}_{seq}.out", safe(tag)));
        let ok = match data {
            Ok(d) => create_private(&out).and_then(|mut f| f.write_all(&d)).is_ok(),
            Err(_) => false,
        };
        remove_tree(&w);
        remove_tree(&cg_dir);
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
        remove_tree(&self.root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("codesim-{name}-{}", rand_hex()));
        fs::create_dir(&d).unwrap();
        d
    }

    #[test]
    fn untrusted_files_are_read_without_following_links_or_blocking() {
        let d = dir("read");
        let file = d.join("file");
        fs::write(&file, "12345").unwrap();
        assert_eq!(read_untrusted(&file, 5).unwrap(), b"12345");
        assert_eq!(read_untrusted(&file, 4).unwrap_err().kind(), io::ErrorKind::FileTooLarge);
        std::os::unix::fs::symlink(&file, d.join("link")).unwrap();
        assert!(read_untrusted(&d.join("link"), 5).is_err(), "symbolic link");
        assert!(read_untrusted(&d, 5).is_err(), "directory");
        assert!(Command::new("mkfifo").arg(d.join("fifo")).status().unwrap().success());
        assert!(read_untrusted(&d.join("fifo"), 5).is_err(), "FIFO without a writer");
        fs::hard_link(&file, d.join("second")).unwrap();
        assert!(read_untrusted(&file, 5).is_err(), "second name");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn root_side_files_are_private() {
        let d = dir("private");
        create_private(&d.join("out")).unwrap();
        assert_eq!(fs::metadata(d.join("out")).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(create_private(&d.join("out")).is_err(), "never reuses a file");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_tree_is_removed_without_following_links_out_of_it() {
        let outside = dir("outside");
        fs::write(outside.join("keep"), "x").unwrap();
        let tree = dir("tree");
        fs::create_dir_all(tree.join(["d"; 1000].join("/"))).unwrap();
        fs::create_dir_all(tree.join("a/locked/inner")).unwrap();
        // the names the removal gives what it moves up may be taken
        fs::write(tree.join("codesim_1"), "x").unwrap();
        fs::create_dir(tree.join("codesim_2")).unwrap();
        for link in ["link", "a/link", "a/locked/inner/link"] {
            std::os::unix::fs::symlink(&outside, tree.join(link)).unwrap();
        }
        chmod(&tree.join("a/locked"), 0);
        remove_tree(&tree);
        assert!(!tree.exists());
        assert_eq!(fs::read_to_string(outside.join("keep")).unwrap(), "x");
        // nor is a link given as the tree itself
        std::os::unix::fs::symlink(&outside, &tree).unwrap();
        remove_tree(&tree);
        assert!(outside.join("keep").exists());
        fs::remove_file(&tree).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn file_names_are_never_options() {
        let names = ["-specs=x.cpp", "@x.cpp", "a/b.cpp"].map(String::from);
        assert_eq!(source_args(&names), ["./-specs=x.cpp", "./@x.cpp", "./a/b.cpp"]);
        let log = "./a.cpp: In function:\n./a.cpp:1:2: error: x\nIn file included from ./a.cpp:1:\n    1 | ../x\n";
        assert_eq!(
            bare_names(log),
            "a.cpp: In function:\na.cpp:1:2: error: x\nIn file included from a.cpp:1:\n    1 | ../x\n"
        );
    }

    #[test]
    fn a_leading_at_sign_is_renamed() {
        let taken = HashSet::from([PathBuf::from("d/_@x.cpp")]);
        let name = |s: &str| compile_name(Path::new(s), &mut taken.clone());
        assert_eq!(name("d/@x.cpp"), Path::new("d/__@x.cpp"));
        assert_eq!(name("@y.cpp"), Path::new("_@y.cpp"));
        assert_eq!(name("@d/a@b.cpp"), Path::new("@d/a@b.cpp"));
        // no room for a longer name: short ones, never the same one twice
        let mut taken = HashSet::from([PathBuf::from("d/codesim_at_1.cpp")]);
        let long = |c: &str| format!("d/@{}.cpp", c.repeat(250));
        assert_eq!(compile_name(Path::new(&long("a")), &mut taken), Path::new("d/codesim_at_2.cpp"));
        assert_eq!(compile_name(Path::new(&long("b")), &mut taken), Path::new("d/codesim_at_3.cpp"));
    }

    #[test]
    fn hiding_a_temporary_directory_keeps_it_writable() {
        let (args, shown, kept) = mount_args(Path::new("/var/lib/codesim/run_x"), &["/tmp".into(), "/etc".into()]);
        assert!(args.contains(&"w/tmp".to_string()) && !args.contains(&"h/tmp".to_string()), "{args:?}");
        assert_eq!(shown, [PathBuf::from("/etc")]);
        assert!(kept.is_empty(), "{kept:?}");
    }

    #[test]
    fn a_shared_directory_that_cannot_be_replaced_is_reported() {
        // `$HOME` below /tmp
        let (args, _, kept) = mount_args(Path::new("/tmp/home/.cache/codesim/run_x"), &[]);
        assert!(!args.contains(&"w/tmp".to_string()), "{args:?}");
        assert!(kept.contains(&PathBuf::from("/tmp")), "{kept:?}");
    }

    #[test]
    fn a_missing_directory_to_hide_is_not_mounted_over() {
        // a relative path would be resolved against the sandboxed command's working directory
        let (args, shown, _) = mount_args(Path::new("/w/run_x"), &[PathBuf::from("no-such-dir")]);
        assert!(!args.iter().any(|a| a.starts_with('h')), "{args:?}");
        assert!(shown.is_empty(), "{shown:?}");
    }

    #[test]
    fn init_report() {
        assert_eq!(parse_report("exit 139"), Some((Some(139), None)));
        assert_eq!(parse_report("signal 11"), Some((None, Some(11))));
        assert_eq!(parse_report("signal"), None);
    }

    #[test]
    fn cpu_times_are_read_past_any_command_name() {
        let stat = "42 (a) b) Z 1 2 3 4 5 6 7 8 9 10 150 30 7 3 20 0 1 0";
        assert_eq!(parse_stat(stat, 100), Some((1800, 100)));
        assert_eq!(parse_stat("42 (x) Z 1", 100), None);
        assert_eq!(parse_cpu("cpu 12 1300"), Some((12, 1300)));
        assert_eq!(parse_cpu("cpu 12"), None);
    }

    #[test]
    fn mount_points_are_unescaped() {
        assert_eq!(unescape(r"/mnt/a\040b"), Path::new("/mnt/a b"));
        assert_eq!(unescape(r"/mnt/a\"), Path::new(r"/mnt/a\"));
    }

    #[test]
    fn nothing_the_sandbox_needs_is_covered() {
        let root = Path::new("/var/lib/codesim/run_x");
        for d in ["/", "/var", "/usr", "/etc", "/var/lib/codesim"] {
            assert!(!can_cover(Path::new(d), root), "{d}");
        }
        for d in ["/home/t/subs", "/var/tmp", "/tmp", "/usr/local/share/subs"] {
            assert!(can_cover(Path::new(d), root), "{d}");
        }
    }
}
