"""Sandbox: compile & run untrusted submissions with syscall interception.

Layers (each one is used when the host supports it, and reported in the Excel summary):
  1. rlimits      CPU time, address space, output file size, open files, processes, no core dumps
  2. wall clock   timeout, whole process group killed
  3. namespaces   `unshare -n -i -m`: empty network namespace, private IPC, and a private mount
                  namespace where /tmp, /var/tmp, /dev/shm are replaced by throw-away tmpfs
  4. privileges   tracee runs as `nobody` (strace -u), compiler via setpriv
  5. syscalls     strace -f traces every syscall; dangerous ones are *intercepted*
                  with fault injection (they return EPERM and never reach the kernel)
  6. filesystem   fresh empty working directory per run; trace file kept outside it
"""
from __future__ import annotations

import os
import pwd
import resource
import shutil
import signal
import subprocess
import tempfile
import itertools
import time
from dataclasses import dataclass, field
from pathlib import Path

from .lang import Submission

# Syscalls intercepted (forced to fail with EPERM) at run time.
BLOCK_PROCESS = ["fork", "vfork", "clone", "clone3"]
BLOCK_NETWORK = ["socket", "socketpair", "connect", "bind", "listen", "accept", "accept4",
                 "sendto", "sendmsg", "recvfrom", "recvmsg"]
BLOCK_SYSTEM = ["ptrace", "kill", "tkill", "tgkill", "mount", "umount2", "pivot_root", "chroot",
                "reboot", "setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid",
                "init_module", "finit_module", "delete_module", "bpf", "perf_event_open",
                "personality", "unshare", "setns", "keyctl", "add_key", "request_key"]
BLOCK_FS = ["unlink", "unlinkat", "rename", "renameat", "renameat2", "rmdir", "mkdir", "mkdirat",
            "chmod", "fchmod", "fchmodat", "chown", "fchown", "fchownat", "lchown",
            "link", "linkat", "symlink", "symlinkat", "truncate", "mknod", "mknodat"]

CPP_STD = "c++11"
C_STD = "c11"

# Link the same shared libraries into every program so the dynamic-loader start-up is identical
# and can be removed by subtracting the baseline trace (otherwise <cstdio>-only programs and
# <iostream> programs differ only because of the loader, not because of their logic).
LINK_UNIFORM = ["-Wl,--no-as-needed", "-lstdc++", "-lm", "-Wl,--as-needed"]
LINK_UNIFORM_C = ["-Wl,--no-as-needed", "-lm", "-Wl,--as-needed"]

# Start-of-program marker: a constructor that runs after every shared-library initialiser and
# before the student's own global constructors / main(). Everything before its syscall is
# dynamic-loader / runtime start-up noise and is cut from the trace.
MARKER_PATH = "/codesim-marker"
MARKER_FILE = "zz_codesim_marker.c"
MARKER_SRC = (
    "#include <unistd.h>\n#include <fcntl.h>\n"
    "__attribute__((constructor(101))) static void codesim_marker(void)"
    " { (void)access(\"" + MARKER_PATH + "\", F_OK); }\n")
PY_LAUNCH = (
    "import os,sys;os.access('" + MARKER_PATH + "',0);sys.argv=['main.py'];"
    "exec(compile(open('main.py',encoding='utf-8').read(),'main.py','exec'),{'__name__':'__main__'})")

ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}

BASELINE_SRC = {
    "cpp": ("main.cpp", "#include <iostream>\nint main() { return 0; }\n"),
    "c": ("main.c", "int main(void) { return 0; }\n"),
    "python": ("main.py", "pass\n"),
}


@dataclass
class Limits:
    cpu_sec: int = 2
    wall_sec: float = 6.0
    mem_mb: int = 512
    fsize_mb: int = 64
    nofile: int = 64
    nproc: int = 256
    out_cap: int = 1 << 20          # bytes of stdout kept for comparison


@dataclass
class BuildResult:
    ok: bool
    build_dir: Path | None
    log: str
    exe_name: str = ""              # file inside build_dir copied into each run dir


@dataclass
class RunResult:
    exit_code: int | None
    term_signal: str | None
    timed_out: bool
    wall_ms: float
    stdout: bytes
    stderr_tail: str
    trace_path: Path | None


@dataclass
class SandboxInfo:
    strace: bool
    netns: list[str]
    privdrop: bool
    blocked: list[str]
    notes: list[str] = field(default_factory=list)


MOUNT_SCRIPT = ('for d in /tmp /var/tmp /dev/shm; do [ -d "$d" ] && '
                'mount -t tmpfs -o size=32m,mode=1777 tmpfs "$d" 2>/dev/null || true; done; exec "$@"')


def _probe(cmd: list[str]) -> bool:
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=10).returncode == 0
    except Exception:
        return False


class Sandbox:
    def __init__(self, limits: Limits, allow_threads: bool = False, workroot: Path | None = None):
        self.limits = limits
        if workroot is None:
            # root: a world-traversable place so the unprivileged tracee can resolve its cwd
            workroot = Path("/var/lib/codesim") if os.geteuid() == 0 else Path.home() / ".cache" / "codesim"
        workroot = Path(workroot)
        workroot.mkdir(parents=True, exist_ok=True)
        if os.geteuid() == 0:
            os.chmod(workroot, 0o711)
        # must NOT live under /tmp: /tmp is hidden by a tmpfs inside the sandbox
        self.root = Path(tempfile.mkdtemp(prefix="run_", dir=workroot))
        os.chmod(self.root, 0o711)          # nobody may traverse but not list
        self.trace_dir = self.root / "traces"
        self.trace_dir.mkdir(mode=0o700)    # root-only: tracee cannot forge its own trace

        notes: list[str] = []
        has_strace = shutil.which("strace") is not None
        if not has_strace:
            notes.append("找不到 strace：無法攔截 syscall，行為比對只剩輸出等價性")
        netns: list[str] = []
        if shutil.which("unshare"):
            for base in (["unshare", "-n", "-i"], ["unshare", "-r", "-n", "-i"]):
                mnt = base + ["-m", "--propagation", "private"]
                if _probe(mnt + ["sh", "-c", "mount -t tmpfs tmpfs /tmp"]):
                    netns = mnt + ["--", "sh", "-c", MOUNT_SCRIPT, "sh"]
                    break
                if _probe(base + ["true"]):
                    netns = base + ["--"]
                    notes.append("無法建立 mount namespace：/tmp 等可寫目錄未隔離（僅偵測開檔寫入）")
                    break
        if not netns:
            notes.append("無法建立 network namespace：網路僅靠 syscall 攔截封鎖")
        is_root = os.geteuid() == 0
        try:
            pwd.getpwnam("nobody")
            has_nobody = True
        except KeyError:
            has_nobody = False
        privdrop = is_root and has_nobody
        if not is_root:
            notes.append("非 root 執行：受測程式與追蹤器同一使用者（建議在容器內以 root 啟動）")

        blocked = BLOCK_NETWORK + BLOCK_SYSTEM + BLOCK_FS
        if not allow_threads:
            blocked = BLOCK_PROCESS + blocked
        else:
            blocked = ["fork", "vfork"] + blocked
            notes.append("允許執行緒：clone/clone3 不攔截，子行程 execve 只靠 when=2+ 規則")
        self.info = SandboxInfo(has_strace, netns, privdrop, blocked, notes)
        self._counter = itertools.count(1)

    # ------------------------------------------------------------------ helpers
    def _preexec(self, cpu: int, mem_mb: int, fsize_mb: int):
        lim = self.limits

        def fn():
            os.setsid()
            resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
            resource.setrlimit(resource.RLIMIT_AS, (mem_mb << 20, mem_mb << 20))
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_mb << 20, fsize_mb << 20))
            resource.setrlimit(resource.RLIMIT_NOFILE, (lim.nofile, lim.nofile))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            try:
                resource.setrlimit(resource.RLIMIT_NPROC, (lim.nproc, lim.nproc))
            except (ValueError, OSError):
                pass
        return fn

    def _new_dir(self, tag: str, mode=0o777) -> tuple[Path, int]:
        seq = next(self._counter)
        d = Path(tempfile.mkdtemp(prefix=f"{tag}_{seq}_", dir=self.root))   # unguessable name
        os.chmod(d, mode)
        return d, seq

    def _exec(self, cmd, cwd, stdin_f, stdout_f, stderr_f, wall, preexec):
        t0 = time.monotonic()
        proc = subprocess.Popen(cmd, cwd=cwd, stdin=stdin_f, stdout=stdout_f, stderr=stderr_f,
                                env=dict(ENV, HOME=str(cwd)), preexec_fn=preexec, close_fds=True)
        timed_out = False
        try:
            proc.wait(timeout=wall)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
        return proc.returncode, timed_out, (time.monotonic() - t0) * 1000

    # ------------------------------------------------------------------ build
    def build(self, sub: Submission) -> BuildResult:
        d, _ = self._new_dir(f"build_{_safe(sub.name)}")
        base = sub.main_file.parent
        for p in sub.headers + sub.sources:
            rel = p.relative_to(base) if p.is_relative_to(base) else Path(p.name)
            dst = d / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dst)
            os.chmod(dst, 0o644)
        # relative paths: the unprivileged compiler cannot traverse the (root-only) parents
        srcs = [str(p.relative_to(base) if p.is_relative_to(base) else Path(p.name)) for p in sub.sources]
        return self._compile(sub.lang, d, srcs)

    def build_baseline(self, lang: str) -> BuildResult:
        d, _ = self._new_dir(f"baseline_{lang}")
        fname, code = BASELINE_SRC[lang]
        (d / fname).write_text(code)
        os.chmod(d / fname, 0o644)
        return self._compile(lang, d, [fname])

    def _compile(self, lang: str, d: Path, srcs: list[str]) -> BuildResult:
        if lang == "python":
            if len(srcs) != 1:
                return BuildResult(False, d, "Python 提交目前只支援單一檔案")
            if srcs[0] != "main.py":
                shutil.copy2(d / srcs[0], d / "main.py")
                os.chmod(d / "main.py", 0o644)
            cmd = ["python3", "-I", "-B", "-c",
                   "import ast,sys; ast.parse(open(sys.argv[1],encoding='utf-8').read())", "main.py"]
            exe = "main.py"
        elif lang == "cpp":
            (d / MARKER_FILE).write_text(MARKER_SRC)
            os.chmod(d / MARKER_FILE, 0o644)
            srcs = srcs + [MARKER_FILE]
            cmd = ["g++", f"-std={CPP_STD}", "-O2", "-pipe", "-o", "prog", *srcs, *LINK_UNIFORM]
            exe = "prog"
        else:
            (d / MARKER_FILE).write_text(MARKER_SRC)
            os.chmod(d / MARKER_FILE, 0o644)
            srcs = srcs + [MARKER_FILE]
            cmd = ["gcc", f"-std={C_STD}", "-O2", "-pipe", "-o", "prog", *srcs, *LINK_UNIFORM_C]
            exe = "prog"
        drop = (["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--"]
                if self.info.privdrop and shutil.which("setpriv") else [])
        full = self.info.netns + drop + cmd
        log_path = d / "compile.log"
        with open(log_path, "wb") as log:
            rc, to, _ = self._exec(full, d, subprocess.DEVNULL, log, subprocess.STDOUT, 60,
                                   self._preexec(60, 2048, 256))
        log_txt = log_path.read_text(errors="replace")[-4000:]
        ok = rc == 0 and not to and (d / exe).exists()
        if to:
            log_txt += "\n[codesim] 編譯逾時"
        return BuildResult(ok, d, log_txt, exe)

    # ------------------------------------------------------------------ run
    def run(self, build: BuildResult, lang: str, stdin_path: Path | None, tag: str) -> RunResult:
        lim = self.limits
        w, seq = self._new_dir(f"run_{_safe(tag)}")
        shutil.copy2(build.build_dir / build.exe_name, w / build.exe_name)
        os.chmod(w / build.exe_name, 0o755)
        prog = ["python3", "-I", "-B", "-S", "-c", PY_LAUNCH] if lang == "python" else [f"./{build.exe_name}"]

        trace_path = None
        cmd = list(self.info.netns)
        if self.info.strace:
            trace_path = self.trace_dir / f"{_safe(tag)}_{seq}.trace"
            cmd += ["strace", "-f", "-qq", "-s", "80", "-o", str(trace_path)]
            if self.info.privdrop:
                cmd += ["-u", "nobody"]
            cmd += ["-e", f"inject={','.join(self.info.blocked)}:error=EPERM",
                    "-e", "inject=execve,execveat:error=EACCES:when=2+", "--"]
        cmd += prog

        out_path = self.root / f"out_{seq}"
        err_path = self.root / f"err_{seq}"
        stdin_f = open(stdin_path, "rb") if stdin_path else subprocess.DEVNULL
        try:
            with open(out_path, "wb") as so, open(err_path, "wb") as se:
                rc, to, ms = self._exec(cmd, w, stdin_f, so, se, lim.wall_sec,
                                        self._preexec(lim.cpu_sec, lim.mem_mb + 64, lim.fsize_mb))
        finally:
            if stdin_path:
                stdin_f.close()
        with open(out_path, "rb") as f:
            stdout = f.read(lim.out_cap)
        stderr_tail = err_path.read_bytes()[-1500:].decode(errors="replace")
        sig = None
        if rc is not None and rc < 0:
            sig = signal.Signals(-rc).name
        elif rc is not None and rc >= 128 and not self.info.strace:
            try:
                sig = signal.Signals(rc - 128).name
            except ValueError:
                pass
        shutil.rmtree(w, ignore_errors=True)
        return RunResult(rc, sig, to, ms, stdout, stderr_tail, trace_path)

    # ------------------------------------------------------------------ profile
    def profile(self, build: BuildResult, lang: str, stdin_path: Path | None, tag: str):
        """Run once under valgrind/callgrind (still inside the namespaces, as nobody, with the
        process/network syscalls intercepted). Returns (callgrind_file or None, RunResult)."""
        if lang == "python" or not shutil.which("valgrind") or not self.info.strace:
            return None, None
        w, seq = self._new_dir(f"prof_{_safe(tag)}")
        shutil.copy2(build.build_dir / build.exe_name, w / "prog")
        os.chmod(w / "prog", 0o755)
        trace_path = self.trace_dir / f"prof_{_safe(tag)}_{seq}.trace"
        blocked = [b for b in self.info.blocked if b not in BLOCK_FS]   # valgrind unlinks its tmp files
        cmd = list(self.info.netns) + ["strace", "-f", "-qq", "-o", str(trace_path)]
        if self.info.privdrop:
            cmd += ["-u", "nobody"]
        cmd += ["-e", f"inject={','.join(blocked)}:error=EPERM",
                "-e", "inject=execve,execveat:error=EACCES:when=3+", "--",
                "valgrind", "--tool=callgrind", "--callgrind-out-file=cg.out", "--dump-instr=no",
                "--compress-strings=no", "--compress-pos=no", "./prog"]
        stdin_f = open(stdin_path, "rb") if stdin_path else subprocess.DEVNULL
        try:
            rc, to, ms = self._exec(cmd, w, stdin_f, subprocess.DEVNULL, subprocess.DEVNULL,
                                    self.limits.wall_sec * 15,
                                    self._preexec(self.limits.cpu_sec * 15, 8192, self.limits.fsize_mb))
        finally:
            if stdin_path:
                stdin_f.close()
        out = self.root / f"cg_{_safe(tag)}_{seq}.out"
        if (w / "cg.out").exists():
            shutil.copy2(w / "cg.out", out)
        shutil.rmtree(w, ignore_errors=True)
        return (out if out.exists() else None), RunResult(rc, None, to, ms, b"", "", trace_path)

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)


def _safe(s: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "_" for c in s)[:40]
