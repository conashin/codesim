"""strace output parsing, syscall abstraction and behavioural (dynamic) similarity."""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from pathlib import Path

LINE_RE = re.compile(r"^(\d+)\s+(.*)$")
CALL_RE = re.compile(r"^([a-z_0-9]+)\((.*)$")
RESUMED_RE = re.compile(r"^<\.\.\. ([a-z_0-9]+) resumed>")
SIG_RE = re.compile(r"^--- (SIG[A-Z0-9]+)")
EXIT_RE = re.compile(r"^\+\+\+ (exited with (\d+)|killed by (SIG[A-Z0-9]+))")

FD_FIRST = {"read", "write", "pread64", "pwrite64", "readv", "writev", "close", "fstat",
            "lseek", "ioctl", "fcntl", "fstatfs", "ftruncate", "dup", "dup2", "dup3",
            "newfstatat", "statx", "fsync", "getdents64", "fadvise64", "poll"}
MEM = {"brk", "mmap", "munmap", "mremap", "mprotect", "madvise"}


@dataclass
class Event:
    pid: int
    name: str
    args: str
    injected: bool = False


@dataclass
class Trace:
    events: list[Event] = field(default_factory=list)
    violations: list[Event] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)
    exit_info: str = ""
    file_writes: list[str] = field(default_factory=list)   # opened for writing (detected, not blocked)


def parse_trace(path: Path | None) -> Trace:
    tr = Trace()
    if path is None or not path.exists():
        return tr
    pending: dict[tuple[int, str], Event] = {}
    with open(path, errors="replace") as f:
        for raw in f:
            m = LINE_RE.match(raw.rstrip("\n"))
            if not m:
                continue
            pid, rest = int(m.group(1)), m.group(2)
            if rest.startswith("<..."):
                rm = RESUMED_RE.match(rest)
                if rm and "(INJECTED)" in rest:
                    ev = pending.pop((pid, rm.group(1)), None)
                    if ev is not None:
                        ev.injected = True
                        tr.violations.append(ev)
                continue
            sm = SIG_RE.match(rest)
            if sm:
                tr.signals.append(sm.group(1))
                continue
            em = EXIT_RE.match(rest)
            if em:
                tr.exit_info = em.group(1)
                continue
            cm = CALL_RE.match(rest)
            if not cm:
                continue
            name, args = cm.group(1), cm.group(2)
            ev = Event(pid, name, args)
            if "<unfinished ...>" in rest:
                pending[(pid, name)] = ev
            elif "(INJECTED)" in rest:
                ev.injected = True
                tr.violations.append(ev)
            if name in ("open", "openat", "creat") and re.search(r"O_WRONLY|O_RDWR|O_CREAT", args):
                tr.file_writes.append(_first_string(args) or args[:60])
            tr.events.append(ev)
    return tr


def _first_string(args: str) -> str | None:
    m = re.search(r'"((?:\\.|[^"\\])*)"', args)
    return m.group(1) if m else None


def _fd_class(arg0: str) -> str:
    arg0 = arg0.strip()
    return {"0": "stdin", "1": "stdout", "2": "stderr", "AT_FDCWD": "cwd"}.get(arg0, "fd")


def _path_class(p: str | None) -> str:
    if p is None:
        return "?"
    if p == "":
        return "self"
    if p.startswith("/dev/"):
        return "dev"
    if p.startswith("/proc") or p.startswith("/sys"):
        return "proc"
    if p.startswith(("/lib", "/usr/lib", "/usr/local/lib", "/etc/ld.so")):
        return "lib"
    if p.startswith(("/usr", "/etc")):
        return "sys"
    if not p.startswith("/"):
        return "local"
    return "other"


def abstract(ev: Event) -> str:
    """Map one syscall to a token: name + coarse argument class (no addresses / pids / sizes)."""
    n, a = ev.name, ev.args
    if n in ("open", "openat", "creat", "access", "faccessat", "faccessat2", "stat", "lstat",
             "readlink", "readlinkat", "execve"):
        tok = f"{n}:{_path_class(_first_string(a))}"
    elif n in FD_FIRST:
        cls = _fd_class(a.split(",", 1)[0])
        if cls == "cwd":
            cls = _path_class(_first_string(a))
        tok = f"{n}:{cls}"
    elif n == "mmap":
        tok = "mmap:anon" if "MAP_ANONYMOUS" in a else "mmap:file"
    else:
        tok = n
    if ev.injected:
        tok += ":BLOCKED"
    return tok


def tokens_of(tr: Trace) -> list[str]:
    return [abstract(e) for e in tr.events]


MARKER = '"/codesim-marker"'


def core_tokens(trace: Trace, baseline: list[str]) -> tuple[list[str], str]:
    """Tokens of the program's own behaviour. Primary: cut at the start-of-program marker
    syscall. Fallback: remove the prefix shared with an empty baseline program."""
    for i, ev in enumerate(trace.events):
        if MARKER in ev.args and ev.name in ("access", "faccessat", "faccessat2"):
            core = [abstract(e) for e in trace.events[i + 1:]]
            while core and core[-1] in ("exit_group", "exit"):
                core.pop()
            return core, "marker"
    return strip_baseline(tokens_of(trace), baseline), "baseline"


def strip_baseline(toks: list[str], baseline: list[str]) -> list[str]:
    """Remove the runtime start-up shared with an empty program, and the final exit."""
    base = baseline[:]
    while base and base[-1] in ("exit_group", "exit"):
        base.pop()
    i = 0
    while i < len(toks) and i < len(base) and toks[i] == base[i]:
        i += 1
    core = toks[i:]
    while core and core[-1] in ("exit_group", "exit"):
        core.pop()
    return core


def compress(toks: list[str]) -> list[str]:
    """Run-length collapse with a log2 bucket: write:stdout ×1000 -> 'write:stdout*10'."""
    out: list[str] = []
    i = 0
    while i < len(toks):
        j = i
        while j < len(toks) and toks[j] == toks[i]:
            j += 1
        n = j - i
        out.append(toks[i] if n == 1 else f"{toks[i]}*{int(math.log2(n))}")
        i = j
    return out


def ngrams(seq: list[str], n: int = 3) -> set[tuple]:
    if len(seq) < n:
        return {tuple(seq)} if seq else set()
    return {tuple(seq[i:i + n]) for i in range(len(seq) - n + 1)}


def jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


def cosine(a: Counter, b: Counter, log_scale: bool = True) -> float:
    if not a and not b:
        return 1.0
    f = (lambda v: math.log1p(v)) if log_scale else (lambda v: float(v))
    keys = set(a) | set(b)
    dot = sum(f(a.get(k, 0)) * f(b.get(k, 0)) for k in keys)
    na = math.sqrt(sum(f(v) ** 2 for v in a.values()))
    nb = math.sqrt(sum(f(v) ** 2 for v in b.values()))
    return dot / (na * nb) if na and nb else 0.0


def seq_ratio(a: list[str], b: list[str]) -> float:
    if not a and not b:
        return 1.0
    # cap length: SequenceMatcher is quadratic in the worst case
    return SequenceMatcher(None, a[:4000], b[:4000], autojunk=False).ratio()


@dataclass
class BehaviourProfile:
    """Behaviour of one submission across all test inputs."""
    ok: bool = True
    core: dict[str, list[str]] = field(default_factory=dict)        # test -> core tokens
    comp: dict[str, list[str]] = field(default_factory=dict)        # test -> compressed
    outputs: dict[str, bytes | None] = field(default_factory=dict)  # normalised stdout (None = crashed)
    correct: dict[str, bool | None] = field(default_factory=dict)
    hist: Counter = field(default_factory=Counter)
    grams: set = field(default_factory=set)
    mut_class: dict[str, tuple] = field(default_factory=dict)       # mutant -> (status, output hash)
    cg: object = None                                               # profile.CgProfile | None


def dynamic_similarity(pa: BehaviourProfile, pb: BehaviourProfile, tests: list[str],
                       mutants: list[str] | None = None) -> dict:
    """All values in [0,1] except shared_wrong (count). A value is None when not measurable."""
    from .profile import ir_similarity
    if not (pa.ok and pb.ok):
        return {}
    mutants = mutants or []
    every = tests + mutants
    ratios = [seq_ratio(pa.comp.get(t, []), pb.comp.get(t, [])) for t in every]
    same_out = shared_wrong = 0
    for t in tests:
        oa, ob = pa.outputs.get(t), pb.outputs.get(t)
        if oa is not None and ob is not None and oa == ob:
            same_out += 1
            if pa.correct.get(t) is False and pb.correct.get(t) is False:
                shared_wrong += 1
    quirk = None
    if mutants:
        quirk = sum(pa.mut_class.get(m) == pb.mut_class.get(m) for m in mutants) / len(mutants)
    api = ir = None
    if pa.cg is not None and pb.cg is not None and pa.cg.ok and pb.cg.ok:
        api = cosine(pa.cg.api, pb.cg.api)
        ir = ir_similarity(pa.cg.ir_user, pb.cg.ir_user)
    return {
        "sys_ngram": jaccard(pa.grams, pb.grams),
        "sys_hist": cosine(pa.hist, pb.hist),
        "sys_seq": sum(ratios) / len(ratios) if ratios else 0.0,
        "io_equiv": same_out / len(tests) if tests else 0.0,
        "quirk": quirk,
        "api": api,
        "ir": ir,
        "shared_wrong": shared_wrong,
    }
