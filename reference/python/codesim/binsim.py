"""Compiled-code similarity: use the optimising compiler as a normaliser.

At -O2, identifier names vanish, dead code is eliminated, for/while are lowered to the same
branches, small helper functions are inlined. Comparing the opcode sequence of the student's own
functions therefore resists renaming, dead-code insertion, loop rewrites and function splitting —
the obfuscations that hurt token-based methods most.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

FUNC_RE = re.compile(r"^[0-9a-f]+ <([^>]+)>:$")
INSN_RE = re.compile(r"^\s*[0-9a-f]+:\s+(\S+)(?:\s+(.*))?$")
CALL_T = re.compile(r"<([^>+]+)(?:\+0x[0-9a-f]+)?>")
SKIP = {"_start", "_init", "_fini", "deregister_tm_clones", "register_tm_clones",
        "__do_global_dtors_aux", "frame_dummy", "codesim_marker", "_dl_relocate_static_pie"}


def opcode_seq(exe: Path) -> list[list[str]] | None:
    """Per-function opcode sequences of user code in .text (None if objdump unavailable)."""
    if not shutil.which("objdump") or not exe.exists():
        return None
    try:
        out = subprocess.run(["objdump", "-d", "-j", ".text", "--no-show-raw-insn", str(exe)],
                             capture_output=True, text=True, timeout=30).stdout
    except Exception:
        return None
    funcs: list[list[str]] = []
    cur: list[str] | None = None
    for line in out.splitlines():
        m = FUNC_RE.match(line)
        if m:
            name = m.group(1)
            cur = None if name.split(".")[0] in SKIP else []
            if cur is not None:
                funcs.append(cur)
            continue
        if cur is None:
            continue
        im = INSN_RE.match(line)
        if not im:
            continue
        op, rest = im.group(1), im.group(2) or ""
        if op in ("nop", "nopw", "nopl", "endbr64", "data16", "cs", "xchg"):
            continue
        if op.startswith("call"):
            t = CALL_T.search(rest)
            tgt = t.group(1) if t else "?"
            # library calls keep their (mangled) symbol; internal calls are anonymous
            op = f"call:{tgt.split('@')[0]}" if "@plt" in tgt else "call:internal"
        elif op.startswith("j"):
            op = op                              # keep the condition (je/jl/...) but not the target
        cur.append(op)
    return [f for f in funcs if f]


def _grams(funcs: list[list[str]], n: int) -> set[tuple]:
    g: set[tuple] = set()
    for f in funcs:
        if len(f) < n:
            g.add(tuple(f))
        else:
            g.update(tuple(f[i:i + n]) for i in range(len(f) - n + 1))
    return g


def asm_similarity(a: list[list[str]] | None, b: list[list[str]] | None, n: int = 5) -> float | None:
    if a is None or b is None:
        return None
    ga, gb = _grams(a, n), _grams(b, n)
    if not ga and not gb:
        return 1.0
    return len(ga & gb) / len(ga | gb)
