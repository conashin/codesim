"""Callgrind profile parsing: library-API call birthmark + instruction-count fingerprint.

Why: for small student programs the syscall trace is almost identical for every solution
(fstat/read stdin, write stdout ...). Library calls (operator new[], scanf, std::sort internals,
istream::operator>>, ...) and the number of instructions spent in the student's own code are far
more discriminative behavioural signals (cf. Schuler et al., API call birthmarks).
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

HEX_FN = re.compile(r"^0x[0-9a-fA-F]+$")
IGNORE_USER_FN = {"codesim_marker", "_start", "_init", "_fini", "frame_dummy", "register_tm_clones",
                  "deregister_tm_clones", "__do_global_dtors_aux", "__libc_csu_init"}


@dataclass
class CgProfile:
    ok: bool = False
    ir_total: int = 0
    ir_user: int = 0                       # instructions executed in the student's own code
    api: Counter = field(default_factory=Counter)   # library function -> calls from user code
    user_funcs: int = 0
    note: str = ""


def _norm_name(n: str) -> str:
    n = re.sub(r"@@?[A-Z_0-9.]+$", "", n)          # symbol versions
    n = re.sub(r"\[clone [^\]]*\]", "", n).strip()
    return n


def parse_callgrind(path: Path | None, main_suffix: str = "/prog") -> CgProfile:
    p = CgProfile()
    if path is None or not path.exists():
        p.note = "沒有 callgrind 輸出"
        return p
    self_cost: Counter = Counter()
    edges: dict[tuple, Counter] = defaultdict(Counter)      # (ob, fn) -> Counter[(cob, cfn)] calls
    ob = fn = None
    cob = cfn = None
    skip_next_cost = False
    calls_n = 0
    with open(path, errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            c0 = line[0]
            if c0.isdigit() or c0 in "+-*":
                if skip_next_cost:
                    skip_next_cost = False
                    continue
                parts = line.split()
                if len(parts) >= 2 and fn is not None:
                    try:
                        self_cost[(ob, fn)] += int(parts[1])
                    except ValueError:
                        pass
                continue
            if line.startswith("ob="):
                ob = line[3:]
            elif line.startswith("fn="):
                fn = _norm_name(line[3:])
                cob = None
            elif line.startswith("cob="):
                cob = line[4:]
            elif line.startswith("cfn="):
                cfn = _norm_name(line[4:])
            elif line.startswith("calls="):
                try:
                    calls_n = int(line[6:].split()[0])
                except ValueError:
                    calls_n = 0
                target = (cob if cob is not None else ob, cfn)
                edges[(ob, fn)][target] += calls_n
                skip_next_cost = True
                cob = None
            elif line.startswith("summary:") or line.startswith("totals:"):
                try:
                    p.ir_total = max(p.ir_total, int(line.split(":")[1].split()[0]))
                except (ValueError, IndexError):
                    pass

    def is_main(o):
        return o is not None and o.endswith(main_suffix)

    def is_stub(o, n):
        return (o is None or o == "???" or is_main(o)) and HEX_FN.match(n or "")

    user = {(o, n) for (o, n) in set(self_cost) | set(edges)
            if is_main(o) and n not in IGNORE_USER_FN and not HEX_FN.match(n or "")}
    p.user_funcs = len(user)
    p.ir_user = sum(self_cost[k] for k in user)
    for caller in user:
        for (to, tn), n in edges.get(caller, {}).items():
            if (to, tn) in user or tn in IGNORE_USER_FN:
                continue
            if is_stub(to, tn):                      # PLT stub -> follow to the real library symbol
                for (lo, ln), _ in edges.get((to, tn), {}).items():
                    if not HEX_FN.match(ln or ""):
                        p.api[ln] += n
            elif not is_main(to):
                p.api[tn] += n
    p.ok = p.ir_total > 0
    return p


def ir_similarity(a: int, b: int) -> float:
    if a <= 0 and b <= 0:
        return 1.0
    if a <= 0 or b <= 0:
        return 0.0
    return min(a, b) / max(a, b)
