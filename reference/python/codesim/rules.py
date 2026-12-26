"""Assignment-rule checker.

Three rule types (see rules.json):
  ast      — precise checks on the clang AST (C/C++), e.g. forbid ARRAY_SUBSCRIPT_EXPR (arr[i], i[arr],
             subscripts hidden inside macros) while ignoring declarations `int a[10]`, `new int[n]`,
             `delete[] p` and lambda captures. Special kind RECURSION detects self-recursive functions.
  regex    — pattern on the comment/string-stripped code ("clean") or on the raw file ("raw").
  syscall  — pattern on the run-time syscall trace collected in the sandbox.
Action is `forbid` (any hit is a violation) or `require` (fewer than `min` hits is a violation).
"""
from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .static import clean_source

try:
    import clang.cindex as ci
    HAVE_CLANG = True
except Exception:          # pragma: no cover
    ci = None
    HAVE_CLANG = False


@dataclass
class Rule:
    id: str
    desc: str
    type: str                     # ast | regex | syscall
    action: str = "forbid"        # forbid | require
    severity: str = "error"       # error | warning
    min: int = 1
    kind: str = ""                # ast: CursorKind name or RECURSION
    spelling: str | None = None   # ast: exact cursor spelling (e.g. operator[], sort)
    spelling_regex: str | None = None
    operator: str | None = None   # ast: for UNARY_OPERATOR, e.g. "*" or "&"
    pattern: str | None = None    # regex
    on: str = "clean"             # regex: clean | raw
    token_regex: str | None = None   # syscall
    args_regex: str | None = None    # syscall
    langs: list[str] = field(default_factory=lambda: ["cpp", "c"])
    enabled: bool = True


@dataclass
class Hit:
    line: int | str
    text: str


@dataclass
class RuleResult:
    sub: str
    rule: Rule
    status: str                   # 違規 | 通過 | 不適用 | 無法分析
    count: int
    hits: list[Hit]
    note: str = ""


def load_rules(path: Path | None) -> tuple[list[Rule], dict]:
    if path is None:
        path = Path(__file__).with_name("default_rules.json")
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    fields = Rule.__dataclass_fields__
    rules = [Rule(**{k: v for k, v in r.items() if k in fields}) for r in data.get("rules", [])]
    return [r for r in rules if r.enabled], data.get("feature_regex", {})


@lru_cache(maxsize=4)
def _system_includes(compiler: str = "g++", std: str = "c++11") -> tuple[str, ...]:
    lang = "c++" if compiler.endswith("++") else "c"
    try:
        err = subprocess.run([compiler, f"-std={std}", "-E", "-x", lang, "-", "-v"], input="",
                             capture_output=True, text=True, timeout=20).stderr
        m = re.search(r"#include <\.\.\.> search starts here:\n(.*?)End of search list", err, re.S)
        return tuple(m.group(1).split()) if m else ()
    except Exception:
        return ()


def _parse(files: list[Path], lang: str):
    """Parse each file with libclang; returns list of (tu, path)."""
    if lang == "cpp":
        args = ["-x", "c++", "-std=c++11"] + [f"-isystem{d}" for d in _system_includes("g++", "c++11")]
    else:
        args = ["-x", "c", "-std=c11"] + [f"-isystem{d}" for d in _system_includes("gcc", "c11")]
    idx = ci.Index.create()
    out = []
    for f in files:
        inc = [f"-I{f.parent}"]
        tu = idx.parse(str(f), args=args + inc)
        out.append((tu, f))
    return out


def _line_text(path: Path, line: int) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()[line - 1].strip()[:160]
    except Exception:
        return ""


def _ast_hits(rule: Rule, tus, own_files: set[str]) -> list[Hit]:
    hits: list[Hit] = []
    seen = set()

    def own(c) -> bool:
        f = c.location.file
        return f is not None and str(Path(f.name).resolve()) in own_files

    if rule.kind == "RECURSION":
        for tu, _ in tus:
            for fn in tu.cursor.walk_preorder():
                if fn.kind in (ci.CursorKind.FUNCTION_DECL, ci.CursorKind.CXX_METHOD,
                               ci.CursorKind.FUNCTION_TEMPLATE) and fn.is_definition() and own(fn):
                    usr = fn.get_usr()
                    for c in fn.walk_preorder():
                        if c.kind == ci.CursorKind.CALL_EXPR and c.referenced is not None \
                                and c.referenced.get_usr() == usr:
                            key = (c.location.file.name, c.location.line)
                            if key not in seen:
                                seen.add(key)
                                hits.append(Hit(c.location.line, f"{fn.spelling}() 呼叫自己"))
                            break
        return hits

    try:
        kind = getattr(ci.CursorKind, rule.kind)
    except AttributeError:
        raise ValueError(f"規則 {rule.id}: 未知的 AST kind {rule.kind}")
    sp_re = re.compile(rule.spelling_regex) if rule.spelling_regex else None
    for tu, path in tus:
        for c in tu.cursor.walk_preorder():
            if c.kind != kind or not own(c):
                continue
            if rule.spelling is not None and c.spelling != rule.spelling:
                continue
            if sp_re and not sp_re.search(c.spelling or ""):
                continue
            if rule.operator is not None:
                toks = [t.spelling for t in c.get_tokens()]
                if not toks or (toks[0] != rule.operator and toks[-1] != rule.operator):
                    continue
            key = (c.location.file.name, c.location.line, c.location.column)
            if key in seen:
                continue
            seen.add(key)
            hits.append(Hit(f"{c.location.line}:{c.location.column}",
                            _line_text(Path(c.location.file.name), c.location.line)))
    return hits


def check_static(sub_name: str, lang: str, sources: list[Path], headers: list[Path],
                 rules: list[Rule]) -> list[RuleResult]:
    results: list[RuleResult] = []
    tus = None
    parse_note = ""
    files = list(headers) + list(sources)
    own = {str(p.resolve()) for p in files}
    for rule in rules:
        if rule.type == "syscall":
            continue
        if lang not in rule.langs:
            results.append(RuleResult(sub_name, rule, "不適用", 0, [], f"規則不適用於 {lang}"))
            continue
        if rule.type == "ast":
            if not HAVE_CLANG:
                results.append(RuleResult(sub_name, rule, "無法分析", 0, [], "未安裝 libclang"))
                continue
            if tus is None:
                tus = _parse(list(sources), lang)
                errs = [str(d) for tu, _ in tus for d in tu.diagnostics if d.severity >= 3]
                parse_note = ("AST 解析錯誤: " + "; ".join(errs[:2])) if errs else ""
            hits = _ast_hits(rule, tus, own)
        elif rule.type == "regex":
            hits = []
            pat = re.compile(rule.pattern, re.M)
            for p in files:
                src = p.read_text(encoding="utf-8", errors="replace")
                text = src if rule.on == "raw" else clean_source(src, lang)[0]
                raw_lines = src.splitlines()
                for m in pat.finditer(text):
                    ln = text.count("\n", 0, m.start()) + 1
                    hits.append(Hit(ln, raw_lines[ln - 1].strip()[:160] if ln <= len(raw_lines) else m.group(0)))
        else:
            raise ValueError(f"規則 {rule.id}: 未知的 type {rule.type}")
        results.append(_judge(sub_name, rule, hits, parse_note if rule.type == "ast" else ""))
    return results


def check_syscalls(sub_name: str, lang: str, traces: dict[str, list], rules: list[Rule],
                   abstract) -> list[RuleResult]:
    """traces: test name -> list[Event] (already parsed)."""
    results = []
    for rule in rules:
        if rule.type != "syscall":
            continue
        tre = re.compile(rule.token_regex) if rule.token_regex else None
        are = re.compile(rule.args_regex) if rule.args_regex else None
        hits = []
        for test, events in traces.items():
            for ev in events:
                tok = abstract(ev)
                if tre and not tre.search(tok):
                    continue
                if are and not are.search(ev.args):
                    continue
                hits.append(Hit(f"測資 {test}", f"{ev.name}({ev.args[:120]}"))
        results.append(_judge(sub_name, rule, hits, ""))
    return results


def _judge(sub, rule, hits, note) -> RuleResult:
    if rule.action == "forbid":
        status = "違規" if hits else "通過"
    else:
        status = "違規" if len(hits) < rule.min else "通過"
        if status == "違規":
            note = (note + "; " if note else "") + f"需要至少 {rule.min} 處，只找到 {len(hits)} 處"
    return RuleResult(sub, rule, status, len(hits), hits, note)
