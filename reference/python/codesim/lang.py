"""Language detection and submission discovery."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

EXT_LANG = {
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".c++": "cpp",
    ".c": "c",
    ".py": "python",
}
HEADER_EXT = {".h", ".hpp", ".hh", ".hxx"}


@dataclass
class Submission:
    name: str                 # student / submission id
    lang: str                 # cpp | c | python
    sources: list[Path]       # compilable sources (headers excluded)
    headers: list[Path] = field(default_factory=list)

    def read_all(self) -> str:
        """Concatenate all source text (headers first) for static analysis."""
        parts = []
        for p in self.headers + self.sources:
            parts.append(p.read_text(encoding="utf-8", errors="replace"))
        return "\n".join(parts)

    @property
    def main_file(self) -> Path:
        return self.sources[0]


def discover(root: Path) -> list[Submission]:
    """A submission is either a single source file, or a sub-directory of sources."""
    subs: list[Submission] = []
    for entry in sorted(root.iterdir()):
        if entry.name.startswith("."):
            continue
        if entry.is_file() and entry.suffix.lower() in EXT_LANG:
            subs.append(Submission(entry.stem, EXT_LANG[entry.suffix.lower()], [entry]))
        elif entry.is_dir():
            srcs, hdrs = [], []
            for p in sorted(entry.rglob("*")):
                if p.is_file() and p.suffix.lower() in EXT_LANG:
                    srcs.append(p)
                elif p.is_file() and p.suffix.lower() in HEADER_EXT:
                    hdrs.append(p)
            if not srcs:
                continue
            langs = {EXT_LANG[p.suffix.lower()] for p in srcs}
            lang = "cpp" if "cpp" in langs else sorted(langs)[0]
            subs.append(Submission(entry.name, lang, srcs, hdrs))
    names = [s.name for s in subs]
    dup = {n for n in names if names.count(n) > 1}
    if dup:
        raise SystemExit(f"重複的提交名稱: {sorted(dup)}")
    return subs


@dataclass
class TestCase:
    name: str
    input_path: Path | None
    expected: bytes | None


def discover_tests(root: Path | None) -> list[TestCase]:
    if root is None:
        return [TestCase("empty", None, None)]
    tests = []
    for p in sorted(root.glob("*.in")):
        exp = p.with_suffix(".out")
        if not exp.exists():
            exp = p.with_suffix(".ans")
        tests.append(TestCase(p.stem, p, exp.read_bytes() if exp.exists() else None))
    if not tests:
        raise SystemExit(f"{root} 內找不到任何 *.in 測資")
    return tests


def normalize_output(b: bytes) -> bytes:
    """OJ-style comparison: ignore trailing spaces per line and trailing blank lines."""
    lines = b.replace(b"\r\n", b"\n").split(b"\n")
    lines = [ln.rstrip() for ln in lines]
    while lines and lines[-1] == b"":
        lines.pop()
    return b"\n".join(lines)


def cpu_count() -> int:
    return max(1, os.cpu_count() or 1)
