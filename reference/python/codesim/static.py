"""Static similarity: regex cleaning + regex tokenizer, token n-grams, winnowing (MOSS),
Greedy String Tiling (JPlag), regex feature vectors and shared rare literals/comments."""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from difflib import SequenceMatcher

# ---------------------------------------------------------------- regex cleaning
C_LEX = re.compile(
    r'(?P<str>"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\')'
    r'|(?P<com>//[^\n]*|/\*[\s\S]*?\*/)')
PY_LEX = re.compile(
    r'(?P<str>(?:[rRbBuUfF]{0,2})(?:\'\'\'[\s\S]*?\'\'\'|"""[\s\S]*?"""'
    r'|\'(?:\\.|[^\'\\\n])*\'|"(?:\\.|[^"\\\n])*"))'
    r'|(?P<com>#[^\n]*)')
PREPROC = re.compile(r"^[ \t]*#[^\n]*(?:\\\n[^\n]*)*", re.M)

TOKEN_RE = re.compile(
    r"0[xX][0-9a-fA-F]+[uUlL]*|\d+\.?\d*(?:[eE][+-]?\d+)?[uUlLfF]*|\.\d+(?:[eE][+-]?\d+)?[fF]?"
    r"|[A-Za-z_]\w*"
    r"|<<=|>>=|->\*|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||::|[+\-*/%&|^]=|\*\*|//"
    r"|\S")

C_KEYWORDS = set("""alignas alignof asm auto bool break case catch char char16_t char32_t class const
constexpr const_cast continue decltype default delete do double dynamic_cast else enum explicit
export extern false float for friend goto if inline int long mutable namespace new noexcept nullptr
operator private protected public register reinterpret_cast return short signed sizeof static
static_assert static_cast struct switch template this thread_local throw true try typedef typeid
typename union unsigned using virtual void volatile wchar_t while size_t""".split())
PY_KEYWORDS = set("""False None True and as assert async await break class continue def del elif else
except finally for from global if import in is lambda nonlocal not or pass raise return try while with
yield""".split())
# Library names are kept (renaming them is not an obfuscation students can do)
API_NAMES = set("""std cin cout cerr endl printf scanf puts gets getchar putchar fgets fputs malloc calloc
realloc free memset memcpy strlen strcpy strcmp qsort sort stable_sort swap max min abs fabs sqrt pow
vector string map set unordered_map unordered_set pair make_pair queue stack deque priority_queue
push_back pop_back emplace_back push pop front back top begin end size empty insert erase find count
clear resize reverse accumulate lower_bound upper_bound getline ios sync_with_stdio tie main
print input range len int float str list dict set tuple sorted sum map split join append extend sys
stdin readline enumerate zip open exit""".split())
TYPE_MAP = {"int": "INTT", "long": "INTT", "short": "INTT", "unsigned": "INTT", "signed": "INTT",
            "size_t": "INTT", "float": "FLT", "double": "FLT"}


@dataclass
class Tok:
    text: str
    norm: str
    line: int


@dataclass
class StaticProfile:
    name: str
    lang: str
    raw: str
    clean_lines: list[str]               # comments/strings removed, whitespace collapsed
    toks: list[Tok]
    literals: set[str] = field(default_factory=set)   # long string literals + comments
    features: Counter = field(default_factory=Counter)
    fingerprints: dict[int, int] = field(default_factory=dict)   # hash -> first token index

    @property
    def norm(self) -> list[str]:
        return [t.norm for t in self.toks]


def clean_source(src: str, lang: str) -> tuple[str, set[str]]:
    """Blank out comments (keeping newlines) and replace string literals with a placeholder.
    Returns cleaned code + the set of 'rare-able' literals/comments for evidence matching."""
    lex = PY_LEX if lang == "python" else C_LEX
    literals: set[str] = set()

    def repl(m: re.Match) -> str:
        s = m.group(0)
        body = re.sub(r"\s+", " ", s.strip("\"'/#* \t\r\n")).strip().lower()
        if len(body) >= 6:
            literals.add(("str:" if m.group("str") else "com:") + body)
        if m.group("str"):
            return '"S"'
        return "\n" * s.count("\n") or " "
    out = lex.sub(repl, src)
    if lang != "python":
        out = PREPROC.sub(lambda m: "\n" * m.group(0).count("\n"), out)
    return out, literals


def tokenize(clean: str, lang: str) -> list[Tok]:
    kw = PY_KEYWORDS if lang == "python" else C_KEYWORDS
    toks: list[Tok] = []
    line = 1
    pos = 0
    for m in TOKEN_RE.finditer(clean):
        line += clean.count("\n", pos, m.start())
        pos = m.start()
        t = m.group(0)
        if t[0].isdigit() or (t[0] == "." and len(t) > 1):
            n = "N"
        elif t == '"S"' or t.startswith('"'):
            n = "S"
        elif t[0].isalpha() or t[0] == "_":
            if t in TYPE_MAP and lang != "python":
                n = TYPE_MAP[t]
            elif t in kw or t in API_NAMES:
                n = t
            else:
                n = "ID"
        else:
            n = t
        toks.append(Tok(t, n, line))
    # '"S"' is lexed as '"', 'S', '"' by TOKEN_RE -> merge
    merged: list[Tok] = []
    i = 0
    while i < len(toks):
        if toks[i].text == '"' and i + 2 < len(toks) and toks[i + 1].text == "S" and toks[i + 2].text == '"':
            merged.append(Tok('"S"', "S", toks[i].line))
            i += 3
        else:
            merged.append(toks[i])
            i += 1
    return merged


# ---------------------------------------------------------------- regex feature rules
DEFAULT_FEATURES: dict[str, str] = {
    "for迴圈": r"\bfor\b",
    "while迴圈": r"\bwhile\b",
    "do-while": r"\bdo\b\s*\{",
    "if": r"\bif\b",
    "else": r"\belse\b",
    "switch/case": r"\bcase\b",
    "return": r"\breturn\b",
    "break/continue": r"\b(?:break|continue)\b",
    "函式定義": r"^\s*(?:[\w:<>,\*&]+\s+)+\**\w+\s*\([^;{}]*\)\s*(?:const\s*)?\{|^\s*def\s+\w+",
    "陣列下標": r"[\w\)\]]\s*\[",
    "指標運算": r"->|\*\s*\(\s*\w+\s*[+-]|\*\w+\s*\+\+|\+\+\s*\*?\w+\s*\)",
    "遞增遞減": r"\+\+|--",
    "複合指定": r"[+\-*/%&|^]=",
    "比較運算": r"==|!=|<=|>=",
    "邏輯運算": r"&&|\|\||\band\b|\bor\b|\bnot\b",
    "標準輸入": r"\bcin\b|\bscanf\b|\bgetline\b|\binput\s*\(|sys\.stdin|\bgetchar\b",
    "標準輸出": r"\bcout\b|\bprintf\b|\bputs\b|\bprint\s*\(|\bputchar\b",
    "endl": r"\bendl\b",
    "STL容器": r"\b(?:vector|map|set|unordered_map|unordered_set|queue|stack|deque|list|dict)\b",
    "排序": r"\b(?:sort|qsort|sorted|stable_sort)\b",
    "動態配置": r"\bnew\b|\bmalloc\b|\bcalloc\b",
    "struct/class": r"\b(?:struct|class)\b",
    "三元運算": r"\?[^:;]*:",
}


def regex_features(clean: str, rules: dict[str, str]) -> Counter:
    c = Counter()
    for name, pat in rules.items():
        c[name] = len(re.findall(pat, clean, re.M))
    return c


# ---------------------------------------------------------------- fingerprints
def _h(items) -> int:
    return int.from_bytes(hashlib.blake2b("\x1f".join(items).encode(), digest_size=8).digest(), "big")


def winnow(norm: list[str], k: int = 5, w: int = 4) -> dict[int, int]:
    """Schleimer–Wilkerson–Aiken winnowing; returns hash -> position of first occurrence."""
    if len(norm) < k:
        return {_h(norm): 0} if norm else {}
    hashes = [_h(norm[i:i + k]) for i in range(len(norm) - k + 1)]
    fp: dict[int, int] = {}
    if len(hashes) <= w:
        j = min(range(len(hashes)), key=lambda x: (hashes[x], -x))
        return {hashes[j]: j}
    last = -1
    for s in range(len(hashes) - w + 1):
        win = range(s, s + w)
        j = min(win, key=lambda x: (hashes[x], -x))     # rightmost minimum
        if j != last:
            fp.setdefault(hashes[j], j)
            last = j
    return fp


def kgrams(norm: list[str], n: int) -> set[tuple]:
    return {tuple(norm[i:i + n]) for i in range(len(norm) - n + 1)} if len(norm) >= n else ({tuple(norm)} if norm else set())


def gst(a: list[str], b: list[str], min_len: int = 8):
    """Greedy String Tiling with a hash index on min_len-grams (RKR-GST style).
    Returns (similarity, tiles[(ia, ib, length)])."""
    if not a or not b:
        return 0.0, []
    ma, mb = [False] * len(a), [False] * len(b)
    tiles = []
    index: dict[tuple, list[int]] = {}
    for j in range(len(b) - min_len + 1):
        index.setdefault(tuple(b[j:j + min_len]), []).append(j)
    while True:
        best = min_len - 1
        matches = []
        for i in range(len(a) - min_len + 1):
            if ma[i]:
                continue
            for j in index.get(tuple(a[i:i + min_len]), ()):
                if mb[j]:
                    continue
                k = 0
                while (i + k < len(a) and j + k < len(b) and a[i + k] == b[j + k]
                       and not ma[i + k] and not mb[j + k]):
                    k += 1
                if k > best:
                    best, matches = k, [(i, j, k)]
                elif k == best and k >= min_len:
                    matches.append((i, j, k))
        if best < min_len or not matches:
            break
        for i, j, k in matches:
            if any(ma[i:i + k]) or any(mb[j:j + k]):
                continue
            for x in range(k):
                ma[i + x] = mb[j + x] = True
            tiles.append((i, j, k))
    covered = sum(t[2] for t in tiles)
    return 2 * covered / (len(a) + len(b)), sorted(tiles, key=lambda t: -t[2])


# ---------------------------------------------------------------- profile & pair
def build_profile(name: str, lang: str, src: str, feature_rules: dict[str, str]) -> StaticProfile:
    clean, lits = clean_source(src, lang)
    lines = [re.sub(r"\s+", " ", ln).strip() for ln in clean.splitlines()]
    lines = [ln for ln in lines if ln]
    toks = tokenize(clean, lang)
    p = StaticProfile(name, lang, src, lines, toks, lits, regex_features(clean, feature_rules))
    p.fingerprints = winnow(p.norm)
    return p


def cohort_idf(profiles: list[StaticProfile]) -> dict[int, float]:
    df = Counter()
    for p in profiles:
        df.update(set(p.fingerprints))
    n = len(profiles)
    return {h: math.log(1 + n / c) for h, c in df.items()}


def static_similarity(a: StaticProfile, b: StaticProfile, idf: dict[int, float],
                      ngram_n: int = 5, gst_min: int = 8) -> dict:
    text = SequenceMatcher(None, a.clean_lines, b.clean_lines, autojunk=False).ratio()
    tok = _jac(kgrams(a.norm, ngram_n), kgrams(b.norm, ngram_n))
    fa, fb = set(a.fingerprints), set(b.fingerprints)
    inter, union = fa & fb, fa | fb
    w_union = sum(idf.get(h, 1.0) for h in union)
    win = sum(idf.get(h, 1.0) for h in inter) / w_union if w_union else 0.0
    contain = max(len(inter) / len(fa) if fa else 0.0, len(inter) / len(fb) if fb else 0.0)
    g, tiles = gst(a.norm, b.norm, gst_min)
    feat = _cos(a.features, b.features)
    return {"text": text, "token_ngram": tok, "winnow": win, "winnow_contain": contain,
            "gst": g, "feature": feat, "tiles": tiles}


def tile_regions(a: StaticProfile, b: StaticProfile, tiles, top: int = 5):
    out = []
    for ia, ib, k in tiles[:top]:
        la = (a.toks[ia].line, a.toks[ia + k - 1].line)
        lb = (b.toks[ib].line, b.toks[ib + k - 1].line)
        out.append((la, lb, k))
    return out


def _jac(x: set, y: set) -> float:
    if not x and not y:
        return 1.0
    return len(x & y) / len(x | y)


def _cos(x: Counter, y: Counter) -> float:
    keys = set(x) | set(y)
    dot = sum(x[k] * y[k] for k in keys)
    nx = math.sqrt(sum(v * v for v in x.values()))
    ny = math.sqrt(sum(v * v for v in y.values()))
    return dot / (nx * ny) if nx and ny else 0.0
