"""Pipeline: discover -> static profiles -> sandbox build/run/trace/profile -> rules -> pairwise similarity."""
from __future__ import annotations

import hashlib
import itertools
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from . import static as st
from . import trace as tr
from .binsim import asm_similarity, opcode_seq
from .lang import Submission, TestCase, discover, discover_tests, normalize_output
from .profile import parse_callgrind
from .rules import RuleResult, check_static, check_syscalls, load_rules
from .sandbox import Limits, Sandbox

# Default weights (mirrored in the Excel '設定' sheet, where they can be edited live)
STATIC_W = {"text": 0.10, "token_ngram": 0.15, "winnow": 0.20, "gst": 0.25, "feature": 0.10, "asm": 0.20}
DYN_W = {"sys_ngram": 0.15, "sys_hist": 0.10, "sys_seq": 0.15, "io_equiv": 0.10,
         "quirk": 0.20, "api": 0.15, "ir": 0.15}
OVERALL_W = {"static": 0.65, "dynamic": 0.35}
THRESH = {"high": 0.80, "mid": 0.60, "sw_high": 0.50, "sw_review": 0.30, "z": 2.0}


@dataclass
class RunRecord:
    sub: str
    test: str
    kind: str                     # 原始 | 變異
    status: str
    exit_code: int | None
    signal: str | None
    wall_ms: float
    raw_count: int
    core_count: int
    distinct: int
    stdout_sha: str
    top_tokens: str
    blocked: list = field(default_factory=list)       # Event
    file_writes: list = field(default_factory=list)
    stderr_tail: str = ""
    cut_mode: str = ""


@dataclass
class PairResult:
    a: str
    b: str
    lang_a: str
    lang_b: str
    s: dict
    d: dict
    rare_shared: list[str]
    regions: list
    notes: str = ""

    def static_score(self) -> float:
        avail = {k: w for k, w in STATIC_W.items() if self.s.get(k) is not None}
        return sum(self.s[k] * w for k, w in avail.items()) / sum(avail.values())

    def dyn_score(self) -> float | None:
        avail = {k: w for k, w in DYN_W.items() if self.d.get(k) is not None}
        if not avail:
            return None
        return sum(self.d[k] * w for k, w in avail.items()) / sum(avail.values())

    def verdict(self, static_z: float) -> str:
        """Python mirror of the Excel 判定 formula (used only for ordering / region export)."""
        ov, st_, sw = self.overall(), self.static_score(), self.d.get("shared_wrong", 0) or 0
        if ov >= THRESH["high"] or (st_ >= THRESH["sw_high"] and sw > 0):
            return "高度可疑"
        if ov >= THRESH["mid"] or static_z >= THRESH["z"] or (sw > 0 and st_ >= THRESH["sw_review"]):
            return "需人工複查"
        return "正常"

    def overall(self) -> float:
        ds = self.dyn_score()
        if ds is None:
            return self.static_score()
        return (self.static_score() * OVERALL_W["static"] + ds * OVERALL_W["dynamic"]) / sum(OVERALL_W.values())


@dataclass
class Analysis:
    subs: list[Submission]
    tests: list[TestCase]
    mutants: list[TestCase]
    profile_test: str | None
    profiles: dict[str, st.StaticProfile]
    behaviour: dict[str, tr.BehaviourProfile]
    builds: dict[str, tuple[bool, str]]
    runs: list[RunRecord]
    rule_results: list[RuleResult]
    rules: list
    pairs: list[PairResult]
    sandbox_info: object
    limits: Limits
    started: str
    elapsed: float
    feature_rules: dict
    opcodes: dict


# ---------------------------------------------------------------- generic input mutations
def make_mutants(tests: list[TestCase], max_base: int = 3) -> list[tuple[TestCase, bytes]]:
    """Problem-independent mutations of the given inputs. Copies tend to share the exact same
    quirks (crash / partial output / garbage) on malformed input; independent solutions rarely do."""
    out: list[tuple[TestCase, bytes]] = []
    seen: set[bytes] = set()
    base = [t for t in tests if t.input_path is not None][:max_base]
    if base:
        out.append((TestCase("空輸入", None, None), b""))
        seen.add(b"")
    for t in base:
        raw = t.input_path.read_bytes()
        toks = raw.split()
        if not toks:
            continue
        variants = {"截半": b" ".join(toks[: max(1, len(toks) // 2)]) + b"\n"}
        try:
            n0 = int(toks[0])
            variants["首數+3"] = b" ".join([str(n0 + 3).encode()] + toks[1:]) + b"\n"
            variants["首數=0"] = b" ".join([b"0"] + toks[1:]) + b"\n"
        except ValueError:
            pass

        def flip(x: bytes) -> bytes:
            if x.startswith(b"-") and x[1:].isdigit():
                return x[1:]
            return b"-" + x if x.isdigit() else x
        variants["正負反轉"] = b" ".join([toks[0]] + [flip(x) for x in toks[1:]]) + b"\n"
        variants["夾雜字元"] = b" ".join(toks[:1] + [b"x"] + toks[1:]) + b"\n"
        for label, data in variants.items():
            if data in seen or data == raw:
                continue
            seen.add(data)
            out.append((TestCase(f"{t.name}~{label}", None, None), data))
    return out


def analyze(sub_dir: Path, tests_dir: Path | None, rules_path: Path | None, limits: Limits,
            allow_threads: bool = False, jobs: int = 2, mutate: int = 3, use_valgrind: bool = True,
            log=print) -> Analysis:
    t0 = time.time()
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    subs = discover(sub_dir)
    if len(subs) < 2:
        raise SystemExit("至少需要 2 份提交才能比對")
    tests = discover_tests(tests_dir)
    mut_pairs = make_mutants(tests, mutate) if mutate > 0 else []
    rules, feat_override = load_rules(rules_path)
    feature_rules = dict(st.DEFAULT_FEATURES, **(feat_override or {}))
    log(f"[1/6] {len(subs)} 份提交、{len(tests)} 組測資 (+{len(mut_pairs)} 組變異)、{len(rules)} 條規則")

    # ---- static profiles
    profiles = {s.name: st.build_profile(s.name, s.lang, s.read_all(), feature_rules) for s in subs}

    # ---- sandbox
    sb = Sandbox(limits, allow_threads=allow_threads)
    log(f"[2/6] 沙箱: strace={sb.info.strace} namespace={bool(sb.info.netns)} "
        f"降權={sb.info.privdrop} 攔截 {len(sb.info.blocked)} 種 syscall")
    mut_dir = sb.root / "mutants"
    mut_dir.mkdir(mode=0o700)
    mutants: list[TestCase] = []
    for i, (m, data) in enumerate(mut_pairs):
        if data:
            m.input_path = mut_dir / f"m{i}.in"
            m.input_path.write_bytes(data)
        mutants.append(m)

    baselines: dict[str, list[str]] = {}
    for lang in sorted({s.lang for s in subs}):
        b = sb.build_baseline(lang)
        baselines[lang] = (tr.tokens_of(tr.parse_trace(sb.run(b, lang, None, f"baseline_{lang}").trace_path))
                           if b.ok else [])

    with ThreadPoolExecutor(max_workers=jobs) as ex:
        builds = dict(zip([s.name for s in subs], ex.map(sb.build, subs)))
    opcodes = {s.name: (opcode_seq(builds[s.name].build_dir / builds[s.name].exe_name)
                        if builds[s.name].ok and s.lang != "python" else None) for s in subs}
    log(f"[3/6] 編譯 (C++11): {sum(b.ok for b in builds.values())}/{len(subs)} 成功")

    all_cases = [(t, "原始") for t in tests] + [(m, "變異") for m in mutants]
    jobs_list = [(s, t, k) for s in subs if builds[s.name].ok for t, k in all_cases]

    def run_one(item):
        s, t, k = item
        res = sb.run(builds[s.name], s.lang, t.input_path, f"{s.name}_{t.name}")
        return s, t, k, res, tr.parse_trace(res.trace_path)

    with ThreadPoolExecutor(max_workers=jobs) as ex:
        outcomes = list(ex.map(run_one, jobs_list))

    behaviour = {s.name: tr.BehaviourProfile(ok=builds[s.name].ok) for s in subs}
    runs: list[RunRecord] = []
    events_by_sub: dict[str, dict[str, list]] = {}
    for s, t, kind, res, trace in outcomes:
        bp = behaviour[s.name]
        toks = tr.tokens_of(trace)
        core, cut_mode = tr.core_tokens(trace, baselines.get(s.lang, []))
        comp = tr.compress(core)
        bp.core[t.name], bp.comp[t.name] = core, comp
        bp.hist.update(core)
        bp.grams |= tr.ngrams(comp, 3)
        events_by_sub.setdefault(s.name, {})[t.name] = trace.events

        sig = res.term_signal
        crashed = res.timed_out or sig is not None or (res.exit_code or 0) != 0
        out_n = normalize_output(res.stdout)
        if res.timed_out or sig in ("SIGXCPU", "SIGKILL"):
            status = "TLE"
        elif crashed:
            status = "RE"
        elif t.expected is None:
            status = "OK"
        else:
            status = "AC" if out_n == normalize_output(t.expected) else "WA"
        sha = hashlib.sha1(out_n).hexdigest()[:10]
        if kind == "原始":
            bp.outputs[t.name] = None if crashed else out_n
            bp.correct[t.name] = None if t.expected is None else (status == "AC")
        else:
            bp.mut_class[t.name] = (status, sig or "", sha)     # crash class + (partial) output
        top = ", ".join(f"{k}×{v}" for k, v in Counter(core).most_common(5))
        runs.append(RunRecord(s.name, t.name, kind, status, res.exit_code, sig, round(res.wall_ms, 1),
                              len(toks), len(core), len(set(core)), sha, top,
                              trace.violations, trace.file_writes, res.stderr_tail, cut_mode))
    order = {t.name: i for i, (t, _) in enumerate(all_cases)}
    runs.sort(key=lambda r: (r.sub, order.get(r.test, 0)))
    log(f"[4/6] 沙箱執行 {len(runs)} 次，攔截 {sum(len(r.blocked) for r in runs)} 次危險 syscall")

    # ---- callgrind profile on the largest original test
    prof_test = None
    if use_valgrind:
        cands = [t for t in tests if t.input_path is not None]
        prof = max(cands, key=lambda t: t.input_path.stat().st_size) if cands else tests[0]
        prof_test = prof.name

        def prof_one(s):
            cg_path, _ = sb.profile(builds[s.name], s.lang, prof.input_path, s.name)
            return s, (parse_callgrind(cg_path) if cg_path else None)

        with ThreadPoolExecutor(max_workers=jobs) as ex:
            for s, cg in ex.map(prof_one, [s for s in subs if builds[s.name].ok]):
                behaviour[s.name].cg = cg
        n_ok = sum(1 for b in behaviour.values() if b.cg is not None and b.cg.ok)
        log(f"[5/6] callgrind 剖析 (測資 {prof_test}): {n_ok} 份取得函式庫呼叫與指令數")

    # ---- rules
    rule_results: list[RuleResult] = []
    for s in subs:
        rule_results += check_static(s.name, s.lang, s.sources, s.headers, rules)
        if builds[s.name].ok:
            rule_results += check_syscalls(s.name, s.lang, events_by_sub.get(s.name, {}), rules, tr.abstract)
        else:
            rule_results += [RuleResult(s.name, r, "無法分析", 0, [], "編譯失敗，無執行紀錄")
                             for r in rules if r.type == "syscall"]

    # ---- pairwise
    idf = st.cohort_idf(list(profiles.values()))
    lit_df = Counter()
    for p in profiles.values():
        lit_df.update(p.literals)
    test_names = [t.name for t in tests]
    mut_names = [m.name for m in mutants]
    pairs: list[PairResult] = []
    for a, b in itertools.combinations(subs, 2):
        pa, pb = profiles[a.name], profiles[b.name]
        s = st.static_similarity(pa, pb, idf)
        s["asm"] = asm_similarity(opcodes[a.name], opcodes[b.name])
        d = tr.dynamic_similarity(behaviour[a.name], behaviour[b.name], test_names, mut_names)
        rare = sorted(x for x in (pa.literals & pb.literals) if lit_df[x] == 2)
        notes = []
        if a.lang != b.lang:
            notes.append(f"跨語言 ({a.lang}/{b.lang})：靜態分數僅供參考")
        if not d:
            notes.append("至少一方編譯失敗，無行為分數")
        pairs.append(PairResult(a.name, b.name, a.lang, b.lang, s, d, rare,
                                st.tile_regions(pa, pb, s.pop("tiles")), "；".join(notes)))
    pairs.sort(key=lambda p: -p.overall())
    log(f"[6/6] 完成 {len(pairs)} 組配對比對")

    builds_out = {k: (v.ok, v.log) for k, v in builds.items()}
    info = sb.info
    sb.cleanup()
    return Analysis(subs, tests, mutants, prof_test, profiles, behaviour, builds_out, runs, rule_results,
                    rules, pairs, info, limits, started, time.time() - t0, feature_rules,
                    {k: (sum(len(f) for f in v) if v else None) for k, v in opcodes.items()})
