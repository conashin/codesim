"""命令列入口：python3 -m codesim SUBMISSIONS --tests TESTS --out report.xlsx"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .engine import analyze
from .lang import cpu_count
from .report import write_report
from .sandbox import Limits


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="codesim",
        description="程式碼相似度檢查：沙箱 syscall 攔截 + callgrind 行為比對 + regex/token 靜態比對 + 作業規則檢查，輸出 Excel。")
    ap.add_argument("submissions", type=Path, help="提交資料夾：每個 .cpp/.c/.py 檔，或每個子資料夾為一份提交")
    ap.add_argument("--tests", type=Path, default=None, help="測資資料夾 (*.in，可選 *.out/*.ans)")
    ap.add_argument("--rules", type=Path, default=None, help="規則 JSON（預設 codesim/default_rules.json）")
    ap.add_argument("--out", type=Path, default=Path("similarity_report.xlsx"), help="輸出 Excel 路徑")
    ap.add_argument("--jobs", type=int, default=cpu_count(), help="平行執行數")
    ap.add_argument("--cpu", type=int, default=2, help="每次執行 CPU 秒數上限")
    ap.add_argument("--wall", type=float, default=6.0, help="每次執行牆鐘秒數上限")
    ap.add_argument("--mem", type=int, default=512, help="記憶體上限 (MB)")
    ap.add_argument("--mutate", type=int, default=3, help="取前 N 組測資產生變異測資（0 = 關閉）")
    ap.add_argument("--no-valgrind", action="store_true", help="不做 callgrind 剖析（較快）")
    ap.add_argument("--allow-threads", action="store_true", help="允許 clone/clone3（多執行緒作業才需要）")
    args = ap.parse_args(argv)

    if not args.submissions.is_dir():
        ap.error(f"找不到提交資料夾 {args.submissions}")
    limits = Limits(cpu_sec=args.cpu, wall_sec=args.wall, mem_mb=args.mem)
    a = analyze(args.submissions, args.tests, args.rules, limits, allow_threads=args.allow_threads,
                jobs=max(1, args.jobs), mutate=args.mutate, use_valgrind=not args.no_valgrind)
    write_report(a, args.out)
    print(f"報告已輸出：{args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
