#!/usr/bin/env python3
"""Zero-dependency ablation runner: Plain vs Static vs Adaptive vs Full-Evolve.

Computes median, IQR, and exact two-sided permutation p-value for small sample sizes
(falling back to normal-approx Mann-Whitney U when exact combinations exceed cap).
"""

from __future__ import annotations

import argparse
import itertools
import json
import math
import os
import statistics
import subprocess
from pathlib import Path


def iqr(vals: list[float]) -> float:
    if len(vals) < 2:
        return 0.0
    s = sorted(vals)
    mid = len(s) // 2
    lo = s[:mid]
    hi = s[mid + (len(s) % 2):]
    return float(statistics.median(hi) - statistics.median(lo))


def exact_or_mw_p(a: list[float], b: list[float]) -> float:
    n1, n2 = len(a), len(b)
    if n1 == 0 or n2 == 0:
        return 1.0
    n = n1 + n2
    if math.comb(n, n1) <= 20000:
        # Exact two-sided permutation test on difference of medians.
        combined = list(a) + list(b)
        obs = abs(statistics.median(a) - statistics.median(b))
        idxs = range(n)
        extreme = 0
        total = 0
        for pick in itertools.combinations(idxs, n1):
            pset = set(pick)
            ga = [combined[i] for i in idxs if i in pset]
            gb = [combined[i] for i in idxs if i not in pset]
            if abs(statistics.median(ga) - statistics.median(gb)) >= obs - 1e-12:
                extreme += 1
            total += 1
        return float(extreme / total) if total > 0 else 1.0

    # Large-sample normal-approx Mann-Whitney U with tie correction.
    combined = [(v, 0) for v in a] + [(v, 1) for v in b]
    combined.sort(key=lambda x: x[0])
    ranks = [0.0] * len(combined)
    i = 0
    tie_corr = 0.0
    while i < len(combined):
        j = i
        while j < len(combined) and combined[j][0] == combined[i][0]:
            j += 1
        avg_rank = 0.5 * ((i + 1) + j)
        for k in range(i, j):
            ranks[k] = avg_rank
        t = j - i
        if t > 1:
            tie_corr += t * t * t - t
        i = j
    r1 = sum(ranks[k] for k in range(len(combined)) if combined[k][1] == 0)
    u1 = r1 - n1 * (n1 + 1) / 2.0
    mu = n1 * n2 / 2.0
    var = (n1 * n2 / 12.0) * ((n + 1) - (tie_corr / (n * (n - 1)) if n > 1 else 0.0))
    if var <= 0.0:
        return 1.0
    z = (abs(u1 - mu) - 0.5) / math.sqrt(var)
    if z <= 0.0:
        return 1.0
    return float(math.erfc(z / math.sqrt(2.0)))


def run_one(mf_bin: str, binary: str, spec: str | None, out_dir: Path, time_sec: int, flt: str,
            mode: str, seed: int, waves: int) -> dict:
    env = os.environ.copy()
    argv = [mf_bin, "fuzz", binary, "--time", str(time_sec), "--out", str(out_dir), "--overwrite", "--json"]
    if flt:
        argv += ["--filter", flt]
    if spec:
        argv += ["--spec", spec]
    if mode == "plain":
        argv += ["--fuzzer-arg=-seed=" + str(seed)]
    elif mode == "static":
        env["MUTFORGE_SCHEDULER"] = "fixed"
        env["MUTFORGE_INPLACE"] = "0"
        argv += ["--fuzzer-arg=-seed=" + str(seed)]
    elif mode == "adaptive":
        env["MUTFORGE_SCHEDULER"] = "adaptive"
        env["MUTFORGE_INPLACE"] = "1"
        argv += ["--fuzzer-arg=-seed=" + str(seed)]
    elif mode == "evolve":
        env["MUTFORGE_SCHEDULER"] = "adaptive"
        env["MUTFORGE_INPLACE"] = "1"
        w_time = max(1, time_sec // waves)
        argv += ["--evolve", "--waves", str(waves), "--wave-time", str(w_time), "--fuzzer-arg=-seed=" + str(seed)]
    proc = subprocess.run(argv, capture_output=True, text=True, env=env, check=False)
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"mode={mode} seed={seed} failed: {proc.stderr}")
    return json.loads(proc.stdout)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mutforge-bin", required=True)
    ap.add_argument("--plain", required=True)
    ap.add_argument("--mutforge", required=True)
    ap.add_argument("--spec", required=True)
    ap.add_argument("--filter", default="")
    ap.add_argument("--time", type=int, default=30)
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--waves", type=int, default=3)
    ap.add_argument("--seed-base", type=int, default=2000)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    modes = ("plain", "static", "adaptive", "evolve")
    results: dict[str, list[dict]] = {m: [] for m in modes}

    for r in range(args.runs):
        seed = args.seed_base + r
        for m in modes:
            b = args.plain if m == "plain" else args.mutforge
            sp = None if m == "plain" else args.spec
            d = run_one(args.mutforge_bin, b, sp, args.out / f"{m}_r{r+1}", args.time, args.filter, m, seed, args.waves)
            results[m].append(d)

    summary = {"runs": args.runs, "time_sec": args.time, "spec": args.spec, "modes": {}}
    plain_br = [float(x["coverage"]["summary"]["branches_percent"]) for x in results["plain"]]
    for m in modes:
        br = [float(x["coverage"]["summary"]["branches_percent"]) for x in results[m]]
        ln = [float(x["coverage"]["summary"]["lines_percent"]) for x in results[m]]
        eps = [float(x["execs_per_sec"]) for x in results[m]]
        entry = {
            "median_branch_pct": float(statistics.median(br)),
            "iqr_branch_pct": iqr(br),
            "median_line_pct": float(statistics.median(ln)),
            "median_exec_per_sec": float(statistics.median(eps)),
            "raw_branch_pct": br,
        }
        if m != "plain":
            entry["delta_vs_plain_pp"] = float(statistics.median(br) - statistics.median(plain_br))
            entry["p_value_vs_plain"] = exact_or_mw_p(br, plain_br)
        summary["modes"][m] = entry

    (args.out / "ablation_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
