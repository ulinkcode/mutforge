#!/usr/bin/env python3
"""Run repeated paired libmodbus benchmarks and write an auditable evidence bundle."""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def run_command(
    argv: list[str], *, cwd: Path, env: dict[str, str] | None = None, timeout: int = 900
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, check=False, timeout=timeout)


def command_output(argv: list[str]) -> str:
    proc = run_command(argv, cwd=Path.cwd(), timeout=30)
    return (proc.stdout + proc.stderr).strip()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def median(values: list[float]) -> float:
    return float(statistics.median(values))


def exact_two_sided_permutation_p(a: list[float], b: list[float]) -> float:
    """Exact two-sided permutation test on difference of group medians."""
    n1, n2 = len(a), len(b)
    if n1 == 0 or n2 == 0:
        return 1.0
    n = n1 + n2
    if math.comb(n, n1) <= 20000:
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
    return 1.0


def proc_field(path: Path, prefix: str) -> str:
    if not path.exists():
        return ""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith(prefix):
            return line.split(":", 1)[1].strip() if ":" in line else line
    return ""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("build_dir", type=Path, help="MutForge build directory")
    parser.add_argument("output_dir", type=Path, help="Evidence output directory")
    parser.add_argument("--work-dir", type=Path, default=Path("/tmp/mutforge-libmodbus-evidence-work"))
    parser.add_argument("--duration", type=int, default=300)
    parser.add_argument("--runs", type=int, default=6)
    parser.add_argument("--seed-base", type=int, default=1000)
    parser.add_argument("--initial-seeds", type=int, default=1, help="Shared valid seed count passed to both engines")
    parser.add_argument("--shared-dict", dest="shared_dict", action="store_true", default=False)
    parser.add_argument("--max-dict-tokens", type=int, default=64)
    parser.add_argument(
        "--target-mutforge-execs-per-sec",
        type=float,
        default=0.0,
        help="Optional throughput floor (0 disables the floor gate)",
    )
    parser.add_argument("--allow-performance-miss", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()

    if args.runs < 1 or args.duration < 1 or args.initial_seeds < 0:
        parser.error("--runs and --duration must be positive and --initial-seeds non-negative")

    repo = Path(__file__).resolve().parents[2]
    build_dir = args.build_dir.resolve()
    output = args.output_dir.resolve()
    work = args.work_dir.resolve()
    mutforge = build_dir / "mutforge"

    if output.exists() and any(output.iterdir()):
        if not args.overwrite:
            raise SystemExit(f"output directory is not empty: {output} (pass --overwrite to replace it)")
        shutil.rmtree(output)
    output.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)

    build_env = os.environ.copy()
    build_env["MUTFORGE_MODBUS_WORK"] = str(work)
    build_env["MUTFORGE_BUILD_ONLY"] = "1"
    build = run_command(
        ["bash", str(repo / "benchmarks/libmodbus/run_bench.sh"), str(build_dir), "0"],
        cwd=repo,
        env=build_env,
        timeout=300,
    )
    (output / "build.log").write_text(build.stdout + build.stderr, encoding="utf-8")
    if build.returncode != 0:
        print((build.stdout + build.stderr), file=sys.stderr)
        return build.returncode

    plain_bin = work / "modbus_fuzzer_plain"
    mf_bin = work / "modbus_fuzzer_mutforge"
    spec = repo / "specs/network/modbus_rtu.spec.json"

    shared_corpus: Path | None = None
    if args.initial_seeds > 0:
        shared_corpus = work / f"shared_corpus_{args.initial_seeds}"
        if shared_corpus.exists():
            shutil.rmtree(shared_corpus)
        sproc = run_command(
            [str(mutforge), "spec", "seed", str(spec), "-o", str(shared_corpus), "--count", str(args.initial_seeds)],
            cwd=repo,
            timeout=60,
        )
        if sproc.returncode != 0:
            print(sproc.stderr + sproc.stdout, file=sys.stderr)
            return 1

    shared_dict: Path | None = None
    dict_token_count = 0
    if args.shared_dict:
        mb_srcs = sorted((work / "libmodbus" / "src").glob("modbus*.c"))
        if mb_srcs:
            shared_dict = work / f"shared_modbus_{args.max_dict_tokens}.dict"
            dproc = run_command(
                [
                    str(mutforge),
                    "dict",
                    *[str(p) for p in mb_srcs],
                    "--max-tokens",
                    str(args.max_dict_tokens),
                    "-o",
                    str(shared_dict),
                ],
                cwd=repo,
                timeout=60,
            )
            if dproc.returncode != 0:
                print(dproc.stderr + dproc.stdout, file=sys.stderr)
                return 1
            dict_token_count = sum(
                1 for ln in shared_dict.read_text(encoding="utf-8").splitlines() if ln and not ln.startswith("#")
            )
            shutil.copy2(shared_dict, output / "shared.dict")

    per_run_timeout = max(180, args.duration * 2 + 180)
    rows: list[dict[str, object]] = []
    for index in range(args.runs):
        seed = args.seed_base + index
        run_dir = work / f"benchmark-run-{index + 1:02d}"
        if run_dir.exists():
            shutil.rmtree(run_dir)
        argv = [
            str(mutforge),
            "bench",
            "--plain",
            str(plain_bin),
            "--mutforge",
            str(mf_bin),
            "--spec",
            str(spec),
            "--filter",
            "modbus.c",
            "--time",
            str(args.duration),
            "--seed",
            str(seed),
            "--json",
            "--require-complete-coverage",
            "--out",
            str(run_dir),
        ]
        if shared_corpus is not None:
            argv += ["--corpus", str(shared_corpus)]
        if shared_dict is not None:
            argv += ["--dict", str(shared_dict)]
        proc = run_command(argv, cwd=repo, timeout=per_run_timeout)
        (output / f"run-{index + 1:02d}.stderr.log").write_text(proc.stderr, encoding="utf-8")
        (output / f"run-{index + 1:02d}.command.json").write_text(
            json.dumps(
                {
                    "duration_sec": args.duration,
                    "seed": seed,
                    "initial_seeds": args.initial_seeds,
                    "shared_dict_tokens": dict_token_count,
                    "spec": "specs/network/modbus_rtu.spec.json",
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        if proc.returncode != 0:
            (output / f"run-{index + 1:02d}.failure.txt").write_text(proc.stderr + proc.stdout, encoding="utf-8")
            print(f"run {index + 1} failed; see {output}", file=sys.stderr)
            return 1
        report = json.loads(proc.stdout)
        (output / f"run-{index + 1:02d}.benchmark.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        plain = report["engines"]["plain_libfuzzer"]
        mf = report["engines"]["mutforge"]
        row = {
            "run": index + 1,
            "seed": seed,
            "plain_branch_percent": plain["coverage"]["summary"]["branches_percent"],
            "mutforge_branch_percent": mf["coverage"]["summary"]["branches_percent"],
            "plain_line_percent": plain["coverage"]["summary"]["lines_percent"],
            "mutforge_line_percent": mf["coverage"]["summary"]["lines_percent"],
            "plain_execs_per_sec": plain["execs_per_sec"],
            "mutforge_execs_per_sec": mf["execs_per_sec"],
            "plain_unique_crashes": plain["unique_crashes"],
            "mutforge_unique_crashes": mf["unique_crashes"],
            "coverage_complete": plain["coverage_complete"] and mf["coverage_complete"],
        }
        rows.append(row)
        print(
            f"run {index + 1}/{args.runs} seed={seed}: "
            f"plain={row['plain_branch_percent']:.2f}% mutforge={row['mutforge_branch_percent']:.2f}%"
        )

    plain_vals = [float(r["plain_branch_percent"]) for r in rows]
    mf_vals = [float(r["mutforge_branch_percent"]) for r in rows]
    plain_med = median(plain_vals)
    mf_med = median(mf_vals)
    paired_deltas = [m - p for p, m in zip(plain_vals, mf_vals)]
    paired_delta_med = median(paired_deltas)
    exact_p = exact_two_sided_permutation_p(plain_vals, mf_vals)
    plain_execs_med = median([float(r["plain_execs_per_sec"]) for r in rows])
    mf_execs_med = median([float(r["mutforge_execs_per_sec"]) for r in rows])
    delta = mf_med - plain_med
    wins = sum(m > p for p, m in zip(plain_vals, mf_vals))
    required_wins = (args.runs // 2) + 1
    all_complete = all(bool(r["coverage_complete"]) for r in rows)
    coverage_passed = all_complete and delta >= 5.0 and wins >= required_wins
    performance_passed = (
        True if args.target_mutforge_execs_per_sec <= 0.0 else mf_execs_med >= args.target_mutforge_execs_per_sec
    )
    overall_gate_passed = coverage_passed and performance_passed

    summary = {
        "schema_version": 2,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "target": {"name": "stephane/libmodbus", "tag": "v3.1.11", "commit": "5190e5e141780ae481f24be16d7b39a5f3ad8f8f"},
        "duration_sec_per_engine": args.duration,
        "runs_requested": args.runs,
        "initial_seeds": args.initial_seeds,
        "shared_dict_enabled": bool(shared_dict is not None),
        "shared_dict_tokens": dict_token_count,
        "seeds": [args.seed_base + i for i in range(args.runs)],
        "acceptance": {
            "required_branch_delta_pp": 5.0,
            "required_wins": required_wins,
            "all_coverage_complete": all_complete,
        },
        "medians": {
            "plain_branch_percent": plain_med,
            "mutforge_branch_percent": mf_med,
            "branch_delta_pp": delta,
            "paired_branch_delta_median_pp": paired_delta_med,
            "exact_permutation_p_value": exact_p,
            "mutforge_wins": wins,
            "plain_execs_per_sec": plain_execs_med,
            "mutforge_execs_per_sec": mf_execs_med,
            "mutforge_target_execs_per_sec": args.target_mutforge_execs_per_sec,
        },
        "coverage_threshold_passed": coverage_passed,
        "performance_threshold_passed": performance_passed,
        "overall_gate_passed": overall_gate_passed,
        "runs": rows,
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "clang": command_output(["clang", "--version"]),
            "llvm_cov": command_output(["llvm-cov", "--version"]),
            "repo_head": command_output(["git", "-C", str(repo), "rev-parse", "HEAD"]),
            "spec_sha256": sha256_file(spec),
        },
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    coverage_verdict = "PASS" if coverage_passed else "NOT MET"
    performance_verdict = "PASS" if performance_passed else "NOT MET"
    try:
        documented_output = str(output.relative_to(repo))
    except ValueError:
        documented_output = str(output)
    throughput_line = (
        f"Throughput: median **{mf_execs_med:,.0f} exec/s** (plain **{plain_execs_med:,.0f} exec/s**)"
        if args.target_mutforge_execs_per_sec <= 0.0
        else (
            f"Throughput verdict: **{performance_verdict}** "
            f"(median {mf_execs_med:,.0f} vs target {args.target_mutforge_execs_per_sec:,.0f} exec/s)"
        )
    )
    markdown = [
        "# libmodbus v3.1.11 evidence bundle",
        "",
        f"Coverage verdict: **{coverage_verdict}**",
        "",
        throughput_line,
        "",
        "| Run | Seed | Plain branches | MutForge branches | Delta pp | Plain exec/s | MutForge exec/s | Plain crashes | MutForge crashes | Complete |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
    ]
    for r in rows:
        markdown.append(
            f"| {r['run']} | {r['seed']} | {r['plain_branch_percent']:.2f}% | "
            f"{r['mutforge_branch_percent']:.2f}% | "
            f"{float(r['mutforge_branch_percent']) - float(r['plain_branch_percent']):+.2f} | "
            f"{int(r['plain_execs_per_sec']):,} | {int(r['mutforge_execs_per_sec']):,} | "
            f"{int(r['plain_unique_crashes'])} | {int(r['mutforge_unique_crashes'])} | "
            f"{'yes' if r['coverage_complete'] else 'no'} |"
        )
    markdown += [
        "",
        f"Setup: **{args.initial_seeds} shared valid seed(s)** + "
        f"**{'shared ' + str(dict_token_count) + '-token dict' if shared_dict else 'no dict'}**, "
        f"**{args.runs}x{args.duration}s**.",
        "",
        f"Median delta: **{delta:+.2f} pp** (paired median **{paired_delta_med:+.2f} pp**, "
        f"plain {plain_med:.2f}% vs mutforge {mf_med:.2f}%, exact permutation `p={exact_p:.4f}`); "
        f"MutForge wins: **{wins}/{args.runs}**.",
        "",
        "Reproduce from the repository root on Linux/WSL2:",
        "",
        "```bash",
        "setarch x86_64 -R python3 benchmarks/libmodbus/run_evidence.py \\",
        f"  ./build {documented_output} \\",
        f"  --duration {args.duration} --runs {args.runs} --seed-base {args.seed_base} "
        f"--initial-seeds {args.initial_seeds} --overwrite"
        + (" --shared-dict" if args.shared_dict else "")
        + (" --allow-performance-miss" if args.allow_performance_miss else ""),
        "```",
        "",
    ]
    (output / "README.md").write_text("\n".join(markdown), encoding="utf-8")
    print(
        f"coverage_passed={coverage_passed} performance_passed={performance_passed} "
        f"overall_gate_passed={overall_gate_passed} "
        f"median_delta_pp={delta:+.2f} paired_delta_med_pp={paired_delta_med:+.2f} exact_p={exact_p:.4f} "
        f"mutforge_execs_per_sec={mf_execs_med:.0f} plain_execs_per_sec={plain_execs_med:.0f}"
    )
    return 0 if overall_gate_passed or args.allow_performance_miss else 1


if __name__ == "__main__":
    raise SystemExit(main())
