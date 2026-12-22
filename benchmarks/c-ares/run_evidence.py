#!/usr/bin/env python3
"""Run repeated paired c-ares v1.34.9 DNS benchmarks and write an auditable evidence bundle."""

from __future__ import annotations

import argparse
import hashlib
import json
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


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("build_dir", type=Path, help="MutForge build directory")
    parser.add_argument("output_dir", type=Path, help="Evidence output directory")
    parser.add_argument("--work-dir", type=Path, default=Path("/tmp/mutforge-cares-evidence-work"))
    parser.add_argument("--duration", type=int, default=60)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--seed-base", type=int, default=2000)
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()

    if args.runs < 1 or args.duration < 1:
        parser.error("--runs and --duration must be positive")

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
    build_env["MUTFORGE_CARES_WORK"] = str(work)
    build_env["MUTFORGE_BUILD_ONLY"] = "1"
    build = run_command(
        ["bash", str(repo / "benchmarks/c-ares/run_bench.sh"), str(build_dir), "0"],
        cwd=repo,
        env=build_env,
        timeout=300,
    )
    (output / "build.log").write_text(build.stdout + build.stderr, encoding="utf-8")
    if build.returncode != 0:
        print((build.stdout + build.stderr), file=sys.stderr)
        return build.returncode

    plain_bin = work / "cares_fuzzer_plain"
    mf_bin = work / "cares_fuzzer_mutforge"
    spec = repo / "benchmarks/c-ares/cares_dns.spec.json"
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
            "ares_dns_",
            "--time",
            str(args.duration),
            "--seed",
            str(seed),
            "--json",
            "--require-complete-coverage",
            "--out",
            str(run_dir),
        ]
        proc = run_command(argv, cwd=repo, timeout=per_run_timeout)
        (output / f"run-{index + 1:02d}.stderr.log").write_text(proc.stderr, encoding="utf-8")
        (output / f"run-{index + 1:02d}.command.json").write_text(
            json.dumps(
                {"duration_sec": args.duration, "seed": seed, "spec": "benchmarks/c-ares/cares_dns.spec.json"},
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
            "plain_branches_covered": plain["coverage"]["summary"]["branches_covered"],
            "plain_branches_total": plain["coverage"]["summary"]["branches_total"],
            "mutforge_branches_covered": mf["coverage"]["summary"]["branches_covered"],
            "mutforge_branches_total": mf["coverage"]["summary"]["branches_total"],
            "plain_line_percent": plain["coverage"]["summary"]["lines_percent"],
            "mutforge_line_percent": mf["coverage"]["summary"]["lines_percent"],
            "plain_execs_per_sec": plain["execs_per_sec"],
            "mutforge_execs_per_sec": mf["execs_per_sec"],
            "plain_total_runs": plain["total_runs"],
            "mutforge_total_runs": mf["total_runs"],
            "plain_unique_crashes": plain["unique_crashes"],
            "mutforge_unique_crashes": mf["unique_crashes"],
            "coverage_complete": plain["coverage_complete"] and mf["coverage_complete"],
        }
        rows.append(row)
        print(
            f"run {index + 1}/{args.runs} seed={seed}: "
            f"plain={row['plain_branch_percent']:.2f}% ({row['plain_branches_covered']}/{row['plain_branches_total']}) "
            f"mutforge={row['mutforge_branch_percent']:.2f}% ({row['mutforge_branches_covered']}/{row['mutforge_branches_total']}) "
            f"exec/s={int(row['plain_execs_per_sec']):,} vs {int(row['mutforge_execs_per_sec']):,}"
        )

    plain_br_med = median([float(r["plain_branch_percent"]) for r in rows])
    mf_br_med = median([float(r["mutforge_branch_percent"]) for r in rows])
    plain_ln_med = median([float(r["plain_line_percent"]) for r in rows])
    mf_ln_med = median([float(r["mutforge_line_percent"]) for r in rows])
    plain_execs_med = median([float(r["plain_execs_per_sec"]) for r in rows])
    mf_execs_med = median([float(r["mutforge_execs_per_sec"]) for r in rows])
    br_delta = mf_br_med - plain_br_med
    ln_delta = mf_ln_med - plain_ln_med
    wins = sum(float(r["mutforge_branch_percent"]) > float(r["plain_branch_percent"]) for r in rows)
    all_complete = all(bool(r["coverage_complete"]) for r in rows)

    summary = {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "target": {"name": "c-ares/c-ares", "tag": "v1.34.9", "commit": "bc91829cce983a35ec01f5dbc05465858a3df469"},
        "filter": "ares_dns_",
        "duration_sec_per_engine": args.duration,
        "runs_requested": args.runs,
        "seeds": [args.seed_base + i for i in range(args.runs)],
        "all_coverage_complete": all_complete,
        "medians": {
            "plain_branch_percent": plain_br_med,
            "mutforge_branch_percent": mf_br_med,
            "branch_delta_pp": br_delta,
            "plain_line_percent": plain_ln_med,
            "mutforge_line_percent": mf_ln_med,
            "line_delta_pp": ln_delta,
            "mutforge_wins": wins,
            "plain_execs_per_sec": plain_execs_med,
            "mutforge_execs_per_sec": mf_execs_med,
        },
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

    try:
        documented_output = str(output.relative_to(repo))
    except ValueError:
        documented_output = str(output)
    markdown = [
        "# c-ares v1.34.9 DNS evidence bundle",
        "",
        "| Run | Seed | Plain branches | MutForge branches | Delta pp | Plain lines | MutForge lines | Plain exec/s | MutForge exec/s | Plain crashes | MutForge crashes | Complete |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
    ]
    for r in rows:
        markdown.append(
            f"| {r['run']} | {r['seed']} | {r['plain_branch_percent']:.2f}% | "
            f"{r['mutforge_branch_percent']:.2f}% | "
            f"{float(r['mutforge_branch_percent']) - float(r['plain_branch_percent']):+.2f} | "
            f"{r['plain_line_percent']:.2f}% | {r['mutforge_line_percent']:.2f}% | "
            f"{int(r['plain_execs_per_sec']):,} | {int(r['mutforge_execs_per_sec']):,} | "
            f"{int(r['plain_unique_crashes'])} | {int(r['mutforge_unique_crashes'])} | "
            f"{'yes' if r['coverage_complete'] else 'no'} |"
        )
    markdown += [
        "",
        f"Median branch delta: **{br_delta:+.2f} pp** (plain {plain_br_med:.2f}% vs mutforge {mf_br_med:.2f}%); "
        f"median line delta: **{ln_delta:+.2f} pp** (plain {plain_ln_med:.2f}% vs mutforge {mf_ln_med:.2f}%); "
        f"MutForge wins: **{wins}/{args.runs}**.",
        "",
        "Reproduce from the repository root on Linux/WSL2:",
        "",
        "```bash",
        "setarch x86_64 -R python3 benchmarks/c-ares/run_evidence.py \\",
        f"  ./build {documented_output} \\",
        f"  --duration {args.duration} --runs {args.runs} --seed-base {args.seed_base} --overwrite",
        "```",
        "",
    ]
    (output / "README.md").write_text("\n".join(markdown), encoding="utf-8")
    print(
        f"all_complete={all_complete} median_branch_delta_pp={br_delta:+.2f} "
        f"median_line_delta_pp={ln_delta:+.2f} wins={wins}/{args.runs}"
    )
    return 0 if all_complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
