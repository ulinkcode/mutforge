#!/ usr / bin / env python3
"""Run repeated paired libmodbus benchmarks and write an auditable evidence bundle."""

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


def run_command(argv: list[str], *, cwd: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, check=False, timeout=900)


def command_output(argv: list[str]) -> str:
    proc = run_command(argv, cwd=Path.cwd())
    return (proc.stdout + proc.stderr).strip()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def median(values: list[float]) -> float:
    return float(statistics.median(values))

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
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--seed-base", type=int, default=1000)
    parser.add_argument("--target-mutforge-execs-per-sec", type=float, default=120000.0)
    parser.add_argument("--allow-performance-miss", action="store_true")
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
    build_env["MUTFORGE_MODBUS_WORK"] = str(work)
    build_env["MUTFORGE_BUILD_ONLY"] = "1"
    build = run_command([str(repo / "benchmarks/libmodbus/run_bench.sh"), str(build_dir), "0"], cwd=repo, env=build_env)
    (output / "build.log").write_text(build.stdout + build.stderr, encoding="utf-8")
    if build.returncode != 0:
        print((build.stdout + build.stderr), file=sys.stderr)
        return build.returncode

    plain_bin = work / "modbus_fuzzer_plain"
    mf_bin = work / "modbus_fuzzer_mutforge"
    spec = repo / "examples/modbus_rtu.spec.json"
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
        proc = run_command(argv, cwd=repo)
        (output / f"run-{index + 1:02d}.stderr.log").write_text(proc.stderr, encoding="utf-8")
        (output / f"run-{index + 1:02d}.command.json").write_text(
            json.dumps({"argv": argv, "cwd": str(repo), "seed": seed}, indent=2) + "\n",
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

    plain_med = median([float(r["plain_branch_percent"]) for r in rows])
    mf_med = median([float(r["mutforge_branch_percent"]) for r in rows])
    plain_execs_med = median([float(r["plain_execs_per_sec"]) for r in rows])
    mf_execs_med = median([float(r["mutforge_execs_per_sec"]) for r in rows])
    delta = mf_med - plain_med
    wins = sum(float(r["mutforge_branch_percent"]) > float(r["plain_branch_percent"]) for r in rows)
    all_complete = all(bool(r["coverage_complete"]) for r in rows)
    coverage_passed = all_complete and delta >= 5.0 and wins >= 2 and args.runs == 3
    performance_passed = mf_execs_med >= args.target_mutforge_execs_per_sec
    overall_gate_passed = coverage_passed and performance_passed

    env_lines = Path("/etc/os-release").read_text(encoding="utf-8", errors="replace") if Path("/etc/os-release").exists() else ""
    summary = {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "target": {"name": "stephane/libmodbus", "tag": "v3.1.11", "commit": "5190e5e141780ae481f24be16d7b39a5f3ad8f8f"},
        "duration_sec_per_engine": args.duration,
        "runs_requested": args.runs,
        "seeds": [args.seed_base + i for i in range(args.runs)],
        "acceptance": {"required_branch_delta_pp": 5.0, "required_wins": 2, "all_coverage_complete": all_complete},
        "medians": {
            "plain_branch_percent": plain_med,
            "mutforge_branch_percent": mf_med,
            "branch_delta_pp": delta,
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
            "processor": platform.processor(),
            "cpu_model": proc_field(Path("/proc/cpuinfo"), "model name"),
            "memory_total": proc_field(Path("/proc/meminfo"), "MemTotal"),
            "cpu_count": os.cpu_count(),
            "os_release": env_lines.strip(),
            "clang": command_output(["clang", "--version"]),
            "llvm_cov": command_output(["llvm-cov", "--version"]),
            "llvm_package_version": command_output(["dpkg-query", "-W", "-f=${Version}", "llvm"]),
            "llvm_profdata_help_first_line": " | ".join(command_output(["llvm-profdata", "--help"]).splitlines()[:1]),
            "repo_head": command_output(["git", "-C", str(repo), "rev-parse", "HEAD"]),
            "repo_status_tracked": command_output(
                ["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=no"]
            ),
            "spec_sha256": sha256_file(spec),
            "plain_binary_sha256": sha256_file(plain_bin),
            "mutforge_binary_sha256": sha256_file(mf_bin),
        },
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    coverage_verdict = "PASS" if coverage_passed else "NOT MET"
    performance_verdict = "PASS" if performance_passed else "NOT MET"
    verdict_note = (
        f"Coverage acceptance: **{coverage_verdict}**. "
        f"Throughput target {args.target_mutforge_execs_per_sec:,.0f} exec/s: **{performance_verdict}**."
    )
    try:
        documented_output = str(output.relative_to(repo))
    except ValueError:
        documented_output = str(output)
    markdown = [
        "# libmodbus v3.1.11 evidence bundle",
        "",
        f"Coverage verdict: **{coverage_verdict}**",
        "",
        f"Throughput verdict: **{performance_verdict}** "
        f"(median {mf_execs_med:,.0f} vs target {args.target_mutforge_execs_per_sec:,.0f} exec/s)",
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
        f"Median delta: **{delta:+.2f} percentage points**; MutForge wins: **{wins}/{args.runs}**.",
        "",
        f"{verdict_note} MutForge executes fewer inputs per second by design; throughput is part of the overall release gate.",
        "",
        "From the repository root, regenerate this bundle on Linux/WSL2 with:",
        "",
        "```bash",
        "setarch x86_64 -R python3 benchmarks/libmodbus/run_evidence.py \\",
        f"  ./build {documented_output} \\",
        "  --duration 300 --runs 3 --seed-base 1000 --overwrite"
        + (" --allow-performance-miss" if args.allow_performance_miss else ""),
        "```",
        "",
        "The machine-specific commands, working directories, and seeds used for these runs are recorded in",
        "`run-XX.command.json`; compiler and host details are in `summary.json` and `build.log`.",
        "",
    ]
    (output / "README.md").write_text("\n".join(markdown), encoding="utf-8")
    print(
        f"coverage_passed={coverage_passed} performance_passed={performance_passed} "
        f"overall_gate_passed={overall_gate_passed} "
        f"median_delta_pp={delta:+.2f} mutforge_execs_per_sec={mf_execs_med:.0f}"
    )
    return 0 if overall_gate_passed or args.allow_performance_miss else 1


if __name__ == "__main__":
    raise SystemExit(main())
