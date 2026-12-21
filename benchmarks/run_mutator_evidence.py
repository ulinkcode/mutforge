#!/ usr / bin / env python3
"""Run reproducible baseline/optimized mutator microbenchmarks and write raw evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def command_output(argv: list[str]) -> str:
    proc = subprocess.run(argv, capture_output=True, text=True, check=False)
    return (proc.stdout + proc.stderr).strip()


def proc_field(path: Path, prefix: str) -> str:
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith(prefix):
            return line.split(":", 1)[1].strip() if ":" in line else line
    return ""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("baseline_bin", type=Path)
    parser.add_argument("optimized_bin", type=Path)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--iterations", type=int, default=1_000_000)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()

    output = args.output_dir.resolve()
    if output.exists() and any(output.iterdir()):
        if not args.overwrite:
            raise SystemExit(f"output directory is not empty: {output}")
        for child in output.iterdir():
            if child.is_file():
                child.unlink()
    output.mkdir(parents=True, exist_ok=True)

    binaries = {"baseline": args.baseline_bin.resolve(), "optimized": args.optimized_bin.resolve()}
    raw: dict[str, list[dict[str, object]]] = {"baseline": [], "optimized": []}
    for round_index in range(args.rounds):
        order = ("baseline", "optimized") if round_index % 2 == 0 else ("optimized", "baseline")
        for label in order:
            binary = binaries[label]
            argv = [str(binary), "--case", "all", "--iterations", str(args.iterations)]
            proc = subprocess.run(argv, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise SystemExit(f"{label} round {round_index + 1} failed: {proc.stderr}")
            data = json.loads(proc.stdout)
            raw[label].append(data)
            (output / f"{label}-round-{round_index + 1:02d}.json").write_text(
                json.dumps(data, indent=2) + "\n", encoding="utf-8"
            )

    cases: dict[str, object] = {}
    performance_passed = True
    for name in ("modbus_rtu", "png", "demo_proto"):
        def values(label: str, field: str) -> list[object]:
            return [next(c[field] for c in r["cases"] if c["name"] == name) for r in raw[label]]

        base_ns = float(statistics.median(values("baseline", "ns_per_op")))
        opt_ns = float(statistics.median(values("optimized", "ns_per_op")))
        base_hash = values("baseline", "trajectory_fnv1a")[0]
        opt_hash = values("optimized", "trajectory_fnv1a")[0]
        base_size = values("baseline", "final_size")[0]
        opt_size = values("optimized", "final_size")[0]
        equivalent = all(v == base_hash for v in values("optimized", "trajectory_fnv1a")) and base_hash == opt_hash
        equivalent = equivalent and all(v == base_size for v in values("optimized", "final_size")) and base_size == opt_size
        speedup = base_ns / opt_ns
        performance_passed = performance_passed and speedup >= 2.0 and equivalent
        cases[name] = {
            "baseline_ns_per_op": base_ns,
            "optimized_ns_per_op": opt_ns,
            "speedup": speedup,
            "ns_reduction_percent": (1.0 - opt_ns / base_ns) * 100.0,
            "semantic_trajectory_equal": equivalent,
            "final_size": base_size,
            "trajectory_fnv1a": base_hash,
        }

    baseline_rss = float(statistics.median(r["peak_rss_kib"] for r in raw["baseline"]))
    optimized_rss = float(statistics.median(r["peak_rss_kib"] for r in raw["optimized"]))
    rss_passed = optimized_rss <= baseline_rss * 1.25
    summary = {
        "schema_version": 1,
        "iterations_per_case": args.iterations,
        "rounds": args.rounds,
        "performance_threshold_passed": performance_passed,
        "rss_threshold_passed": rss_passed,
        "overall_gate_passed": performance_passed and rss_passed,
        "cases": cases,
        "peak_rss_kib": {"baseline_median": baseline_rss, "optimized_median": optimized_rss},
        "environment": {
            "platform": platform.platform(),
            "cpu_model": proc_field(Path("/proc/cpuinfo"), "model name"),
            "memory_total": proc_field(Path("/proc/meminfo"), "MemTotal"),
            "cpu_count": os.cpu_count(),
            "clang": command_output(["clang", "--version"]),
            "llvm_package_version": command_output(["dpkg-query", "-W", "-f=${Version}", "llvm"]),
            "repo_head": command_output(["git", "rev-parse", "HEAD"]),
            "baseline_binary_sha256": sha256_file(binaries["baseline"]),
            "optimized_binary_sha256": sha256_file(binaries["optimized"]),
        },
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"overall_gate_passed={summary['overall_gate_passed']}")
    return 0 if summary["overall_gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
