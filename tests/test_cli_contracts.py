#!/usr/bin/env python3
"""Regression tests for multi-job statistics, run manifests, and resume identity."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def run_cli(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False, timeout=90)


def stat_sum(job_logs: Path) -> tuple[int, int]:
    total = 0
    count = 0
    for log in sorted(job_logs.glob("fuzz-*.log")):
        text = log.read_text(encoding="utf-8", errors="replace")
        matches = re.findall(r"stat::number_of_executed_units:\s*(\d+)", text)
        if matches:
            total += int(matches[-1])
            count += 1
    return total, count


def main() -> int:
    if len(sys.argv) != 5:
        print(
            "Usage: test_cli_contracts.py <mutforge-bin> <plain-fuzzer-bin> "
            "<mutforge-fuzzer-bin> <demo-spec>",
            file=sys.stderr,
        )
        return 2

    mutforge = str(Path(sys.argv[1]).resolve())
    fuzzer = str(Path(sys.argv[2]).resolve())
    mutforge_fuzzer = str(Path(sys.argv[3]).resolve())
    demo_spec = str(Path(sys.argv[4]).resolve())

    with tempfile.TemporaryDirectory(prefix="mutforge_cli_contracts_") as tmp_str:
        tmp = Path(tmp_str)
        caller = tmp / "caller"
        caller.mkdir()
        out = tmp / "run"

        # Raw passthrough flags must be normalized into the effective manifest config.
        first = run_cli(
            [
                mutforge,
                "fuzz",
                fuzzer,
                "--time",
                "1",
                "--fuzzer-arg",
                "-jobs=2",
                "--fuzzer-arg",
                "-workers=1",
                "--out",
                str(out),
            ],
            caller,
        )
        assert first.returncode == 0, first.stderr + first.stdout
        report = json.loads(first.stdout)
        manifest = json.loads((out / "run.json").read_text(encoding="utf-8"))
        summed, log_count = stat_sum(out / "job_logs")
        assert log_count == 2, f"expected two isolated job logs, got {log_count}"
        assert report["total_runs"] == summed and summed > 0, (report["total_runs"], summed)
        assert manifest["jobs"] == 2 and manifest["workers"] == 1, manifest
        assert not list(caller.glob("fuzz-*.log")), "multi-job logs leaked into caller cwd"

        # The same effective experiment expressed with first-class flags must resume cleanly.
        resumed = run_cli(
            [
                mutforge,
                "fuzz",
                fuzzer,
                "--time",
                "1",
                "--jobs",
                "2",
                "--workers",
                "1",
                "--resume",
                "--out",
                str(out),
            ],
            caller,
        )
        assert resumed.returncode == 0, resumed.stderr + resumed.stdout
        manifest = json.loads((out / "run.json").read_text(encoding="utf-8"))
        assert len(manifest["runs"]) == 2, manifest["runs"]
        resumed_report = json.loads(resumed.stdout)
        summed, log_count = stat_sum(out / "job_logs")
        assert log_count == 2 and resumed_report["total_runs"] == summed, (resumed_report["total_runs"], summed)

        # Changing fuzzer arguments after the first run is an experiment identity mismatch.
        drift = run_cli(
            [
                mutforge,
                "fuzz",
                fuzzer,
                "--time",
                "1",
                "--jobs",
                "2",
                "--workers",
                "1",
                "--fuzzer-arg",
                "-use_value_profile=1",
                "--resume",
                "--out",
                str(out),
            ],
            caller,
        )
        assert drift.returncode != 0 and "--resume mismatch" in drift.stderr, drift.stderr

        # Injecting a new source corpus during resume is rejected before it can mutate the experiment.
        new_corpus = tmp / "new_corpus"
        new_corpus.mkdir()
        (new_corpus / "seed.bin").write_bytes(b"abc")
        corpus_drift = run_cli(
            [
                mutforge,
                "fuzz",
                fuzzer,
                "--time",
                "1",
                "--jobs",
                "2",
                "--workers",
                "1",
                "--corpus",
                str(new_corpus),
                "--resume",
                "--out",
                str(out),
            ],
            caller,
        )
        assert corpus_drift.returncode != 0 and "input corpus" in corpus_drift.stderr, corpus_drift.stderr
        assert not (out / "corpus" / "seed.bin").exists()

        # Auto workers stay auto in provenance, and an explicit target cwd receives no leftover job logs.
        auto_out = tmp / "auto_run"
        target_cwd = tmp / "target_cwd"
        target_cwd.mkdir()
        auto = run_cli(
            [
                mutforge,
                "fuzz",
                fuzzer,
                "--time",
                "1",
                "--jobs",
                "2",
                "--target-cwd",
                str(target_cwd),
                "--out",
                str(auto_out),
            ],
            caller,
        )
        assert auto.returncode == 0, auto.stderr + auto.stdout
        auto_report = json.loads(auto.stdout)
        auto_manifest = json.loads((auto_out / "run.json").read_text(encoding="utf-8"))
        assert auto_manifest["workers"] == 0 and auto_manifest["workers_mode"] == "auto", auto_manifest
        assert auto_manifest["target_cwd_abs"] == str(target_cwd.resolve()), auto_manifest
        assert not list(target_cwd.glob("fuzz-*.log")), "job logs were not archived out of --target-cwd"
        summed, log_count = stat_sum(auto_out / "job_logs")
        assert log_count == 2 and auto_report["total_runs"] == summed, (auto_report["total_runs"], summed)

        # A binary which claims success without writing every job log must not be reported as a completed campaign.
        missing_out = tmp / "missing_jobs"
        missing = run_cli(
            [mutforge, "fuzz", "/bin/true", "--time", "1", "--jobs", "2", "--workers", "1", "--out", str(missing_out)],
            caller,
        )
        assert missing.returncode != 0, missing.stdout
        missing_report = json.loads(missing.stdout)
        assert missing_report["stop_reason"] == "no_fuzzer_stats", missing_report
        assert "missing/unparseable job logs" in missing_report.get("error", ""), missing_report

        # bench --json is a stable machine-readable envelope even when one side has incomplete crash coverage.
        bench_out = tmp / "bench_json"
        bench = run_cli(
            [
                mutforge,
                "bench",
                "--plain",
                fuzzer,
                "--mutforge",
                mutforge_fuzzer,
                "--spec",
                demo_spec,
                "--filter",
                "demo_proto.c",
                "--time",
                "1",
                "--seed",
                "1234",
                "--json",
                "--out",
                str(bench_out),
            ],
            caller,
        )
        assert bench.returncode == 0, bench.stderr + bench.stdout
        bench_report = json.loads(bench.stdout)
        assert bench_report["schema_version"] == 1, bench_report
        assert bench_report["configuration"]["initial_seeds_identical"] is True, bench_report
        assert set(bench_report["engines"]) == {"plain_libfuzzer", "mutforge"}, bench_report
        assert "coverage_comparable" in bench_report["comparison"], bench_report

        # Ergonomic --resume without repeating binary/jobs/workers restores full config from run.json.
        ergo_resume = run_cli(
            [mutforge, "fuzz", "--resume", "--out", str(out), "--time", "1"],
            caller,
        )
        assert ergo_resume.returncode == 0, ergo_resume.stderr + ergo_resume.stdout
        manifest = json.loads((out / "run.json").read_text(encoding="utf-8"))
        assert len(manifest["runs"]) == 3, manifest["runs"]

        # Flag order independence on --resume (--workers before --jobs must still match).
        reordered = run_cli(
            [
                mutforge,
                "fuzz",
                fuzzer,
                "--workers",
                "1",
                "--jobs",
                "2",
                "--time",
                "1",
                "--resume",
                "--out",
                str(out),
            ],
            caller,
        )
        assert reordered.returncode == 0, reordered.stderr + reordered.stdout

        # --fuzzer-arg -dict=<file> must be SHA-256 hashed in run.json and tamper-checked on --resume.
        dict_file = tmp / "proto.dict"
        dict_file.write_text('"MFP1"\n', encoding="utf-8")
        dict_out = tmp / "dict_run"
        dict_run = run_cli(
            [
                mutforge,
                "fuzz",
                fuzzer,
                "--time",
                "1",
                "--fuzzer-arg",
                f"-dict={dict_file}",
                "--out",
                str(dict_out),
            ],
            caller,
        )
        assert dict_run.returncode == 0, dict_run.stderr + dict_run.stdout
        dict_manifest = json.loads((dict_out / "run.json").read_text(encoding="utf-8"))
        assert len(dict_manifest["dict_sha256"]) == 64, dict_manifest
        dict_file.write_text('"MFP2"\n', encoding="utf-8")
        dict_tamper = run_cli(
            [mutforge, "fuzz", "--resume", "--out", str(dict_out), "--time", "1"],
            caller,
        )
        assert dict_tamper.returncode != 0 and "dictionary" in dict_tamper.stderr, dict_tamper.stderr

        # Parallel multi-job MutForge run verifies per-PID handshake & per-PID profraw merging.
        par_out = tmp / "par_mutforge"
        par_run = run_cli(
            [
                mutforge,
                "fuzz",
                mutforge_fuzzer,
                "--spec",
                demo_spec,
                "--time",
                "2",
                "--jobs",
                "2",
                "--workers",
                "2",
                "--out",
                str(par_out),
            ],
            caller,
        )
        assert par_run.returncode == 0, par_run.stderr + par_run.stdout
        par_report = json.loads(par_run.stdout)
        assert par_report["runtime_verified"] is True, par_report
        assert par_report["coverage_ok"] is True, par_report

        # `mutforge inspect` decodes valid samples and pinpoints checksum mismatches.
        seeds_dir = tmp / "inspect_seeds"
        seed_rc = run_cli([mutforge, "seed", demo_spec, "-o", str(seeds_dir), "--count", "1"], caller)
        assert seed_rc.returncode == 0, seed_rc.stderr
        sample_bin = seeds_dir / "seed_00000.bin"
        insp_ok = run_cli([mutforge, "inspect", demo_spec, str(sample_bin), "--json"], caller)
        assert insp_ok.returncode == 0, insp_ok.stderr + insp_ok.stdout
        insp_ok_json = json.loads(insp_ok.stdout)
        assert insp_ok_json["parsed"] is True and insp_ok_json["strict_valid"] is True, insp_ok_json

        bad_sample = tmp / "bad_crc.bin"
        raw_bytes = bytearray(sample_bin.read_bytes())
        raw_bytes[-1] ^= 0xFF
        bad_sample.write_bytes(raw_bytes)
        insp_bad = run_cli([mutforge, "inspect", demo_spec, str(bad_sample), "--json"], caller)
        assert insp_bad.returncode == 1, insp_bad.stdout
        insp_bad_json = json.loads(insp_bad.stdout)
        assert insp_bad_json["parsed"] is True and insp_bad_json["strict_valid"] is False, insp_bad_json
        assert insp_bad_json["fields"][-1]["matches_repaired"] is False, insp_bad_json

        # `bench --seed` must reject non-integer values strictly.
        bad_seed = run_cli(
            [
                mutforge,
                "bench",
                "--plain",
                fuzzer,
                "--mutforge",
                mutforge_fuzzer,
                "--spec",
                demo_spec,
                "--seed",
                "not_a_seed",
            ],
            caller,
        )
        assert bad_seed.returncode == 2, bad_seed.stderr

    print("CLI_CONTRACTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
