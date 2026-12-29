#!/usr/bin/env python3
"""Regression tests for multi-job statistics, run manifests, and resume identity."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


def run_cli(argv: list[str], cwd: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, check=False, timeout=90)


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

        # v0.5.0: `inspect --repair` repairs corrupted CRC32 and produces a strictly valid frame.
        repaired_bin = tmp / "repaired.bin"
        repair_rc = run_cli(
            [mutforge, "inspect", demo_spec, str(bad_sample), "--repair", str(repaired_bin), "--json"],
            caller,
        )
        assert repair_rc.returncode == 0, repair_rc.stderr + repair_rc.stdout
        repair_json = json.loads(repair_rc.stdout)
        assert repair_json["repaired"] is True and repaired_bin.is_file(), repair_json
        reval = run_cli([mutforge, "validate", demo_spec, "--sample", str(repaired_bin)], caller)
        assert reval.returncode == 0, reval.stderr + reval.stdout

        # v0.5.0: `validate --sample-dir` reports pass_rate and failure_clusters.
        sdir = tmp / "sample_batch"
        sdir.mkdir()
        (sdir / "good.bin").write_bytes(sample_bin.read_bytes())
        (sdir / "bad1.bin").write_bytes(bad_sample.read_bytes())
        (sdir / "bad2.bin").write_bytes(bad_sample.read_bytes())
        sdir_rc = run_cli([mutforge, "validate", demo_spec, "--sample-dir", str(sdir)], caller)
        assert sdir_rc.returncode == 1, sdir_rc.stdout
        sdir_json = json.loads(sdir_rc.stdout)
        assert sdir_json["samples_checked"] == 3 and sdir_json["samples_passed"] == 1, sdir_json
        assert sdir_json["samples_failed"] == 2 and len(sdir_json["failure_clusters"]) == 1, sdir_json
        assert sdir_json["failure_clusters"][0]["count"] == 2, sdir_json

        # v0.5.0 + Round 1: `mutforge dict` extracts chained char-literal magic ("MFP1") and skips CRC32 poly.
        src_demo = Path(__file__).resolve().parent.parent / "targets" / "demo_proto" / "demo_proto.c"
        dict_out_file = tmp / "auto.dict"
        dict_gen = run_cli([mutforge, "dict", str(src_demo), "-o", str(dict_out_file)], caller)
        assert dict_gen.returncode == 0 and dict_out_file.is_file(), dict_gen.stderr
        dict_text = dict_out_file.read_text(encoding="utf-8")
        assert '"MFP1"' in dict_text, dict_text
        assert "\\xed\\xb8\\x83" not in dict_text, dict_text

        # v0.5.0: `mutforge init` scaffolds valid spec + dual-mode harness + CMakeLists.txt.
        proj_dir = tmp / "scaffold_proj"
        init_rc = run_cli(
            [mutforge, "init", "--name", "myproto", "-o", str(proj_dir), "--endian", "le"],
            caller,
        )
        assert init_rc.returncode == 0, init_rc.stderr + init_rc.stdout
        init_json = json.loads(init_rc.stdout)
        assert Path(init_json["spec_path"]).is_file()
        assert Path(init_json["harness_path"]).is_file()
        assert Path(init_json["cmake_path"]).is_file()
        assert "find_package(mutforge 0.7 REQUIRED)" in Path(init_json["cmake_path"]).read_text(encoding="utf-8")
        assert run_cli([mutforge, "validate", init_json["spec_path"]], caller).returncode == 0

        # Round 3: `mutforge init --symbol` rejects invalid C identifiers, and `mutforge draft` warns on
        # zero-width bitfields and unnamed/anonymous nested fields.
        bad_sym = run_cli(
            [mutforge, "init", "--name", "myproto2", "-o", str(tmp / "bad_sym_proj"), "--symbol", "bad;ident"],
            caller,
        )
        assert bad_sym.returncode == 2, bad_sym.stderr
        zbf_c = tmp / "zbf_anon.c"
        zbf_c.write_text(
            "#include <stdint.h>\n"
            "struct ZbfAnon {\n"
            "  uint8_t a:3;\n"
            "  unsigned int : 0;\n"
            "  struct { uint16_t nested; };\n"
            "  uint8_t tail;\n"
            "};\n",
            encoding="utf-8",
        )
        zbf_run = run_cli([mutforge, "draft", str(zbf_c), "--struct", "ZbfAnon"], caller)
        assert zbf_run.returncode == 0, zbf_run.stderr + zbf_run.stdout
        zbf_spec = json.loads(zbf_run.stdout)
        zbf_names = [f["name"] for f in zbf_spec["fields"]]
        assert "bitfield_0" in zbf_names and "tail" in zbf_names, zbf_names
        assert "zero-width bitfield" in zbf_run.stderr, zbf_run.stderr
        assert "unnamed/anonymous field" in zbf_run.stderr, zbf_run.stderr

        # v0.5.0: `mutforge fuzz --engine aflpp` orchestration + fail-closed handshake check (via stub afl-fuzz).
        stub_afl = tmp / "fake_afl_fuzz.py"
        stub_afl.write_text(
            "#!/usr/bin/env python3\n"
            "import hashlib, json, os, sys\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "out_dir = Path(args[args.index('-o') + 1])\n"
            "d = out_dir / 'default'\n"
            "(d / 'crashes').mkdir(parents=True, exist_ok=True)\n"
            "(d / 'fuzzer_stats').write_text('execs_done : 4200\\nexecs_per_sec : 2100.0\\nbitmap_cvg : 18.50%\\n', encoding='utf-8')\n"
            "assert os.environ.get('AFL_CUSTOM_MUTATOR_LIBRARY'), 'missing AFL_CUSTOM_MUTATOR_LIBRARY'\n"
            "assert os.environ.get('MUTFORGE_SPEC'), 'missing MUTFORGE_SPEC'\n"
            "if os.environ.get('MUTFORGE_STUB_CAPTURE'):\n"
            "    Path(os.environ['MUTFORGE_STUB_CAPTURE']).write_text(json.dumps({\n"
            "        'argv': args,\n"
            "        'autoresume': os.environ.get('AFL_AUTORESUME'),\n"
            "        'afl_only': os.environ.get('AFL_CUSTOM_MUTATOR_ONLY'),\n"
            "    }), encoding='utf-8')\n"
            "if os.environ.get('MUTFORGE_STUB_NO_HS') != '1':\n"
            "    spec_p = Path(os.environ['MUTFORGE_SPEC'])\n"
            "    spec_doc = json.loads(spec_p.read_text(encoding='utf-8'))\n"
            "    hs = {\n"
            "        'ready': True,\n"
            "        'hash_algorithm': 'sha256',\n"
            "        'nonce': os.environ['MUTFORGE_HANDSHAKE_NONCE'],\n"
            "        'spec_sha256': hashlib.sha256(spec_p.read_bytes()).hexdigest(),\n"
            "        'spec_name': spec_doc['name'],\n"
            "        'pid': os.getpid(),\n"
            "    }\n"
            "    Path(os.environ['MUTFORGE_HANDSHAKE_FILE']).write_text(json.dumps(hs), encoding='utf-8')\n",
            encoding="utf-8",
        )
        stub_afl.chmod(stub_afl.stat().st_mode | stat.S_IXUSR)

        afl_env = os.environ.copy()
        afl_env["MUTFORGE_AFL_FUZZ"] = str(stub_afl)
        afl_ok_out = tmp / "afl_ok"
        afl_ok = run_cli(
            [
                mutforge,
                "fuzz",
                fuzzer,
                "--engine",
                "aflpp",
                "--spec",
                demo_spec,
                "--afl-only",
                "--target-arg",
                "--in",
                "--target-arg",
                "@@",
                "--time",
                "1",
                "--out",
                str(afl_ok_out),
            ],
            caller,
            env=afl_env,
        )
        assert afl_ok.returncode == 0, afl_ok.stderr + afl_ok.stdout
        afl_ok_rep = json.loads(afl_ok.stdout)
        assert afl_ok_rep["engine"] == "aflpp" and afl_ok_rep["runtime_verified"] is True, afl_ok_rep
        assert afl_ok_rep["total_runs"] == 4200 and afl_ok_rep["initial_seeds"] == 8, afl_ok_rep
        assert abs(afl_ok_rep["bitmap_cvg_percent"] - 18.5) < 0.01, afl_ok_rep

        # Round 1: AFL++ --resume restores afl_only and target_args, passes -i - and AFL_AUTORESUME=1.
        afl_cap = tmp / "afl_resume_cap.json"
        afl_resume_env = afl_env.copy()
        afl_resume_env["MUTFORGE_STUB_CAPTURE"] = str(afl_cap)
        afl_res = run_cli(
            [mutforge, "fuzz", "--resume", "--out", str(afl_ok_out), "--time", "1"],
            caller,
            env=afl_resume_env,
        )
        assert afl_res.returncode == 0, afl_res.stderr + afl_res.stdout
        cap = json.loads(afl_cap.read_text(encoding="utf-8"))
        assert cap["autoresume"] == "1" and cap["afl_only"] == "1", cap
        assert cap["argv"][cap["argv"].index("-i") + 1] == "-", cap
        dd = cap["argv"].index("--")
        assert cap["argv"][dd + 2 :] == ["--in", "@@"], cap

        # Changing --target-arg or --engine on AFL++ --resume must fail with --resume mismatch.
        afl_arg_drift = run_cli(
            [mutforge, "fuzz", "--resume", "--out", str(afl_ok_out), "--target-arg", "@@", "--time", "1"],
            caller,
            env=afl_env,
        )
        assert afl_arg_drift.returncode != 0 and "--resume mismatch" in afl_arg_drift.stderr, afl_arg_drift.stderr
        afl_eng_drift = run_cli(
            [mutforge, "fuzz", "--resume", "--out", str(afl_ok_out), "--engine", "libfuzzer", "--time", "1"],
            caller,
            env=afl_env,
        )
        assert afl_eng_drift.returncode != 0 and "--resume mismatch" in afl_eng_drift.stderr, afl_eng_drift.stderr

        # Round 1: malformed MUTFORGE_DICT propagated via --dict must fail closed during LibFuzzer preflight.
        bad_dict = tmp / "bad.dict"
        bad_dict.write_text('not_a_quoted_entry\n', encoding="utf-8")
        bad_dict_out = tmp / "bad_dict_run"
        bad_dict_run = run_cli(
            [
                mutforge,
                "fuzz",
                mutforge_fuzzer,
                "--spec",
                demo_spec,
                "--dict",
                str(bad_dict),
                "--time",
                "1",
                "--out",
                str(bad_dict_out),
            ],
            caller,
        )
        assert bad_dict_run.returncode != 0, bad_dict_run.stdout
        bad_dict_rep = json.loads(bad_dict_run.stdout)
        assert bad_dict_rep["stop_reason"] == "runtime_error", bad_dict_rep

        # Missing handshake under --engine aflpp MUST fail closed with runtime_not_loaded.
        afl_bad_env = afl_env.copy()
        afl_bad_env["MUTFORGE_STUB_NO_HS"] = "1"
        afl_bad_out = tmp / "afl_bad"
        afl_bad = run_cli(
            [mutforge, "fuzz", fuzzer, "--engine", "aflpp", "--spec", demo_spec, "--time", "1", "--out", str(afl_bad_out)],
            caller,
            env=afl_bad_env,
        )
        assert afl_bad.returncode != 0, afl_bad.stdout
        afl_bad_rep = json.loads(afl_bad.stdout)
        assert afl_bad_rep["stop_reason"] == "runtime_not_loaded", afl_bad_rep

        # Multi-job crashing campaigns must never report coverage_complete=True with 0/N covered.
        mj_crash_out = tmp / "mj_crash"
        mj_crash = run_cli(
            [
                mutforge,
                "fuzz",
                mutforge_fuzzer,
                "--spec",
                demo_spec,
                "--jobs",
                "2",
                "--workers",
                "2",
                "--time",
                "10",
                "--out",
                str(mj_crash_out),
            ],
            caller,
        )
        assert mj_crash.returncode == 0, mj_crash.stderr + mj_crash.stdout
        mj_rep = json.loads(mj_crash.stdout)
        assert mj_rep["stop_reason"] == "crash_found", mj_rep
        mj_sum = mj_rep.get("coverage", {}).get("summary", {})
        if mj_sum.get("lines_covered", 0) == 0 and mj_sum.get("branches_covered", 0) == 0:
            assert mj_rep["coverage_complete"] is False, mj_rep
        else:
            assert mj_rep["coverage_scope"] in ("campaign", "corpus_only", "corpus_and_artifacts"), mj_rep

        # Round 2: full --json contract sweep across CLI subcommands (every invocation must exit 0
        # and emit valid JSON on stdout).
        json_out_dir = tmp / "json_sweep"
        json_out_dir.mkdir()
        seed_bin_sweep = str(sample_bin)
        sweep_cmds: list[tuple[str, list[str]]] = [
            ("spec list", [mutforge, "spec", "list", "--json"]),
            ("spec check-all", [mutforge, "spec", "check-all", "--json"]),
            ("spec validate", [mutforge, "spec", "validate", demo_spec, "--json"]),
            ("spec inspect", [mutforge, "spec", "inspect", demo_spec, seed_bin_sweep, "--json"]),
            (
                "spec repair",
                [mutforge, "spec", "repair", demo_spec, str(bad_sample), "-o", str(json_out_dir / "rep.bin"), "--json"],
            ),
            (
                "spec seed",
                [mutforge, "spec", "seed", demo_spec, "-o", str(json_out_dir / "seeds"), "--count", "3", "--json"],
            ),
            (
                "spec infer",
                [mutforge, "spec", "infer", str(json_out_dir / "seeds"), "-o", str(json_out_dir / "inf.spec.json"), "--json"],
            ),
            ("spec infer stdout", [mutforge, "spec", "infer", str(json_out_dir / "seeds"), "--json"]),
            ("spec scan ir", [mutforge, "spec", "scan", str(src_demo), "--json"]),
            (
                "spec scan dict",
                [mutforge, "spec", "scan", str(src_demo), "--dict", "-o", str(json_out_dir / "scan.dict"), "--json"],
            ),
            (
                "spec scan draft",
                [mutforge, "spec", "scan", str(src_demo), "--struct", "DemoFrameHeader", "-o", str(json_out_dir / "scan.spec.json"), "--json"],
            ),
            ("validate", [mutforge, "validate", demo_spec, "--json"]),
            ("extract", [mutforge, "extract", str(src_demo), "--json"]),
            ("draft stdout", [mutforge, "draft", str(src_demo), "--json"]),
            ("draft out", [mutforge, "draft", str(src_demo), "-o", str(json_out_dir / "draft.spec.json"), "--json"]),
            ("dict stdout", [mutforge, "dict", str(src_demo), "--json"]),
            ("dict out", [mutforge, "dict", str(src_demo), "-o", str(json_out_dir / "dict.dict"), "--json"]),
            ("init", [mutforge, "init", "--name", "swp", "-o", str(json_out_dir / "init_proj"), "--json"]),
            ("setup init", [mutforge, "setup", "init", "--name", "swp2", "-o", str(json_out_dir / "init_proj2"), "--json"]),
            ("setup doctor", [mutforge, "setup", "doctor", "--json"]),
            (
                "mutate",
                [
                    mutforge,
                    "mutate",
                    seed_bin_sweep,
                    "--spec",
                    demo_spec,
                    "-n",
                    "4",
                    "-o",
                    str(json_out_dir / "mut_out"),
                    "--json",
                ],
            ),
        ]
        # Include `setup build --json` when libmutforge_fuzzer_rt.a sits next to mutforge.
        if (Path(mutforge).parent / "libmutforge_fuzzer_rt.a").is_file():
            tiny_harness = json_out_dir / "tiny_fuzz.c"
            tiny_harness.write_text(
                "#include <stddef.h>\n#include <stdint.h>\n"
                "int LLVMFuzzerTestOneInput(const uint8_t* d, size_t s) { (void)d; (void)s; return 0; }\n",
                encoding="utf-8",
            )
            sweep_cmds.append(
                (
                    "setup build",
                    [
                        mutforge,
                        "setup",
                        "build",
                        str(tiny_harness),
                        "-o",
                        str(json_out_dir / "tiny_fuzz"),
                        "--no-cov",
                        "--json",
                    ],
                )
            )
        for label, cmd in sweep_cmds:
            p = run_cli(cmd, caller)
            assert p.returncode == 0, f"--json sweep {label!r} failed (rc={p.returncode}): {p.stderr}\n{p.stdout}"
            try:
                parsed = json.loads(p.stdout)
            except json.JSONDecodeError as ex:
                raise AssertionError(f"--json sweep {label!r} emitted invalid JSON: {ex}\nstdout={p.stdout!r}") from ex
            assert isinstance(parsed, dict), f"--json sweep {label!r} did not emit a JSON object: {type(parsed)}"

    print("CLI_CONTRACTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
