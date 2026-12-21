#!/usr/bin/env python3
"""End-to-end stdio JSON-RPC test covering all 10 tools of mutforge_mcp.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: test_mcp.py <path-to-mutforge-bin>", file=sys.stderr)
        return 2

    mutforge_bin = Path(sys.argv[1]).resolve()
    build_dir = mutforge_bin.parent
    repo_root = Path(__file__).resolve().parent.parent
    mcp_script = repo_root / "mcp" / "mutforge_mcp.py"
    demo_c = repo_root / "targets" / "demo_proto" / "demo_proto.c"
    demo_spec = repo_root / "targets" / "demo_proto" / "demo_proto.spec.json"

    env = os.environ.copy()
    env["MUTFORGE_BIN"] = str(mutforge_bin)

    proc = subprocess.Popen(
        [sys.executable, str(mcp_script)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert proc.stdin and proc.stdout

    def rpc(req: dict) -> dict:
        proc.stdin.write(json.dumps(req) + "\n")
        proc.stdin.flush()
        while True:
            line = proc.stdout.readline()
            assert line, f"EOF waiting for response to {req}"
            msg = json.loads(line)
            if "id" in msg:
                return msg

    def rpc_with_progress(req: dict) -> tuple[dict, list[dict]]:
        proc.stdin.write(json.dumps(req) + "\n")
        proc.stdin.flush()
        notes: list[dict] = []
        while True:
            line = proc.stdout.readline()
            assert line, f"EOF waiting for response to {req}"
            msg = json.loads(line)
            if "id" in msg:
                return msg, notes
            notes.append(msg)

    checks = 0

    # 1. initialize
    r1 = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert r1["result"]["serverInfo"]["name"] == "mutforge-mcp"
    checks += 1

    # 2. tools/list
    r2 = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tool_names = [t["name"] for t in r2["result"]["tools"]]
    assert len(tool_names) == 10, tool_names
    assert "mutforge_extract_ir" in tool_names
    assert "mutforge_draft_spec" in tool_names
    assert "mutforge_extract_dict" in tool_names
    assert "mutforge_inspect_sample" in tool_names
    assert "mutforge_repair_sample" in tool_names
    assert "mutforge_verify_patch" in tool_names
    checks += 1

    # 3. tools/call -> mutforge_validate_spec
    r3 = rpc({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "mutforge_validate_spec", "arguments": {"spec_path": str(demo_spec)}},
    })
    assert not r3["result"]["isError"]
    payload3 = json.loads(r3["result"]["content"][0]["text"])
    assert payload3["schema_valid"] is True
    assert payload3["self_roundtrip_ok"] is True
    assert payload3["valid"] is True
    assert payload3["roundtrip_seeds_verified"] == 16
    checks += 1

    # 3b. tools/call -> mutforge_inspect_sample + mutforge_repair_sample + mutforge_extract_dict
    with tempfile.TemporaryDirectory(prefix="mutforge_mcp_inspect_") as insp_tmp:
        seed_dir = Path(insp_tmp) / "seeds"
        subprocess.run([str(mutforge_bin), "seed", str(demo_spec), "-o", str(seed_dir), "--count", "1"], check=True)
        r3b = rpc({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "mutforge_inspect_sample",
                "arguments": {"spec_path": str(demo_spec), "sample_path": str(seed_dir / "seed_00000.bin")},
            },
        })
        assert not r3b["result"]["isError"], r3b
        payload3b = json.loads(r3b["result"]["content"][0]["text"])
        assert payload3b["parsed"] is True and payload3b["strict_valid"] is True, payload3b

        bad_path = Path(insp_tmp) / "bad.bin"
        fixed_path = Path(insp_tmp) / "fixed.bin"
        raw = bytearray((seed_dir / "seed_00000.bin").read_bytes())
        raw[-1] ^= 0xFF
        bad_path.write_bytes(raw)
        r3c = rpc({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "mutforge_repair_sample",
                "arguments": {
                    "spec_path": str(demo_spec),
                    "sample_path": str(bad_path),
                    "out_path": str(fixed_path),
                },
            },
        })
        assert not r3c["result"]["isError"], r3c
        payload3c = json.loads(r3c["result"]["content"][0]["text"])
        assert payload3c["repaired"] is True and fixed_path.is_file(), payload3c

        r3d = rpc({
            "jsonrpc": "2.0",
            "id": 32,
            "method": "tools/call",
            "params": {
                "name": "mutforge_extract_dict",
                "arguments": {"sources": [str(demo_c)], "max_tokens": 16},
            },
        })
        assert not r3d["result"]["isError"], r3d
        assert "tok_001=" in r3d["result"]["content"][0]["text"]
        checks += 1

    # 4. tools/call -> mutforge_extract_ir
    r4 = rpc({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "mutforge_extract_ir",
            "arguments": {"source_file": str(demo_c), "symbol": "demo_proto_parse"},
        },
    })
    assert not r4["result"]["isError"]
    payload4 = json.loads(r4["result"]["content"][0]["text"])
    assert payload4["functions"][0]["name"] == "demo_proto_parse"
    assert payload4["functions"][0]["buffer_entry_heuristic"] is True
    checks += 1

    # 4b. tools/call -> mutforge_draft_spec (preserves stderr TODO/layout warnings)
    r4b = rpc({
        "jsonrpc": "2.0",
        "id": 40,
        "method": "tools/call",
        "params": {
            "name": "mutforge_draft_spec",
            "arguments": {"source_file": str(demo_c), "struct_name": "DemoFrameHeader"},
        },
    })
    assert not r4b["result"]["isError"], r4b
    payload4b = json.loads(r4b["result"]["content"][0]["text"])
    assert len(payload4b["fields"]) >= 5
    assert len(r4b["result"]["content"]) >= 2, "expected stderr draft warnings as second content block"
    assert "TODO" in r4b["result"]["content"][1]["text"] or "WARNING" in r4b["result"]["content"][1]["text"]
    checks += 1

    # 4c. Soundness negative check: fuzzing /bin/true must fail closed
    if Path("/bin/true").is_file():
        with tempfile.TemporaryDirectory(prefix="mutforge_mcp_neg_") as neg_tmp:
            r4c = rpc({
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": {
                    "name": "mutforge_run_fuzz",
                    "arguments": {"binary": "/bin/true", "time_sec": 1, "out_dir": str(Path(neg_tmp) / "run")},
                },
            })
            assert r4c["result"]["isError"] is True, r4c
            payload4c = json.loads(r4c["result"]["content"][0]["text"])
            assert payload4c["ok"] is False
            assert payload4c["stop_reason"] == "no_fuzzer_stats"
            checks += 1

    # Full 6-tool loop when demo fuzzers are built alongside mutforge.
    fuzzer_mf = build_dir / "demo_fuzzer_mutforge"
    fuzzer_plain = build_dir / "demo_fuzzer_plain"
    fuzzer_patched = build_dir / "demo_fuzzer_patched"
    if fuzzer_mf.is_file() and fuzzer_plain.is_file() and fuzzer_patched.is_file():
        with tempfile.TemporaryDirectory(prefix="mutforge_mcp_e2e_") as tmp:
            tmp_path = Path(tmp)
            fuzz_dir = tmp_path / "fuzz"

            # 5. tools/call -> mutforge_run_fuzz (with streaming progressToken)
            r5, progress_notes = rpc_with_progress({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "_meta": {"progressToken": "fuzz-tok-1"},
                    "name": "mutforge_run_fuzz",
                    "arguments": {
                        "binary": str(fuzzer_mf),
                        "spec_path": str(demo_spec),
                        "time_sec": 10,
                        "out_dir": str(fuzz_dir),
                        "filter": "demo_proto.c",
                    },
                },
            })
            assert not r5["result"]["isError"], r5
            assert len(progress_notes) >= 1, "expected streaming notifications/progress events"
            assert progress_notes[0]["method"] == "notifications/progress"
            assert progress_notes[0]["params"]["progressToken"] == "fuzz-tok-1"
            payload5 = json.loads(r5["result"]["content"][0]["text"])
            assert payload5["runtime_verified"] is True, payload5
            assert payload5["unique_crashes"] >= 1, payload5
            crash_path = payload5["first_crash"]
            assert crash_path and Path(crash_path).is_file()
            checks += 1

            # 6. tools/call -> mutforge_stuck_branches
            profdata = fuzz_dir / "campaign.profdata"
            assert profdata.is_file()
            r6 = rpc({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "mutforge_stuck_branches",
                    "arguments": {
                        "binary": str(fuzzer_mf),
                        "profdata": str(profdata),
                        "min_hits": 1,
                        "top_k": 5,
                        "filter": "demo_proto.c",
                    },
                },
            })
            assert not r6["result"]["isError"], r6
            payload6 = json.loads(r6["result"]["content"][0]["text"])
            assert payload6["summary"]["branches_covered"] > 40, payload6
            checks += 1

            # 7. tools/call -> mutforge_prove_crash
            min_poc = tmp_path / "min.bin"
            repro_c = tmp_path / "repro.c"
            r7 = rpc({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "mutforge_prove_crash",
                    "arguments": {
                        "binary": str(fuzzer_mf),
                        "crash_input": crash_path,
                        "minimize_out": str(min_poc),
                        "emit_repro_c": str(repro_c),
                        "target_fn": "demo_proto_parse",
                    },
                },
            })
            assert not r7["result"]["isError"], r7
            payload7 = json.loads(r7["result"]["content"][0]["text"])
            assert payload7["crashed"] is True
            assert payload7["error_kind"] == "heap-buffer-overflow"
            assert repro_c.is_file()
            checks += 1

            # 8. tools/call -> mutforge_verify_patch
            r8 = rpc({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "mutforge_verify_patch",
                    "arguments": {
                        "before_binary": str(fuzzer_plain),
                        "after_binary": str(fuzzer_patched),
                        "poc": str(min_poc if min_poc.is_file() else crash_path),
                    },
                },
            })
            assert not r8["result"]["isError"], r8
            payload8 = json.loads(r8["result"]["content"][0]["text"])
            assert payload8["status"] == "FIXED", payload8
            assert payload8["before"]["stack_hash"] == payload7["stack_hash"], (
                payload8["before"]["stack_hash"],
                payload7["stack_hash"],
            )
            checks += 1

            # 9. Pipelined notifications/cancelled race check (no response emitted for cancelled id)
            cancel_dir = tmp_path / "cancel_fuzz"
            t_cancel = time.monotonic()
            pipelined = (
                json.dumps({
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {
                        "name": "mutforge_run_fuzz",
                        "arguments": {"binary": str(fuzzer_plain), "time_sec": 15, "out_dir": str(cancel_dir)},
                    },
                })
                + "\n"
                + json.dumps({
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": 99, "reason": "test pipelined cancel"},
                })
                + "\n"
                + json.dumps({
                    "jsonrpc": "2.0",
                    "id": 100,
                    "method": "tools/call",
                    "params": {"name": "mutforge_validate_spec", "arguments": {"spec_path": str(demo_spec)}},
                })
                + "\n"
            )
            proc.stdin.write(pipelined)
            proc.stdin.flush()
            while True:
                line = proc.stdout.readline()
                assert line, "EOF waiting for response after pipelined cancel"
                msg = json.loads(line)
                if "id" in msg:
                    assert msg["id"] == 100, f"cancelled request 99 must not produce a response, got {msg}"
                    break
            elapsed_cancel = time.monotonic() - t_cancel
            assert elapsed_cancel < 3.0, f"pipelined cancel took too long: {elapsed_cancel:.2f}s"
            checks += 1

    # 10. Non-object JSON and malformed request types must return -32600 without crashing the server.
    for raw_bad in (
        "[]",
        "null",
        "123",
        '{"jsonrpc":"2.0","id":77,"method":123}',
        '{"id":78,"method":"tools/list"}',
        '{"jsonrpc":"2.0","id":true,"method":"tools/list"}',
    ):
        proc.stdin.write(raw_bad + "\n")
        proc.stdin.flush()
        err_line = proc.stdout.readline()
        assert err_line, f"server crashed on malformed input: {raw_bad}"
        err_msg = json.loads(err_line)
        assert err_msg["error"]["code"] == -32600, err_msg
    # Confirm server is still alive and responsive after malformed inputs.
    r_alive = rpc({"jsonrpc": "2.0", "id": 101, "method": "tools/list", "params": {}})
    assert len(r_alive["result"]["tools"]) == 10
    # Explicit "id": null on unknown method must return JSON-RPC -32601 (unlike a notification without "id").
    proc.stdin.write('{"jsonrpc":"2.0","id":null,"method":"unknown/method"}\n')
    proc.stdin.flush()
    null_id_resp = json.loads(proc.stdout.readline())
    assert null_id_resp["id"] is None and null_id_resp["error"]["code"] == -32601, null_id_resp
    # Invalid cancellation ids are ignored without crashing the resident server.
    proc.stdin.write(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {"requestId": []},
            }
        )
        + "\n"
    )
    proc.stdin.flush()
    r_alive2 = rpc({"jsonrpc": "2.0", "id": 102, "method": "tools/list", "params": {}})
    assert len(r_alive2["result"]["tools"]) == 10
    checks += 1

    # 11. Unit check: multi-job wave timeout scales above single-job time_sec
    sys.path.insert(0, str(repo_root / "mcp"))
    import mutforge_mcp  # type: ignore

    assert mutforge_mcp.compute_fuzz_timeout({"time_sec": 30, "jobs": 4, "workers": 1}) >= 165
    assert mutforge_mcp.compute_fuzz_timeout({"time_sec": 30, "fuzzer_args": ["-jobs=4", "-workers=2"]}) >= 105
    checks += 1

    # 12. Strict tool argument type validation (reject bool-as-int, string-as-bool, bare string lists, empty dict).
    bad_tool_cases = [
        ("mutforge_run_fuzz", {"binary": "/bin/true", "resume": "false"}),
        ("mutforge_run_fuzz", {"binary": "/bin/true", "time_sec": True}),
        ("mutforge_extract_dict", {"sources": "demo.c"}),
        ("mutforge_run_fuzz", {"binary": "/bin/true", "fuzzer_args": "-runs=1"}),
        ("mutforge_extract_dict", {}),
        ("mutforge_validate_spec", {"spec_path": 123}),
    ]
    for idx, (tool_name, bad_args) in enumerate(bad_tool_cases, start=200):
        resp = rpc({
            "jsonrpc": "2.0",
            "id": idx,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": bad_args},
        })
        assert resp["result"]["isError"] is True, (tool_name, bad_args, resp)
        err_text = resp["result"]["content"][0]["text"]
        assert err_text, (tool_name, bad_args, resp)
    r_alive3 = rpc({"jsonrpc": "2.0", "id": 299, "method": "tools/list", "params": {}})
    assert len(r_alive3["result"]["tools"]) == 10
    checks += 1

    proc.stdin.close()
    proc.wait(timeout=5)
    print(f"MCP_E2E_PASS ({checks}/{checks} RPC checks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
