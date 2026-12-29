#!/usr/bin/env python3
"""End-to-end tests for the slimmed 4-tool MutForge stdio MCP server."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def rpc_call(proc: subprocess.Popen[str], req_id: int, method: str, params: dict | None = None) -> dict:
    msg: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    assert proc.stdin and proc.stdout
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:
            raise AssertionError("MCP server closed stdout unexpectedly")
        resp = json.loads(line)
        if resp.get("id") == req_id:
            return resp


def main() -> int:
    if len(sys.argv) < 2:
        raise SystemExit("Usage: test_mcp.py <mutforge_bin>")
    mf_bin = os.path.abspath(sys.argv[1])
    repo = Path(__file__).resolve().parent.parent
    mcp_script = repo / "contrib" / "agent" / "mcp" / "mutforge_mcp.py"

    env = os.environ.copy()
    env["MUTFORGE_BIN"] = mf_bin
    proc = subprocess.Popen(
        [sys.executable, "-u", str(mcp_script)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        init = rpc_call(proc, 1, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {}})
        assert init["result"]["serverInfo"]["name"] == "mutforge-mcp"

        tools_resp = rpc_call(proc, 2, "tools/list")
        names = [t["name"] for t in tools_resp["result"]["tools"]]
        assert names == [
            "mutforge_forge_spec",
            "mutforge_run_fuzz",
            "mutforge_analyze_frontier",
            "mutforge_prove_and_verify",
        ], f"unexpected tool list: {names}"

        # Built-in spec list
        r_list = rpc_call(proc, 3, "tools/call", {"name": "mutforge_forge_spec", "arguments": {"action": "list"}})
        assert not r_list["result"]["isError"], r_list
        parsed = json.loads(r_list["result"]["content"][0]["text"])
        assert parsed["count"] >= 10, parsed

        # Strict validation error on bad argument type
        r_bad = rpc_call(
            proc,
            4,
            "tools/call",
            {"name": "mutforge_forge_spec", "arguments": {"action": "validate", "spec_path": 123}},
        )
        assert r_bad["error"]["code"] == -32602, r_bad

        # Seed + validate + inspect + repair roundtrip via mutforge_forge_spec
        with tempfile.TemporaryDirectory() as td:
            seed_dir = Path(td) / "seeds"
            spec = str(repo / "specs" / "network" / "modbus_rtu.spec.json")
            r_seed = rpc_call(
                proc,
                5,
                "tools/call",
                {"name": "mutforge_forge_spec", "arguments": {"action": "seed", "spec_path": spec, "out_path": str(seed_dir), "count": 4}},
            )
            assert not r_seed["result"]["isError"], r_seed
            r_val = rpc_call(
                proc,
                6,
                "tools/call",
                {"name": "mutforge_forge_spec", "arguments": {"action": "validate", "spec_path": spec, "input_path": str(seed_dir)}},
            )
            assert not r_val["result"]["isError"], r_val
            val_json = json.loads(r_val["result"]["content"][0]["text"])
            assert val_json["valid"] is True and val_json["samples_passed"] == 4

            sample = str(sorted(seed_dir.glob("*.bin"))[0])
            r_ins = rpc_call(
                proc,
                7,
                "tools/call",
                {"name": "mutforge_forge_spec", "arguments": {"action": "inspect", "spec_path": spec, "input_path": sample}},
            )
            assert not r_ins["result"]["isError"], r_ins
            assert json.loads(r_ins["result"]["content"][0]["text"])["strict_valid"] is True

        # Non-crashing prove returns isError=True (fail-closed)
        with tempfile.TemporaryDirectory() as td:
            inp = Path(td) / "x.bin"
            inp.write_bytes(b"hello")
            r_prove = rpc_call(
                proc,
                8,
                "tools/call",
                {"name": "mutforge_prove_and_verify", "arguments": {"action": "prove", "binary": "/bin/false", "input_path": str(inp)}},
            )
            assert r_prove["result"]["isError"] is True, r_prove

        print("MCP E2E tests passed (8/8 checks)")
        return 0
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
