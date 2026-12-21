#!/usr/bin/env python3
"""End-to-end stdio JSON-RPC test for mutforge_mcp.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: test_mcp.py <path-to-mutforge-bin>", file=sys.stderr)
        return 2

    repo_root = Path(__file__).resolve().parent.parent
    mcp_script = repo_root / "mcp" / "mutforge_mcp.py"
    demo_c = repo_root / "targets" / "demo_proto" / "demo_proto.c"
    demo_spec = repo_root / "targets" / "demo_proto" / "demo_proto.spec.json"

    env = os.environ.copy()
    env["MUTFORGE_BIN"] = sys.argv[1]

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
        line = proc.stdout.readline()
        assert line, f"EOF waiting for response to {req}"
        return json.loads(line)

    # 1. initialize
    r1 = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert r1["result"]["serverInfo"]["name"] == "mutforge-mcp"

    # 2. tools/list
    r2 = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tool_names = [t["name"] for t in r2["result"]["tools"]]
    assert len(tool_names) == 6
    assert "mutforge_extract_ir" in tool_names
    assert "mutforge_verify_patch" in tool_names

    # 3. tools/call -> validate_spec
    r3 = rpc({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "mutforge_validate_spec", "arguments": {"spec_path": str(demo_spec)}},
    })
    assert not r3["result"]["isError"]
    payload3 = json.loads(r3["result"]["content"][0]["text"])
    assert payload3["valid"] is True
    assert payload3["roundtrip_seeds_verified"] == 16

    # 4. tools/call -> extract_ir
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

    proc.stdin.close()
    proc.wait(timeout=5)
    print("MCP_E2E_PASS (4/4 RPC checks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
