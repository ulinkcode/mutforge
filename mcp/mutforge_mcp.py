#!/usr/bin/env python3
"""Zero-dependency stdio MCP server exposing the native MutForge C++20 engine.

Supports streaming progress notifications (`notifications/progress` when `_meta.progressToken` is supplied)
and cooperative cancellation (`notifications/cancelled`) for long-running commands like `mutforge_run_fuzz`.
"""

from __future__ import annotations

import json
import os
import select
import shutil
import subprocess
import sys
import time
from collections import deque
from typing import Any

SERVER_INFO = {"name": "mutforge-mcp", "version": "0.3.0"}
PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "mutforge_extract_ir",
        "description": "Extract compact Protocol IR (functions, structs, packed/bitfield metadata, enums) from C/C++ source using Clang AST.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_file": {"type": "string", "description": "Path to C/C++ source file"},
                "symbol": {"type": "string", "description": "Optional target function name filter"},
                "compile_db": {"type": "string", "description": "Optional path to compile_commands.json"},
                "clang_args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional extra compiler flags (e.g. -I/path)",
                },
            },
            "required": ["source_file"],
        },
    },
    {
        "name": "mutforge_draft_spec",
        "description": "Scaffold an editable FrameSpec skeleton from a C/C++ struct extracted via Clang AST (emits layout/padding/bitfield warnings).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_file": {"type": "string", "description": "Path to C/C++ source file"},
                "struct_name": {"type": "string", "description": "Optional struct name (default: first non-empty struct)"},
                "endian": {"type": "string", "description": "Default multi-byte endianness: be or le (default be)"},
                "compile_db": {"type": "string", "description": "Optional path to compile_commands.json"},
                "clang_args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional extra compiler flags (e.g. -I/path)",
                },
            },
            "required": ["source_file"],
        },
    },
    {
        "name": "mutforge_validate_spec",
        "description": "Strictly validate a FrameSpec JSON (rejects unknown keys, out-of-range values, and impossible min sizes), verify 16 self-roundtrip seeds, and strictly validate optional binary sample files (checking all constraints, lengths, checksums, and exact round-trip equality).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec_path": {"type": "string", "description": "Path to FrameSpec JSON file"},
                "samples": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional real binary capture files to strictly validate against the spec",
                },
            },
            "required": ["spec_path"],
        },
    },
    {
        "name": "mutforge_run_fuzz",
        "description": "Run a fail-closed LibFuzzer campaign in an isolated run directory (verifying mutforge_fuzzer_rt handshake when spec_path is set) and stream stderr progress notifications.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string", "description": "Path to LibFuzzer binary"},
                "spec_path": {"type": "string", "description": "Optional FrameSpec JSON path"},
                "time_sec": {"type": "integer", "description": "Campaign duration in seconds (default 15)"},
                "corpus": {"type": "string", "description": "Optional initial seed corpus directory"},
                "out_dir": {"type": "string", "description": "Working directory for corpus/artifacts/logs"},
                "overwrite": {"type": "boolean", "description": "Clear managed corpus/artifacts in out_dir if present"},
                "filter": {"type": "string", "description": "Optional filename filter for coverage summary"},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "mutforge_stuck_branches",
        "description": "Find top stuck frontier branches (high hits on one side, 0 on the other) from llvm-cov profdata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string", "description": "Path to coverage-instrumented binary"},
                "profdata": {"type": "string", "description": "Path to merged .profdata file"},
                "min_hits": {"type": "integer", "description": "Minimum hits on taken side (default 5)"},
                "top_k": {"type": "integer", "description": "Maximum frontier branches to return (default 10)"},
                "filter": {"type": "string", "description": "Optional filename substring filter"},
            },
            "required": ["binary", "profdata"],
        },
    },
    {
        "name": "mutforge_prove_crash",
        "description": "Reproduce a crash under ASan/UBSan or fatal signal, compute normalized file:line stack hash, optionally minimize PoC and emit C reproducer harness.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string", "description": "Path to sanitizer-instrumented target binary"},
                "crash_input": {"type": "string", "description": "Path to crashing input file"},
                "minimize_out": {"type": "string", "description": "Optional output path for minimized PoC"},
                "emit_repro_c": {"type": "string", "description": "Optional output path for C reproducer harness"},
                "target_fn": {
                    "type": "string",
                    "description": "Optional C entry function name for emitted reproducer (default LLVMFuzzerTestOneInput)",
                },
            },
            "required": ["binary", "crash_input"],
        },
    },
    {
        "name": "mutforge_verify_patch",
        "description": "Verify that a PoC triggers a real crash on the unpatched binary and exits cleanly (0) on the patched binary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "before_binary": {"type": "string", "description": "Path to vulnerable binary"},
                "after_binary": {"type": "string", "description": "Path to patched binary"},
                "poc": {"type": "string", "description": "Path to PoC input file"},
            },
            "required": ["before_binary", "after_binary", "poc"],
        },
    },
]

PENDING_MESSAGES: deque[dict[str, Any]] = deque()


def send_json(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def send_progress(token: Any, step: int, message: str) -> None:
    if token is None:
        return
    send_json({
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": {"progressToken": token, "progress": step, "message": message},
    })


def resolve_mutforge_bin() -> str:
    env_bin = os.environ.get("MUTFORGE_BIN")
    if env_bin and os.path.isfile(env_bin):
        return env_bin
    found = shutil.which("mutforge")
    if found:
        return found
    raise FileNotFoundError("mutforge binary not found; set MUTFORGE_BIN or add mutforge to PATH")


def run_cli_streaming(
    args: list[str],
    timeout: int = 120,
    req_id: Any = None,
    progress_token: Any = None,
) -> tuple[int, str, str, bool]:
    """Run CLI with streaming stderr progress notifications and cooperative MCP cancellation."""
    binary = resolve_mutforge_bin()
    proc = subprocess.Popen(
        [binary, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    assert proc.stdout is not None and proc.stderr is not None

    out_fd = proc.stdout.fileno()
    err_fd = proc.stderr.fileno()
    os.set_blocking(out_fd, False)
    os.set_blocking(err_fd, False)

    stdin_fd: int | None = None
    try:
        stdin_fd = sys.stdin.fileno()
        os.set_blocking(stdin_fd, False)
    except Exception:  # noqa: BLE001
        stdin_fd = None

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stderr_line_buf = b""
    stdin_buf = b""
    progress_step = 0
    cancelled = False
    deadline = time.monotonic() + timeout
    open_fds = {out_fd, err_fd}

    while open_fds:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            try:
                os.killpg(proc.pid, 9)
            except ProcessLookupError:
                pass
            proc.wait()
            raise subprocess.TimeoutExpired([binary, *args], timeout)

        watch = list(open_fds)
        if stdin_fd is not None:
            watch.append(stdin_fd)
        ready, _, _ = select.select(watch, [], [], min(0.25, remaining))

        for fd in ready:
            if fd == out_fd:
                chunk = os.read(out_fd, 65536)
                if not chunk:
                    open_fds.discard(out_fd)
                else:
                    stdout_chunks.append(chunk)
            elif fd == err_fd:
                chunk = os.read(err_fd, 65536)
                if not chunk:
                    open_fds.discard(err_fd)
                else:
                    stderr_chunks.append(chunk)
                    stderr_line_buf += chunk
                    while b"\n" in stderr_line_buf:
                        line, stderr_line_buf = stderr_line_buf.split(b"\n", 1)
                        text_line = line.decode("utf-8", errors="replace").strip()
                        if text_line and progress_token is not None:
                            progress_step += 1
                            send_progress(progress_token, progress_step, text_line)
            elif stdin_fd is not None and fd == stdin_fd:
                chunk = os.read(stdin_fd, 65536)
                if not chunk:
                    stdin_fd = None
                else:
                    stdin_buf += chunk
                    while b"\n" in stdin_buf:
                        raw_line, stdin_buf = stdin_buf.split(b"\n", 1)
                        s = raw_line.decode("utf-8", errors="replace").strip()
                        if not s:
                            continue
                        try:
                            incoming = json.loads(s)
                        except json.JSONDecodeError:
                            continue
                        if (
                            incoming.get("method") == "notifications/cancelled"
                            and req_id is not None
                            and incoming.get("params", {}).get("requestId") == req_id
                        ):
                            cancelled = True
                            try:
                                os.killpg(proc.pid, 15)
                            except ProcessLookupError:
                                pass
                        else:
                            PENDING_MESSAGES.append(incoming)

    rc = proc.wait()
    if stdin_fd is not None:
        try:
            os.set_blocking(stdin_fd, True)
        except Exception:  # noqa: BLE001
            pass

    return (
        rc,
        b"".join(stdout_chunks).decode("utf-8", errors="replace"),
        b"".join(stderr_chunks).decode("utf-8", errors="replace"),
        cancelled,
    )


def dispatch_tool(
    name: str,
    args: dict[str, Any],
    req_id: Any = None,
    progress_token: Any = None,
) -> dict[str, Any]:
    cli_args: list[str]
    timeout = 120

    if name == "mutforge_extract_ir":
        cli_args = ["extract", args["source_file"]]
        if args.get("symbol"):
            cli_args += ["--symbol", str(args["symbol"])]
        if args.get("compile_db"):
            cli_args += ["--compile-db", str(args["compile_db"])]
        for flag in args.get("clang_args", []):
            cli_args += ["--arg", str(flag)]
    elif name == "mutforge_draft_spec":
        cli_args = ["draft", args["source_file"]]
        if args.get("struct_name"):
            cli_args += ["--struct", str(args["struct_name"])]
        if args.get("endian"):
            cli_args += ["--endian", str(args["endian"])]
        if args.get("compile_db"):
            cli_args += ["--compile-db", str(args["compile_db"])]
        for flag in args.get("clang_args", []):
            cli_args += ["--arg", str(flag)]
    elif name == "mutforge_validate_spec":
        cli_args = ["validate", args["spec_path"]]
        for sample in args.get("samples", []):
            cli_args += ["--sample", str(sample)]
    elif name == "mutforge_run_fuzz":
        cli_args = ["fuzz", args["binary"]]
        if args.get("spec_path"):
            cli_args += ["--spec", str(args["spec_path"])]
        time_sec = int(args.get("time_sec", 15))
        cli_args += ["--time", str(time_sec)]
        timeout = max(60, time_sec + 45)
        if args.get("corpus"):
            cli_args += ["--corpus", str(args["corpus"])]
        if args.get("out_dir"):
            cli_args += ["--out", str(args["out_dir"])]
        if args.get("overwrite"):
            cli_args += ["--overwrite"]
        if args.get("filter"):
            cli_args += ["--filter", str(args["filter"])]
    elif name == "mutforge_stuck_branches":
        cli_args = ["frontier", "--binary", args["binary"], "--profdata", args["profdata"]]
        if "min_hits" in args:
            cli_args += ["--min-hits", str(int(args["min_hits"]))]
        if "top_k" in args:
            cli_args += ["--top", str(int(args["top_k"]))]
        if args.get("filter"):
            cli_args += ["--filter", str(args["filter"])]
    elif name == "mutforge_prove_crash":
        cli_args = ["prove", "--binary", args["binary"], "--crash", args["crash_input"]]
        if args.get("minimize_out"):
            cli_args += ["--minimize", str(args["minimize_out"])]
        if args.get("emit_repro_c"):
            cli_args += ["--emit-repro", str(args["emit_repro_c"])]
        if args.get("target_fn"):
            cli_args += ["--target-fn", str(args["target_fn"])]
    elif name == "mutforge_verify_patch":
        cli_args = [
            "verify-patch",
            "--before",
            args["before_binary"],
            "--after",
            args["after_binary"],
            "--poc",
            args["poc"],
        ]
    else:
        return {"isError": True, "content": [{"type": "text", "text": f"Unknown tool: {name}"}]}

    rc, out, err, cancelled = run_cli_streaming(cli_args, timeout=timeout, req_id=req_id, progress_token=progress_token)
    if cancelled:
        return {"isError": True, "content": [{"type": "text", "text": "Request cancelled by client"}]}

    text = out.strip() if out.strip() else err.strip()
    strict_rc_tools = {
        "mutforge_extract_ir",
        "mutforge_draft_spec",
        "mutforge_validate_spec",
        "mutforge_run_fuzz",
        "mutforge_stuck_branches",
    }
    is_error = rc != 0 and (name in strict_rc_tools or not out.strip().startswith("{"))
    return {
        "isError": is_error,
        "content": [{"type": "text", "text": text or f"(exit code {rc})"}],
    }


def handle_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    req_id = msg.get("id")

    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params", {}) or {}
        meta = params.get("_meta", {}) or {}
        progress_token = meta.get("progressToken")
        try:
            result = dispatch_tool(
                params.get("name", ""),
                params.get("arguments", {}) or {},
                req_id=req_id,
                progress_token=progress_token,
            )
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
            }
    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> int:
    while True:
        if PENDING_MESSAGES:
            msg = PENDING_MESSAGES.popleft()
        else:
            line = sys.stdin.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                send_json({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}})
                continue

        resp = handle_message(msg)
        if resp is not None:
            send_json(resp)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
