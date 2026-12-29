#!/usr/bin/env python3
"""Zero-dependency stdio MCP server exposing MutForge's 4 high-level workflows.

For lowest token overhead, prefer the CLI-first Agent Skill (`contrib/agent/skills/mutforge-fuzz/SKILL.md`).
"""

from __future__ import annotations

import errno
import json
import os
import select
import shutil
import signal
import subprocess
import sys
import time
from collections import deque
from typing import Any

SERVER_INFO = {"name": "mutforge-mcp", "version": "0.8.0"}
PROTOCOL_VERSION = "2024-11-05"
MAX_CANCELLED_IDS = 1024

TOOLS: list[dict[str, Any]] = [
    {
        "name": "mutforge_forge_spec",
        "description": "Infer a FrameSpec from samples/.pcap, scan C/C++ AST/dict, validate a spec, or inspect/repair a sample.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "infer", "scan", "validate", "inspect", "repair", "seed"],
                    "description": "Spec operation to perform",
                },
                "spec_path": {"type": "string", "description": "FrameSpec path or built-in short name"},
                "input_path": {"type": "string", "description": "Sample file, directory, .pcap/.pcapng, or C/C++ source"},
                "out_path": {"type": "string", "description": "Optional output file or directory"},
                "symbol": {"type": "string", "description": "Optional C/C++ function name for action=scan"},
                "struct_name": {"type": "string", "description": "Optional struct name for action=scan"},
                "dict_mode": {"type": "boolean", "description": "Extract .dict tokens when action=scan"},
                "port": {"type": "integer", "description": "Optional TCP/UDP port filter for .pcap/.pcapng"},
                "proto": {"type": "string", "description": "Optional udp|tcp filter for .pcap/.pcapng"},
                "count": {"type": "integer", "description": "Seed count for action=seed"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "mutforge_run_fuzz",
        "description": "Run a LibFuzzer or AFL++ campaign (optionally with --evolve closed-loop frontier feedback).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string", "description": "Target fuzzer binary"},
                "engine": {"type": "string", "description": "libfuzzer (default) or aflpp"},
                "spec_path": {"type": "string", "description": "FrameSpec path or built-in short name"},
                "time_sec": {"type": "integer", "description": "Time budget per run/wave in seconds"},
                "corpus": {"type": "string", "description": "Optional initial seed directory"},
                "out_dir": {"type": "string", "description": "Output run directory"},
                "filter": {"type": "string", "description": "Optional coverage filename substring filter"},
                "evolve": {"type": "boolean", "description": "Enable multi-wave closed-loop frontier evolution"},
                "waves": {"type": "integer", "description": "Number of evolution waves (default 4)"},
                "resume": {"type": "boolean", "description": "Resume existing run in out_dir"},
                "overwrite": {"type": "boolean", "description": "Overwrite managed outputs in out_dir"},
            },
        },
    },
    {
        "name": "mutforge_analyze_frontier",
        "description": "Analyze merged .profdata via llvm-cov to rank stuck branches with blocker hints and extracted literals.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string", "description": "Coverage-instrumented binary"},
                "profdata": {"type": "string", "description": "Merged .profdata path"},
                "top": {"type": "integer", "description": "Maximum branches to return (default 10)"},
                "min_hits": {"type": "integer", "description": "Minimum taken-side hits (default 5)"},
                "filter": {"type": "string", "description": "Optional filename substring filter"},
            },
            "required": ["binary", "profdata"],
        },
    },
    {
        "name": "mutforge_prove_and_verify",
        "description": "Verify/minimize a crash (with optional --bundle) or double-verify a patch against a PoC and regression corpus.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["prove", "verify"]},
                "binary": {"type": "string", "description": "Target binary for action=prove"},
                "before": {"type": "string", "description": "Vulnerable binary for action=verify"},
                "after": {"type": "string", "description": "Patched binary for action=verify"},
                "input_path": {"type": "string", "description": "Crash/PoC file path"},
                "spec_path": {"type": "string", "description": "Optional FrameSpec for structure-aware minimization"},
                "stdin": {"type": "boolean", "description": "Feed input on stdin"},
                "target_args": {"type": "array", "items": {"type": "string"}, "description": "Target argv (@@ placeholder)"},
                "bundle_dir": {"type": "string", "description": "Emit evidence bundle directory for action=prove"},
                "corpus_dir": {"type": "string", "description": "Regression corpus directory for action=verify"},
                "runs": {"type": "integer", "description": "Determinism check runs (default 5)"},
            },
            "required": ["action", "input_path"],
        },
    },
]

_CANCELLED_IDS: deque[Any] = deque()
_CANCELLED_SET: set[Any] = set()
_PENDING_MSGS: deque[dict[str, Any]] = deque()
_STDIN_BUF = b""
_STDIN_EOF = False


def _find_mutforge_bin() -> str:
    env_bin = os.environ.get("MUTFORGE_BIN")
    if env_bin:
        return env_bin
    found = shutil.which("mutforge")
    if found:
        return found
    return "mutforge"


def _send(msg: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(msg, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _record_cancelled(req_id: Any) -> None:
    if req_id in _CANCELLED_SET:
        return
    if len(_CANCELLED_IDS) >= MAX_CANCELLED_IDS:
        old = _CANCELLED_IDS.popleft()
        _CANCELLED_SET.discard(old)
    _CANCELLED_IDS.append(req_id)
    _CANCELLED_SET.add(req_id)


def _poll_stdin(timeout: float = 0.0) -> list[dict[str, Any]]:
    global _STDIN_BUF, _STDIN_EOF
    msgs: list[dict[str, Any]] = []
    if _STDIN_EOF:
        return msgs
    try:
        rlist, _, _ = select.select([0], [], [], timeout)
    except (OSError, ValueError):
        return msgs
    if not rlist:
        return msgs
    try:
        chunk = os.read(0, 65536)
    except OSError as e:
        if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
            return msgs
        _STDIN_EOF = True
        return msgs
    if not chunk:
        _STDIN_EOF = True
        return msgs
    _STDIN_BUF += chunk
    while b"\n" in _STDIN_BUF:
        raw, _STDIN_BUF = _STDIN_BUF.split(b"\n", 1)
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(obj, dict):
            if obj.get("method") == "notifications/cancelled":
                params = obj.get("params") or {}
                if isinstance(params, dict) and "requestId" in params:
                    _record_cancelled(params["requestId"])
            else:
                msgs.append(obj)
    return msgs


def _expect_str(args: dict[str, Any], key: str, required: bool = False) -> str | None:
    val = args.get(key)
    if val is None:
        if required:
            raise ValueError(f"missing required string argument: {key}")
        return None
    if not isinstance(val, str):
        raise ValueError(f"argument '{key}' must be a string")
    return val


def _expect_int(args: dict[str, Any], key: str) -> int | None:
    val = args.get(key)
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"argument '{key}' must be an integer")
    return val


def _expect_bool(args: dict[str, Any], key: str) -> bool:
    val = args.get(key)
    if val is None:
        return False
    if not isinstance(val, bool):
        raise ValueError(f"argument '{key}' must be a boolean")
    return val


def _expect_str_list(args: dict[str, Any], key: str) -> list[str]:
    val = args.get(key)
    if val is None:
        return []
    if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
        raise ValueError(f"argument '{key}' must be an array of strings")
    return val


def _build_argv(tool: str, args: dict[str, Any]) -> tuple[list[str], int]:
    if not isinstance(args, dict):
        raise ValueError("arguments must be an object")
    mf = _find_mutforge_bin()

    if tool == "mutforge_forge_spec":
        action = _expect_str(args, "action", required=True)
        if action == "list":
            return [mf, "spec", "list", "--json"], 30
        if action == "infer":
            inp = _expect_str(args, "input_path", required=True)
            argv = [mf, "spec", "infer", inp]
            if (p := _expect_int(args, "port")) is not None:
                argv += ["--port", str(p)]
            if (pr := _expect_str(args, "proto")):
                argv += ["--proto", pr]
            if (out := _expect_str(args, "out_path")):
                argv += ["-o", out]
            return argv, 60
        if action == "scan":
            inp = _expect_str(args, "input_path", required=True)
            argv = [mf, "spec", "scan", inp]
            if _expect_bool(args, "dict_mode"):
                argv.append("--dict")
            if (sym := _expect_str(args, "symbol")):
                argv += ["--symbol", sym]
            if (st := _expect_str(args, "struct_name")):
                argv += ["--struct", st]
            if (out := _expect_str(args, "out_path")):
                argv += ["-o", out]
            return argv, 60
        if action == "validate":
            sp = _expect_str(args, "spec_path", required=True)
            argv = [mf, "spec", "validate", sp]
            if (inp := _expect_str(args, "input_path")):
                argv += ["--sample-dir" if os.path.isdir(inp) else "--sample", inp]
            return argv, 60
        if action == "inspect":
            sp = _expect_str(args, "spec_path", required=True)
            inp = _expect_str(args, "input_path", required=True)
            return [mf, "spec", "inspect", sp, inp, "--json"], 30
        if action == "repair":
            sp = _expect_str(args, "spec_path", required=True)
            inp = _expect_str(args, "input_path", required=True)
            out = _expect_str(args, "out_path", required=True)
            return [mf, "spec", "repair", sp, inp, "-o", out], 30
        if action == "seed":
            sp = _expect_str(args, "spec_path", required=True)
            out = _expect_str(args, "out_path", required=True)
            argv = [mf, "spec", "seed", sp, "-o", out]
            if (cnt := _expect_int(args, "count")) is not None:
                argv += ["--count", str(cnt)]
            return argv, 60
        raise ValueError(f"unsupported action for mutforge_forge_spec: {action}")

    if tool == "mutforge_run_fuzz":
        argv = [mf, "fuzz"]
        resume = _expect_bool(args, "resume")
        if (b := _expect_str(args, "binary")):
            argv.append(b)
        elif not resume:
            raise ValueError("missing required string argument: binary")
        if (eng := _expect_str(args, "engine")):
            argv += ["--engine", eng]
        if (sp := _expect_str(args, "spec_path")):
            argv += ["--spec", sp]
        t_sec = _expect_int(args, "time_sec") or 15
        argv += ["--time", str(t_sec)]
        if (corpus := _expect_str(args, "corpus")):
            argv += ["--corpus", corpus]
        if (out := _expect_str(args, "out_dir")):
            argv += ["--out", out]
        if (flt := _expect_str(args, "filter")):
            argv += ["--filter", flt]
        evolve = _expect_bool(args, "evolve")
        waves = _expect_int(args, "waves") or (4 if evolve else 1)
        if evolve:
            argv += ["--evolve", "--waves", str(waves), "--wave-time", str(t_sec)]
        if resume:
            argv.append("--resume")
        if _expect_bool(args, "overwrite"):
            argv.append("--overwrite")
        argv.append("--json")
        return argv, max(90, t_sec * max(1, waves) + 90)

    if tool == "mutforge_analyze_frontier":
        b = _expect_str(args, "binary", required=True)
        pd = _expect_str(args, "profdata", required=True)
        argv = [mf, "frontier", "--binary", b, "--profdata", pd]
        if (top := _expect_int(args, "top")) is not None:
            argv += ["--top", str(top)]
        if (mh := _expect_int(args, "min_hits")) is not None:
            argv += ["--min-hits", str(mh)]
        if (flt := _expect_str(args, "filter")):
            argv += ["--filter", flt]
        return argv, 60

    if tool == "mutforge_prove_and_verify":
        action = _expect_str(args, "action", required=True)
        inp = _expect_str(args, "input_path", required=True)
        if action == "prove":
            b = _expect_str(args, "binary", required=True)
            argv = [mf, "prove", b, inp, "--json"]
            if (sp := _expect_str(args, "spec_path")):
                argv += ["--spec", sp]
            if _expect_bool(args, "stdin"):
                argv.append("--stdin")
            if (bd := _expect_str(args, "bundle_dir")):
                argv += ["--bundle", bd]
            if (runs := _expect_int(args, "runs")) is not None:
                argv += ["--runs", str(runs)]
            targs = _expect_str_list(args, "target_args")
            if targs:
                argv += ["--"] + targs
            return argv, 120
        if action == "verify":
            bef = _expect_str(args, "before", required=True)
            aft = _expect_str(args, "after", required=True)
            argv = [mf, "verify", bef, aft, inp, "--json"]
            if _expect_bool(args, "stdin"):
                argv.append("--stdin")
            if (cd := _expect_str(args, "corpus_dir")):
                argv += ["--corpus", cd]
            targs = _expect_str_list(args, "target_args")
            if targs:
                argv += ["--"] + targs
            return argv, 120
        raise ValueError(f"unsupported action for mutforge_prove_and_verify: {action}")

    raise ValueError(f"unknown tool: {tool}")


def _run_cli(argv: list[str], timeout_sec: int, req_id: Any, progress_token: Any) -> tuple[int, str, str, bool]:
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    deadline = time.monotonic() + timeout_sec
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    open_fds = [proc.stdout.fileno(), proc.stderr.fileno()]
    cancelled = False

    while open_fds:
        for msg in _poll_stdin(0.0):
            _PENDING_MSGS.append(msg)
        if req_id in _CANCELLED_SET:
            cancelled = True
            os.killpg(proc.pid, signal.SIGKILL)
            break
        if time.monotonic() > deadline:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
            return 124, b"".join(stdout_chunks).decode("utf-8", "replace"), "timeout", False
        rlist, _, _ = select.select(open_fds, [], [], 0.1)
        for fd in rlist:
            data = os.read(fd, 8192)
            if not data:
                open_fds.remove(fd)
                continue
            if fd == proc.stdout.fileno():
                stdout_chunks.append(data)
            else:
                stderr_chunks.append(data)
                if progress_token is not None:
                    _send(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": {
                                "progressToken": progress_token,
                                "progress": 1,
                                "message": data.decode("utf-8", "replace").strip()[:240],
                            },
                        }
                    )
    rc = proc.wait(timeout=5)
    return (
        rc,
        b"".join(stdout_chunks).decode("utf-8", "replace"),
        b"".join(stderr_chunks).decode("utf-8", "replace"),
        cancelled,
    )


def _handle_request(req: dict[str, Any]) -> None:
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}

    if method == "initialize":
        _send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": SERVER_INFO,
                },
            }
        )
        return
    if method == "notifications/initialized":
        return
    if method == "ping":
        _send({"jsonrpc": "2.0", "id": req_id, "result": {}})
        return
    if method == "tools/list":
        _send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
        return
    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments", {})
        meta = params.get("_meta") or {}
        ptok = meta.get("progressToken") if isinstance(meta, dict) else None
        try:
            argv, timeout_sec = _build_argv(name, args)
        except ValueError as e:
            _send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(e)}})
            return
        rc, out, err, cancelled = _run_cli(argv, timeout_sec, req_id, ptok)
        if cancelled:
            return
        text = out if out.strip() else err
        _send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": rc != 0,
                },
            }
        )
        return
    if req_id is not None:
        _send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"method not found: {method}"}})


def main() -> int:
    while True:
        if _PENDING_MSGS:
            _handle_request(_PENDING_MSGS.popleft())
            continue
        if _STDIN_EOF:
            break
        for msg in _poll_stdin(0.2):
            _PENDING_MSGS.append(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
