#!/usr/bin/env python3
"""Zero-dependency stdio MCP server exposing the native MutForge C++20 engine.

Uses a single unbuffered raw-fd stdin reader so pipelined JSON-RPC messages and
`notifications/cancelled` never race with Python's text buffer.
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

SERVER_INFO = {"name": "mutforge-mcp", "version": "0.5.0"}
PROTOCOL_VERSION = "2024-11-05"
MAX_CANCELLED_IDS = 1024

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
        "description": "Scaffold an editable FrameSpec skeleton from a C/C++ struct extracted via Clang AST (returns spec JSON plus layout/padding/bitfield warnings).",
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
        "name": "mutforge_extract_dict",
        "description": "Extract magic bytes, string literals, and multi-byte hex/fourCC constants from C/C++ sources (and optional frontier JSON) into a LibFuzzer/AFL++ .dict file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sources": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "C/C++ source files to scan",
                },
                "frontier_json": {"type": "string", "description": "Optional frontier JSON to prioritize stuck-branch literals"},
                "out_path": {"type": "string", "description": "Optional output .dict file path"},
                "max_tokens": {"type": "integer", "description": "Maximum tokens to emit (default 256)"},
            },
        },
    },
    {
        "name": "mutforge_validate_spec",
        "description": "Strictly validate a FrameSpec JSON (rejects unknown keys, out-of-range values, and impossible min sizes), verify 16 self-roundtrip seeds, and strictly validate optional binary sample files or directories with failure clustering.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec_path": {"type": "string", "description": "Path to FrameSpec JSON file"},
                "samples": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional real binary capture files to strictly validate against the spec",
                },
                "sample_dir": {"type": "string", "description": "Optional directory of binary captures to validate with failure clustering"},
            },
            "required": ["spec_path"],
        },
    },
    {
        "name": "mutforge_inspect_sample",
        "description": "Decode a binary capture field-by-field against a FrameSpec, returning byte offsets, parsed values, and mismatches against auto-repaired length_of/count_of/checksum fields.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec_path": {"type": "string", "description": "Path to FrameSpec JSON file"},
                "sample_path": {"type": "string", "description": "Path to binary sample file"},
            },
            "required": ["spec_path", "sample_path"],
        },
    },
    {
        "name": "mutforge_repair_sample",
        "description": "Auto-repair lengths, counts, and checksums of a wire-parseable binary sample under a FrameSpec and write the repaired frame to out_path.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec_path": {"type": "string", "description": "Path to FrameSpec JSON file"},
                "sample_path": {"type": "string", "description": "Path to binary sample file"},
                "out_path": {"type": "string", "description": "Output path for the repaired binary frame"},
            },
            "required": ["spec_path", "sample_path", "out_path"],
        },
    },
    {
        "name": "mutforge_run_fuzz",
        "description": "Run a fail-closed LibFuzzer or AFL++ campaign in an isolated run directory (with fast nonce+hash runtime handshake and run.json manifest) and stream stderr progress notifications.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "engine": {"type": "string", "description": "Fuzzing engine: libfuzzer (default) or aflpp"},
                "binary": {"type": "string", "description": "Path to LibFuzzer or AFL++ target binary (optional when resume=true)"},
                "spec_path": {"type": "string", "description": "Optional FrameSpec JSON path"},
                "time_sec": {"type": "integer", "description": "Campaign duration in seconds (default 15)"},
                "corpus": {"type": "string", "description": "Optional initial seed corpus directory"},
                "auto_seed": {"type": "integer", "description": "Optional count of generated initial seeds"},
                "dict_file": {"type": "string", "description": "Optional dictionary file"},
                "jobs": {"type": "integer", "description": "Optional LibFuzzer -jobs value"},
                "workers": {"type": "integer", "description": "Optional LibFuzzer -workers value"},
                "rss_limit_mb": {"type": "integer", "description": "Optional LibFuzzer -rss_limit_mb value"},
                "timeout_per_input": {"type": "integer", "description": "Optional LibFuzzer -timeout value (sec)"},
                "afl_only": {"type": "boolean", "description": "Set AFL_CUSTOM_MUTATOR_ONLY=1 when engine=aflpp"},
                "target_args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional target argv for engine=aflpp (default ['@@'])",
                },
                "target_cwd": {"type": "string", "description": "Optional working directory for target execution"},
                "fuzzer_args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional extra raw LibFuzzer flags",
                },
                "out_dir": {"type": "string", "description": "Working directory for corpus/artifacts/logs"},
                "resume": {"type": "boolean", "description": "Resume existing run in out_dir using run.json"},
                "overwrite": {"type": "boolean", "description": "Clear managed corpus/artifacts in out_dir if present"},
                "filter": {"type": "string", "description": "Optional filename filter for coverage summary"},
            },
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
        "description": "Reproduce a crash under ASan/UBSan or fatal signal, compute normalized file:line stack hash, optionally minimize PoC (verifying stack hash stability) and emit C reproducer harness.",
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
                "target_cwd": {"type": "string", "description": "Optional working directory for target binary"},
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
                "target_cwd": {"type": "string", "description": "Optional working directory for target binaries"},
            },
            "required": ["before_binary", "after_binary", "poc"],
        },
    },
]


class StdinQueue:
    """Single unbuffered raw-fd JSON-RPC line reader eliminating Python buffer vs os.read races."""

    def __init__(self, fd: int) -> None:
        self.fd = fd
        self.eof = False
        self._buf = b""
        self.messages: deque[dict[str, Any]] = deque()
        self.protocol_errors: deque[tuple[int, str]] = deque()
        self.cancelled_ids: deque[Any] = deque(maxlen=MAX_CANCELLED_IDS)
        os.set_blocking(self.fd, False)

    def has_cancelled(self, req_id: Any) -> bool:
        return req_id is not None and req_id in self.cancelled_ids

    def consume_cancelled(self, req_id: Any) -> bool:
        if req_id is None:
            return False
        try:
            self.cancelled_ids.remove(req_id)
            return True
        except ValueError:
            return False

    def _drain_lines(self) -> None:
        while b"\n" in self._buf:
            raw_line, self._buf = self._buf.split(b"\n", 1)
            text = raw_line.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                msg = json.loads(text)
            except json.JSONDecodeError as exc:
                self.protocol_errors.append((-32700, str(exc)))
                continue
            if not isinstance(msg, dict):
                self.protocol_errors.append((-32600, "Invalid Request: expected JSON object"))
                continue
            method = msg.get("method")
            if msg.get("jsonrpc") == "2.0" and method == "notifications/cancelled":
                params = msg.get("params")
                if isinstance(params, dict):
                    cid = params.get("requestId")
                    if isinstance(cid, (str, int)) and not isinstance(cid, bool):
                        if cid not in self.cancelled_ids:
                            self.cancelled_ids.append(cid)
            else:
                self.messages.append(msg)

    def read_nonblocking(self) -> None:
        if self.eof:
            return
        while True:
            try:
                chunk = os.read(self.fd, 65536)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                self.eof = True
                break
            if not chunk:
                self.eof = True
                if self._buf.strip():
                    self._buf += b"\n"
                    self._drain_lines()
                break
            self._buf += chunk
            self._drain_lines()

    def next_message(self) -> tuple[dict[str, Any] | None, tuple[int, str] | None]:
        while True:
            if self.protocol_errors:
                return None, self.protocol_errors.popleft()
            if self.messages:
                return self.messages.popleft(), None
            if self.eof:
                return None, None
            select.select([self.fd], [], [])
            self.read_nonblocking()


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


def _req_str(args: dict[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str) or not val:
        raise ValueError(f"argument '{key}' must be a non-empty string")
    return val


def _opt_str(args: dict[str, Any], key: str) -> str | None:
    if key not in args or args[key] is None:
        return None
    val = args[key]
    if not isinstance(val, str):
        raise ValueError(f"argument '{key}' must be a string")
    return val if val else None


def _opt_int(
    args: dict[str, Any],
    key: str,
    default: int | None = None,
    minimum: int | None = None,
) -> int | None:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"argument '{key}' must be an integer")
    if minimum is not None and val < minimum:
        raise ValueError(f"argument '{key}' must be >= {minimum}")
    return val


def _opt_bool(args: dict[str, Any], key: str, default: bool = False) -> bool:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if not isinstance(val, bool):
        raise ValueError(f"argument '{key}' must be a boolean")
    return val


def _opt_str_list(args: dict[str, Any], key: str) -> list[str]:
    if key not in args or args[key] is None:
        return []
    val = args[key]
    if not isinstance(val, list):
        raise ValueError(f"argument '{key}' must be an array of strings")
    out: list[str] = []
    for idx, item in enumerate(val):
        if not isinstance(item, str) or not item:
            raise ValueError(f"argument '{key}[{idx}]' must be a non-empty string")
        out.append(item)
    return out


def compute_fuzz_timeout(args: dict[str, Any]) -> int:
    """Scale MCP outer timeout with multi-job waves, matching MutForge CLI's wave model."""
    time_sec = _opt_int(args, "time_sec", 15, minimum=1)
    jobs = _opt_int(args, "jobs", 1, minimum=1)
    workers = _opt_int(args, "workers", 0, minimum=0)
    assert time_sec is not None and jobs is not None and workers is not None
    for s in _opt_str_list(args, "fuzzer_args"):
        if s.startswith("-jobs="):
            try:
                parsed = int(s[6:])
                if parsed >= 1:
                    jobs = parsed
            except ValueError:
                pass
        elif s.startswith("-workers="):
            try:
                parsed = int(s[9:])
                if parsed >= 1:
                    workers = parsed
            except ValueError:
                pass
    eff_workers = workers if workers > 0 else 1
    waves = (jobs + eff_workers - 1) // eff_workers
    return max(60, waves * time_sec + max(45, waves * 10 + 30))


def terminate_process_group_gracefully(proc: subprocess.Popen[bytes]) -> None:
    """Send SIGTERM first so mutforge forwards SIGKILL to its child fuzzer group, then escalate if needed."""
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + 1.5
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.05)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_cli_streaming(
    args: list[str],
    stdin_q: StdinQueue,
    timeout: int = 120,
    req_id: Any = None,
    progress_token: Any = None,
) -> tuple[int, str, str, bool]:
    # Check if a pipelined cancellation already arrived in the same read batch.
    stdin_q.read_nonblocking()
    if stdin_q.consume_cancelled(req_id):
        return -1, "", "", True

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

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stderr_line_buf = b""
    progress_step = 0
    cancelled = False
    deadline = time.monotonic() + timeout
    open_fds = {out_fd, err_fd}

    try:
        while open_fds:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                terminate_process_group_gracefully(proc)
                proc.wait()
                raise subprocess.TimeoutExpired([binary, *args], timeout)

            watch = list(open_fds)
            if not stdin_q.eof:
                watch.append(stdin_q.fd)
            ready, _, _ = select.select(watch, [], [], min(0.2, remaining))

            for fd in ready:
                if fd == out_fd:
                    try:
                        chunk = os.read(out_fd, 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        open_fds.discard(out_fd)
                    else:
                        stdout_chunks.append(chunk)
                elif fd == err_fd:
                    try:
                        chunk = os.read(err_fd, 65536)
                    except BlockingIOError:
                        continue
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
                elif fd == stdin_q.fd:
                    stdin_q.read_nonblocking()
                    if stdin_q.consume_cancelled(req_id):
                        cancelled = True
                        terminate_process_group_gracefully(proc)
    finally:
        proc.stdout.close()
        proc.stderr.close()

    rc = proc.wait()
    return (
        rc,
        b"".join(stdout_chunks).decode("utf-8", errors="replace"),
        b"".join(stderr_chunks).decode("utf-8", errors="replace"),
        cancelled,
    )


def dispatch_tool(
    name: str,
    args: dict[str, Any],
    stdin_q: StdinQueue,
    req_id: Any = None,
    progress_token: Any = None,
) -> dict[str, Any] | None:
    cli_args: list[str]
    timeout = 120

    if name == "mutforge_extract_ir":
        cli_args = ["extract", _req_str(args, "source_file")]
        symbol = _opt_str(args, "symbol")
        if symbol:
            cli_args += ["--symbol", symbol]
        compile_db = _opt_str(args, "compile_db")
        if compile_db:
            cli_args += ["--compile-db", compile_db]
        for flag in _opt_str_list(args, "clang_args"):
            cli_args += ["--arg", flag]
    elif name == "mutforge_draft_spec":
        cli_args = ["draft", _req_str(args, "source_file")]
        struct_name = _opt_str(args, "struct_name")
        if struct_name:
            cli_args += ["--struct", struct_name]
        endian = _opt_str(args, "endian")
        if endian:
            cli_args += ["--endian", endian]
        compile_db = _opt_str(args, "compile_db")
        if compile_db:
            cli_args += ["--compile-db", compile_db]
        for flag in _opt_str_list(args, "clang_args"):
            cli_args += ["--arg", flag]
    elif name == "mutforge_extract_dict":
        sources = _opt_str_list(args, "sources")
        frontier_json = _opt_str(args, "frontier_json")
        if not sources and not frontier_json:
            raise ValueError("mutforge_extract_dict requires at least one of 'sources' or 'frontier_json'")
        cli_args = ["dict", *sources]
        if frontier_json:
            cli_args += ["--frontier", frontier_json]
        out_path = _opt_str(args, "out_path")
        if out_path:
            cli_args += ["-o", out_path]
        max_tokens = _opt_int(args, "max_tokens", minimum=1)
        if max_tokens is not None:
            cli_args += ["--max-tokens", str(max_tokens)]
    elif name == "mutforge_validate_spec":
        cli_args = ["validate", _req_str(args, "spec_path")]
        for sample in _opt_str_list(args, "samples"):
            cli_args += ["--sample", sample]
        sample_dir = _opt_str(args, "sample_dir")
        if sample_dir:
            cli_args += ["--sample-dir", sample_dir]
    elif name == "mutforge_inspect_sample":
        cli_args = ["inspect", _req_str(args, "spec_path"), _req_str(args, "sample_path"), "--json"]
    elif name == "mutforge_repair_sample":
        cli_args = [
            "inspect",
            _req_str(args, "spec_path"),
            _req_str(args, "sample_path"),
            "--repair",
            _req_str(args, "out_path"),
            "--json",
        ]
    elif name == "mutforge_run_fuzz":
        cli_args = ["fuzz"]
        binary = _opt_str(args, "binary")
        resume = _opt_bool(args, "resume", False)
        if binary:
            cli_args.append(binary)
        elif not resume:
            raise ValueError("argument 'binary' must be a non-empty string")
        engine = _opt_str(args, "engine")
        if engine:
            cli_args += ["--engine", engine]
        spec_path = _opt_str(args, "spec_path")
        if spec_path:
            cli_args += ["--spec", spec_path]
        time_sec = _opt_int(args, "time_sec", 15, minimum=1)
        assert time_sec is not None
        cli_args += ["--time", str(time_sec)]
        timeout = compute_fuzz_timeout(args)
        corpus = _opt_str(args, "corpus")
        if corpus:
            cli_args += ["--corpus", corpus]
        auto_seed = _opt_int(args, "auto_seed", minimum=0)
        if auto_seed is not None:
            cli_args += ["--auto-seed", str(auto_seed)]
        dict_file = _opt_str(args, "dict_file")
        if dict_file:
            cli_args += ["--dict", dict_file]
        jobs = _opt_int(args, "jobs", minimum=1)
        if jobs is not None:
            cli_args += ["--jobs", str(jobs)]
        workers = _opt_int(args, "workers", minimum=0)
        if workers is not None:
            cli_args += ["--workers", str(workers)]
        rss_limit_mb = _opt_int(args, "rss_limit_mb", minimum=0)
        if rss_limit_mb is not None:
            cli_args += ["--rss-limit-mb", str(rss_limit_mb)]
        timeout_per_input = _opt_int(args, "timeout_per_input", minimum=0)
        if timeout_per_input is not None:
            cli_args += ["--timeout-per-input", str(timeout_per_input)]
        if _opt_bool(args, "afl_only", False):
            cli_args += ["--afl-only"]
        for targ in _opt_str_list(args, "target_args"):
            cli_args += ["--target-arg", targ]
        target_cwd = _opt_str(args, "target_cwd")
        if target_cwd:
            cli_args += ["--target-cwd", target_cwd]
        for flag in _opt_str_list(args, "fuzzer_args"):
            cli_args += ["--fuzzer-arg", flag]
        out_dir = _opt_str(args, "out_dir")
        if out_dir:
            cli_args += ["--out", out_dir]
        if resume:
            cli_args += ["--resume"]
        if _opt_bool(args, "overwrite", False):
            cli_args += ["--overwrite"]
        filter_str = _opt_str(args, "filter")
        if filter_str:
            cli_args += ["--filter", filter_str]
    elif name == "mutforge_stuck_branches":
        cli_args = ["frontier", "--binary", _req_str(args, "binary"), "--profdata", _req_str(args, "profdata")]
        min_hits = _opt_int(args, "min_hits", minimum=0)
        if min_hits is not None:
            cli_args += ["--min-hits", str(min_hits)]
        top_k = _opt_int(args, "top_k", minimum=1)
        if top_k is not None:
            cli_args += ["--top", str(top_k)]
        filter_str = _opt_str(args, "filter")
        if filter_str:
            cli_args += ["--filter", filter_str]
    elif name == "mutforge_prove_crash":
        cli_args = ["prove", "--binary", _req_str(args, "binary"), "--crash", _req_str(args, "crash_input")]
        minimize_out = _opt_str(args, "minimize_out")
        if minimize_out:
            cli_args += ["--minimize", minimize_out]
        emit_repro_c = _opt_str(args, "emit_repro_c")
        if emit_repro_c:
            cli_args += ["--emit-repro", emit_repro_c]
        target_fn = _opt_str(args, "target_fn")
        if target_fn:
            cli_args += ["--target-fn", target_fn]
        target_cwd = _opt_str(args, "target_cwd")
        if target_cwd:
            cli_args += ["--target-cwd", target_cwd]
    elif name == "mutforge_verify_patch":
        cli_args = [
            "verify-patch",
            "--before",
            _req_str(args, "before_binary"),
            "--after",
            _req_str(args, "after_binary"),
            "--poc",
            _req_str(args, "poc"),
        ]
        target_cwd = _opt_str(args, "target_cwd")
        if target_cwd:
            cli_args += ["--target-cwd", target_cwd]
    else:
        return {"isError": True, "content": [{"type": "text", "text": f"Unknown tool: {name}"}]}

    rc, out, err, cancelled = run_cli_streaming(
        cli_args, stdin_q=stdin_q, timeout=timeout, req_id=req_id, progress_token=progress_token
    )
    if cancelled:
        # Per MCP Cancellation spec (2025-03-26), do not emit a response for a cancelled request.
        return None

    text = out.strip() if out.strip() else err.strip()
    strict_rc_tools = {
        "mutforge_extract_ir",
        "mutforge_draft_spec",
        "mutforge_extract_dict",
        "mutforge_validate_spec",
        "mutforge_repair_sample",
        "mutforge_run_fuzz",
        "mutforge_stuck_branches",
    }
    is_error = rc != 0 and (name in strict_rc_tools or not out.strip().startswith("{"))
    content: list[dict[str, Any]] = [{"type": "text", "text": text or f"(exit code {rc})"}]
    # Preserve draft layout/padding/bitfield warnings emitted to stderr alongside stdout JSON.
    if name == "mutforge_draft_spec" and out.strip() and err.strip():
        content.append({"type": "text", "text": err.strip()})
    return {"isError": is_error, "content": content}


def handle_message(msg: dict[str, Any], stdin_q: StdinQueue) -> dict[str, Any] | None:
    has_id = "id" in msg
    req_id = msg.get("id")
    if msg.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"},
        }
    if req_id is not None and (isinstance(req_id, bool) or not isinstance(req_id, (str, int))):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: id must be string, integer, or null"},
        }
    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: method must be a non-empty string"},
        }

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
        raw_params = msg.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }
        params = raw_params or {}
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: tool name must be a non-empty string"},
            }
        raw_args = params.get("arguments")
        if raw_args is not None and not isinstance(raw_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: arguments must be an object"},
            }
        raw_meta = params.get("_meta")
        progress_token = raw_meta.get("progressToken") if isinstance(raw_meta, dict) else None
        try:
            result = dispatch_tool(
                tool_name,
                raw_args or {},
                stdin_q=stdin_q,
                req_id=req_id,
                progress_token=progress_token,
            )
            if result is None:
                return None
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
            }
    if not has_id:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> int:
    stdin_q = StdinQueue(sys.stdin.fileno())
    while True:
        msg, proto_err = stdin_q.next_message()
        if proto_err is not None:
            code, err_msg = proto_err
            send_json({"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": err_msg}})
            continue
        if msg is None:
            break
        resp = handle_message(msg, stdin_q)
        if resp is not None:
            send_json(resp)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
