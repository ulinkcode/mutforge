# Architecture

MutForge separates offline protocol/coverage analysis (CLI or optional MCP) from native C++20 mutation inside the fuzzing loop.

```mermaid
flowchart LR
    Spec["FrameSpec JSON / PCAP / C Struct"] --> Engine["mutforge::engine (PIC, zero-dep)"]
    Engine --> Core["mutforge::core (CLI analysis & prover)"]
    Engine --> FuzzerRT["mutforge::fuzzer_rt (LibFuzzer)"]
    Engine --> AflSO["mutforge::afl (libmutforge_afl.so)"]
    FuzzerRT --> Target["Instrumented Target (ASan/UBSan)"]
    AflSO --> Target
    Target --> Core
```

## Library Layering

- **`mutforge::engine`** (compiled once as PIC static library): zero-dependency runtime engine (`json.cpp`, `checksum.cpp`, `frame_spec_parse.cpp`, `frame_wire.cpp`, `frame_validate.cpp`, `frame_v3.cpp`, `mutator.cpp`). Hosts `register_embedded_spec()` and `resolve_builtin_spec_path()`, links `Threads::Threads PUBLIC`, and is shared by `mutforge::core`, `mutforge::fuzzer_rt`, and `mutforge::afl` (`libmutforge_afl.so`) without duplicate compilation or ODR conflicts.
- **`mutforge::core`** (PIC static library): links `PUBLIC mutforge::engine` and adds private POSIX process control (`src/process.hpp` / `process.cpp`), `llvm-cov` frontier analysis (`cov_frontier.cpp`), sanitizer crash proving & evidence bundles (`crash_prover.cpp`), Clang AST extraction (`proto_extract.cpp`), zero-dep PCAP/PCAPNG reading (`pcap_reader.cpp`, incl. SLL2 `276` & SocketCAN `227`), statistical format inference (`sample_infer.cpp`), and frontier-driven overlay synthesis (`evolve.cpp`).
- **`mutforge::fuzzer_rt`** (PIC static library): links `PUBLIC mutforge::engine` and exports `LLVMFuzzerCustomMutator` / `LLVMFuzzerCustomCrossOver` (`fuzzer_bridge.cpp`) with `try/catch` ABI boundaries, linker `-Wl,-u` retention flags, deterministic splice fallback when unconfigured, eager fail-closed startup loading for `MUTFORGE_SPEC` (supporting built-in short names), `MUTFORGE_STATS_PER_PID=1` suffix support, and per-PID atomic SHA-256 handshakes (`src/handshake_internal.hpp`).
- **`mutforge::afl` (`libmutforge_afl.so` / `.dylib`)**: shared library implementing the AFL++ custom mutator C ABI (`afl_bridge.cpp`: `afl_custom_init`, `afl_custom_fuzz`, `afl_custom_havoc_mutation_probability`, `afl_custom_havoc_mutation`, `afl_custom_post_process` [opt-in via `MUTFORGE_AFL_POST_PROCESS=1`], `afl_custom_splice_optout`, `afl_custom_queue_new_entry` [FNV-1a attribution verification], `afl_custom_deinit`) with an internal `afl_raw_mutate` callback activating Arm 2, periodic `out_buf` shrinking, `try/catch` ABI boundaries, atomic stats flushing, and shared SHA-256 handshake reporting.

## Core Modules

- `json.{hpp,cpp}`: RFC-8259 parser/serializer using `std::variant` with distinct `int64_t` and `uint64_t` slots, constrained `std::integral` constructors (clean across Linux LP64 and AppleClang macOS arm64), strict integer conversion, depth limit (`256`), and trailing-token rejection.
- `checksum.{hpp,cpp}`: table-accelerated `crc32_ieee` (slice-by-8), `crc16_modbus` (slice-by-4), deferred-modulo `adler32`, `sum16`, `inet_csum16`, `xor8`, and FIPS 180-4 `sha256_hex` / `sha256_file_hex`.
- `frame_spec.hpp` + `frame_internal.hpp` + `frame_spec_parse.cpp` / `frame_wire.cpp` / `frame_validate.cpp` / `frame_v3.cpp`:
  - Public `FrameSpec` / `FieldSpec` are pure declarative value types supporting v1–v3 primitives (`cstring`, `varint`, `count_of`, `repeat`, `struct`/`$defs`/`ref` with a `4096` total expanded-field DAG budget, `align`, `offset_of`, `json_block`, `transform: "zlib"`, and experimental `mode: "session"`).
  - Single-frame wire helpers (`parse_frame`, `serialize_frame`, `inspect_frame`) reject `FrameMode::Session` explicitly with `std::runtime_error`; `repeat` `count_field` guards against zero-byte item amplification (`target_cnt > input.size() + 64` or `> 64` consecutive zero-byte items).
  - Private `internal::CompiledSpec` pre-resolves cross-field references, `trailing_fixed_bytes`, `is_inplace_safe` guards (excluding discriminators and `length_field`/`count_field` constraints), `checksum_cover_mask`, `switch` O(1) lookup tables, dense `global_field_id`s, and nested/session plans.
  - 3-pass serializer (`Pass 1`: emission & chunk checksums; `Pass 2`: reverse-order `count_of`/`offset_of`/`length_of` with varint offset shifting & `bitfield` repair using ISO C++20 saturating arithmetic; `Pass 3`: frame checksums).
  - `SpanTape` linear wire scanner for zero-allocation in-place leaf mutation when safe.
- `mutator.{hpp,cpp}`: thread-safe Pimpl-encapsulated `StructureMutator` (safe no-op guards on moved-from objects and zero-length `memcpy`) with `SpanTape` fast path, atomic `OH-CRA` field-gain attribution (512B head+tail hash, O(1) direct-mapped recent table), 3-arm `D-UCB` scheduler with cached scores, failed-arm pull accounting, and strict `raw_fallback_percent` cap on zero-gain plateaus, `MutatorOverlay` support wired across both Arm 0 and Arm 1 (including `extra_dict_tokens_hex`), expanded 8/16/32/64-bit `kInterestingUints`, dictionary injection, recursive `crossover()`, and fast `repair()`.
- `pcap_reader.cpp` + `sample_infer.cpp`: zero-dep `.pcap`/`.pcapng` reader and statistical inferrer detecting magic bytes, enums, `length_of`, and trailing checksums (including 4-byte `adler32`).
- `evolve.{hpp,cpp}`: synthesizes `wave_<k>_overlay.json` (with hex-encoded binary tokens) and `wave_<k>.dict` from stuck `llvm-cov` frontier branches.
- `process.{hpp,cpp}`: POSIX `fork` + `execvp` (no shell), pre-fork `argv`/`envp` setup (async-signal-safe child), `EINTR`-safe `FD_CLOEXEC` exec-status pipe, deadline-aware `WNOHANG` reaping, and process-group signal forwarding.
- `proto_extract.{hpp,cpp}`: Clang JSON AST extractor with optional `compile_commands.json` support.
- `cov_frontier.{hpp,cpp}`: `llvm-cov export` analyzer ranking stuck one-sided frontier branches with `blocker_hint`, `extracted_literals`, and `extracted_numbers`.
- `crash_prover.{hpp,cpp}`: supports `argv[1]`, `--stdin`, and `-- <args @@>`; classifies outcomes strictly (`clean_exit`, `sanitizer_crash`, `signal_crash`, `timeout`, `launch_error`, `nonzero_exit`); computes normalized stack hashes; runs structure-aware minimization before `ddmin`; emits path-redacted `--bundle` packages (`min_poc.bin`, shell-quoted `repro.sh` / standalone `repro.c`, `evidence.json`, `verify.sh`, `advisory.md`); verifies patches with optional `--corpus` regression checks (`PatchStatus::Regression`).
- `src/cli/` + `src/main.cpp`: 6-verb CLI (`mutate`, `fuzz`/`run`, `prove`, `verify`/`verify-patch`, `spec`, `setup`: `build|init|doctor`) preserving legacy subcommands (`frontier`, `bench`, `init`, `extract`, `draft`, `dict`, `validate`, `inspect`, `seed`, `verify-patch`), consistent `--json` support, SHA-256 `run.json` manifests, `--resume`, multi-job `.profraw` merging, and LibFuzzer/AFL++ runners.
- Optional integrations (`contrib/agent/`, excluded from core install): `contrib/agent/mcp/mutforge_mcp.py` (stdlib-only JSON-RPC 2.0 stdio server exposing 4 high-level tools: `mutforge_forge_spec`, `mutforge_run_fuzz`, `mutforge_analyze_frontier`, `mutforge_prove_and_verify`) and `contrib/agent/skills/mutforge-fuzz/SKILL.md`.
- Supply-chain & CI security: `.github/workflows/ci.yml` (ASan/UBSan, TSan, GCC Release + downstream install check, macOS arm64, AFL++ E2E, Docker quickstart), `.github/workflows/release.yml` (least-privilege `contents: read`, `contents: write` on `publish` only, SHA-pinned actions), `.github/workflows/codeql.yml` (`c-cpp` + `python`), `.github/dependabot.yml` (`github-actions` + `docker`), `persist-credentials: false` on all checkouts, and digest-pinned `ubuntu:22.04` Dockerfile.
