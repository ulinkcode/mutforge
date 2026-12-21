# Changelog

## 0.4.0 (Preview)

- Reused parser/serializer/mutation workspaces, removed switch child copies, cached length/discriminator references, added compact switch dispatch, and accelerated CRC32-IEEE/CRC16-Modbus while preserving golden mutation trajectories.
- Added release `mutforge_mutator_microbench` coverage for `modbus_rtu`, `png`, and `demo_proto`; five interleaved round medians improved 2.01x–2.20x with matching full 1,000,000-step trajectory hashes and RSS 4,408 -> 4,448 KiB (+0.9%, within the 1.25x gate).
- Re-ran the three 5-minute libmodbus evidence: all runs coverage-complete, MutForge median branches 28.19% vs Plain 21.51% (+6.68 pp, 3/3 wins). Median throughput was 70,659 exec/s, about 19% above v0.3 but below the 120,000 exec/s v0.4 target; the 60-minute long-run gate remains closed.

## 0.3.0 (Preview)

### Added
- `switch` conditional tagged-union primitive (up to nesting depth 4) plus `crc16_modbus` and `adler32` checksums.
- Five protocol specs (`modbus_rtu`, `uds`, `icmp`, `dns`, `zlib`) and reproducible `libmodbus` v3.1.11 benchmark.
- Formal JSON Schema (`docs/framespec.schema.json`), field reference (`docs/framespec.md`), and schema-vs-runtime parity test (`tests/test_schema_parity.py`).
- `mutforge draft` CLI & `mutforge_draft_spec` MCP tool to scaffold editable FrameSpecs from C/C++ structs with Clang `packed`/padding/bitfield layout warnings.
- `mutforge validate --sample <file>` strict sample validation checking all constraints, lengths, checksums, and exact round-trip equality.
- Fast startup JSON runtime handshake (nonce + SHA-256 spec hash) verifying `mutforge_fuzzer_rt` activation before spending fuzzing budgets.
- `run.json` SHA-256 provenance manifest (recording binary, spec, dictionary, input/initial corpus, auto-seed count, effective `extra_fuzzer_args`/`jobs`/`workers`, and per-run history in `runs[]`) verified strictly by `--resume`; LibFuzzer passthrough flags (`--dict`, `--jobs`, `--workers`, `--rss-limit-mb`, `--timeout-per-input`, `--fuzzer-arg`) with wave-aware outer timeout, isolated `job_logs/`, and summed per-job statistics; configurable toolchain paths (`MUTFORGE_CLANG`, `MUTFORGE_LLVM_PROFDATA`, `MUTFORGE_LLVM_COV`).
- `bench --json` machine-readable v1 report, repeated paired libmodbus evidence runner, and a pinned Docker quickstart image.
- Committed libmodbus v3.1.11 evidence bundle: three 5-minute paired runs completed with full coverage; median branch coverage improved from 22.55% to 28.19% (+5.64 pp), with MutForge winning 3/3 pairs.
- Installable `mutforge::core` CMake target and installed MCP/Schema/example assets under `share/mutforge/`.

### Changed
- `fuzz` and `bench` now fail closed on missing binaries, missing LibFuzzer stats, runtime load failure, or missing `bench` coverage; `bench` uses strictly identical 0-seed initial corpora, reports explicit `coverage_scope`, and displays `N/A (corpus_only)` instead of an incomplete percentage when a crashing run exits before LLVM profile flush (plus `--require-complete-coverage` for strict gating).
- `prove` and `verify-patch` only classify ASan/UBSan reports or fatal POSIX signals as crashes, include normalized `file:line` in `stack_hash`, refuse to merge stackless signal crashes, and verify `stack_hash` stability during `--minimize`.
- `FrameSpec::from_json` rejects unknown keys (with Levenshtein suggestions), out-of-range integer values, empty root `name`, non-string metadata, and `min_encoded_size > max_frame_size`.
- `mcp/mutforge_mcp.py` uses a single unbuffered raw-fd stdin queue for streaming `notifications/progress`, race-free MCP cancellation, and strict JSON-RPC type validation (`-32600` / `-32602` on malformed non-object inputs).

### Known Limitations
- `mutforge draft` is a heuristic wire-skeleton generator, not a full Clang ABI record-layout translator (zero-width anonymous bitfields, cross-unit bitfields, and compiler-specific packing must be verified against wire captures).
- `libmutforge_afl.so` is verified via `dlopen` C ABI unit tests; end-to-end `afl-fuzz` campaigns are not run in CI yet.
- Linux x86_64 and Windows WSL2 are supported; native Windows is unsupported.
- FrameSpec models single-frame binary formats (multi-message stateful sessions are planned for a future release).

## 0.2.0

- Added `bitfield` and `chunk_list` primitives, `libmutforge_afl.so` C ABI bridge, `compile_commands.json` support, `fuzz_mutforge_parsers` self-fuzzer, CMake install/export package, and `libspng` / `libcoap` benchmarks.

## 0.1.0

- Initial release: C++20 `FrameSpec` serializer/mutator, LibFuzzer runtime (`mutforge_fuzzer_rt`), Clang AST extractor, `llvm-cov` frontier analyzer, ASan/UBSan crash prover, and stdio MCP wrapper.
