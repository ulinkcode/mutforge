# Changelog

## 0.3.0 (Unreleased)

### Added
- `switch` conditional tagged-union primitive (up to nesting depth 4) plus `crc16_modbus` and `adler32` checksums.
- Five protocol specs (`modbus_rtu`, `uds`, `icmp`, `dns`, `zlib`) and reproducible `libmodbus` v3.1.11 benchmark.
- Formal JSON Schema (`docs/framespec.schema.json`), field reference (`docs/framespec.md`), and schema-vs-runtime parity test (`tests/test_schema_parity.py`).
- `mutforge draft` CLI & `mutforge_draft_spec` MCP tool to scaffold editable FrameSpecs from C/C++ structs with Clang `packed`/padding/bitfield layout warnings.
- `mutforge validate --sample <file>` strict sample validation checking all constraints, lengths, checksums, and exact round-trip equality.
- Fast startup JSON runtime handshake (nonce + spec hash) verifying `mutforge_fuzzer_rt` activation before spending fuzzing budgets.
- `run.json` provenance manifest verified by `--resume`, LibFuzzer passthrough flags (`--dict`, `--jobs`, `--workers`, `--rss-limit-mb`, `--timeout-per-input`, `--fuzzer-arg`), and configurable toolchain paths (`MUTFORGE_CLANG`, `MUTFORGE_LLVM_PROFDATA`, `MUTFORGE_LLVM_COV`).
- Installable `mutforge::core` CMake target and installed MCP/Schema/example assets under `share/mutforge/`.

### Changed
- `fuzz` and `bench` now fail closed on missing binaries, missing LibFuzzer stats, runtime load failure, or missing `bench` coverage; `bench` uses strictly identical 0-seed initial corpora and reports explicit `coverage_scope`.
- `prove` and `verify-patch` only classify ASan/UBSan reports or fatal POSIX signals as crashes, include normalized `file:line` in `stack_hash`, refuse to merge stackless signal crashes, and verify `stack_hash` stability during `--minimize`.
- `FrameSpec::from_json` rejects unknown keys (with Levenshtein suggestions), out-of-range integer values, and `min_encoded_size > max_frame_size`.
- `mcp/mutforge_mcp.py` uses a single unbuffered raw-fd stdin queue for streaming `notifications/progress` and race-free MCP cancellation.

## 0.2.0

- Added `bitfield` and `chunk_list` primitives, `libmutforge_afl.so` C ABI bridge, `compile_commands.json` support, `fuzz_mutforge_parsers` self-fuzzer, CMake install/export package, and `libspng` / `libcoap` benchmarks.

## 0.1.0

- Initial release: C++20 `FrameSpec` serializer/mutator, LibFuzzer runtime (`mutforge_fuzzer_rt`), Clang AST extractor, `llvm-cov` frontier analyzer, ASan/UBSan crash prover, and stdio MCP wrapper.
