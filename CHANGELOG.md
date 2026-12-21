# Changelog

## 0.4.0

### Architecture & Performance
- Separated pure public `FrameSpec`/`FieldSpec` declarations from private `CompiledSpec` execution plans and explicit per-instance workspaces (eliminating public API cache fields and global `thread_local` mutable buffers).
- Pre-resolved `length_of` targets, `bitfield` length sub-parts, `checksum` ranges, `trailing_fixed_bytes`, compact O(1) `switch` lookup tables, and nested branch plans; accelerated `crc32_ieee` (slice-by-8), `crc16_modbus` (slice-by-4), and `adler32` (deferred modulo), preserving ~2x+ mutator throughput with zero heap allocations in hot paths.
- Introduced shared `mutforge::engine` CMake target (PIC) reused by `mutforge::core`, `mutforge::fuzzer_rt`, and `libmutforge_afl.so`, eliminating 4x duplicate compilation and ODR conflicts when consumers link both `mutforge::core` and `mutforge::fuzzer_rt`.
- Split monolithic `src/main.cpp` and `src/frame_spec.cpp` into focused modules (`src/cli/*`, `src/frame_spec_parse.cpp`, `src/frame_wire.cpp`, `src/frame_validate.cpp`).

### Added
- `mutforge inspect <spec.json> <sample.bin> [--json]` CLI subcommand and `mutforge_inspect_sample` MCP tool for field-by-field packet decoding and length/checksum mismatch diagnosis.
- Ergonomic `mutforge fuzz --resume --out <run_dir> [--time <sec>]` restoring experiment config directly from `run.json` while strictly rejecting conflicting CLI overrides.
- `bench` support for `--dict`, `--jobs`, `--workers`, `--fuzzer-arg`, `--target-cwd`, and `--json` v1 machine-readable reports; `prove` and `verify-patch` support for `--target-cwd`.
- MSan, TSan, and LSan recognition in `crash_prover`.
- Reproducible `mutforge_mutator_microbench` (using `mutforge::Json`) and pinned Docker quickstart for `libmodbus v3.1.11`.

### Fixed
- Per-PID handshake staging (`.tmp.<pid>`) and per-PID `LLVM_PROFILE_FILE` (`campaign_%p.profraw`) fixing multi-job (`--jobs > 1`) worker handshake races and profile overwrite corruption.
- Cross-device (`EXDEV`) job log archiving fallback when `--target-cwd` and `--out` reside on different filesystems.
- Normalized `-dict=` / `-jobs=` / `-workers=` / sorted `extra_fuzzer_args` in `run.json` so flag order or relative vs absolute paths never cause false `--resume` mismatches, and `--resume` never overwrites an evolved corpus with `--corpus` or `--auto-seed`.
- Multi-switch sibling synchronization when a `switch` case jump updates a shared discriminator, and ordering `max_size` trimming before `bad_length`/`bad_checksum` injection.
- Propagated `--target-cwd` into crash proving and coverage replay; strict validation on `bench --seed` and `Json::as_int()`/`as_uint()` (rejecting fractional floats).
- Exact `chdir` vs `execvp` launch failure reporting (`ProcessResult::launch_errno` / `launch_error`) and `sigaction` cleanup in `process.cpp`.
- Wave-scaled multi-job timeout, `BlockingIOError` guard, bounded cancellation tracking, and `id: null` JSON-RPC handling in `mcp/mutforge_mcp.py`.
- Fixed shebangs and hardcoded run/timeout limits in benchmark runner scripts; removed raw local benchmark logs from git history in favor of Release attachments.

## 0.3.0

- Added `switch` conditional tagged-union primitive (nesting depth 4), `crc16_modbus`, `adler32`, five protocol specs, formal JSON Schema (`docs/framespec.schema.json`), `mutforge draft`, strict `validate --sample`, fast startup runtime handshake, SHA-256 `run.json` provenance manifests, and race-free streaming MCP cancellation.

## 0.2.0

- Added `bitfield` and `chunk_list` primitives, `libmutforge_afl.so` C ABI bridge, `compile_commands.json` support, `fuzz_mutforge_parsers` self-fuzzer, CMake install/export package, and `libspng` / `libcoap` benchmarks.

## 0.1.0

- Initial release: C++20 `FrameSpec` serializer/mutator, LibFuzzer runtime (`mutforge_fuzzer_rt`), Clang AST extractor, `llvm-cov` frontier analyzer, ASan/UBSan crash prover, and stdio MCP wrapper.
