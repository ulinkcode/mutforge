# Changelog

## 0.8.0 (2026-12-29)

### Breaking Changes
- **Private `process.hpp`**: moved `include/mutforge/process.hpp` to `src/process.hpp` so public SDK headers no longer expose internal signal/fork helpers.
- **CMake target export name**: `mutforge_afl` now exports as `mutforge::afl` (previously `mutforge::mutforge_afl`).
- **Default CMake options**: `MUTFORGE_BUILD_DEMO_FUZZERS` and `MUTFORGE_EMBED_SOURCE_DIR` now default to `OFF`. Demo fuzzers are gated by `CMAKE_CXX_COMPILER_ID STREQUAL "Clang"` plus a `check_cxx_source_compiles` `-fsanitize=fuzzer` probe so AppleClang macOS builds cleanly out of the box.
- **CMake version compatibility**: changed `COMPATIBILITY` from `SameMajorVersion` to `SameMinorVersion` while in `0.x`.

### Added
- **FrameSpec scaling & checksums**: added `scale_mul`/`scale_div` (`1..64`) on `length_of`/`count_of` with automatic `CompiledField::length_align_step` alignment for single-target `bytes` fields (coupled Modbus FC16 `quantity` to `reg_bytes` in `specs/network/modbus_rtu.spec.json`), validated `bias` bounds `[-1048576, 1048576]`, and added `crc32c` (Castagnoli) and `sha256` (32B) checksums across engine, validator, JSON Schema, and `sample_infer.cpp`.
- **PCAP linktypes**: added `LINKTYPE_LINUX_SLL2` (`276`, modern `tcpdump -i any`) and `LINKTYPE_CAN_SOCKETCAN` (`227`) in `src/pcap_reader.cpp`, plus a one-time stderr notice when TCP segments are extracted without stream reassembly.
- **AFL++ bridge parity**: added internal `afl_raw_mutate()` callback so Arm 2 / `MUTFORGE_RAW_FALLBACK_PCT` works inside `libmutforge_afl.so`, exported `afl_custom_splice_optout()`, added FNV-1a verification in `afl_custom_queue_new_entry()` before crediting discoveries, and added periodic `out_buf` shrinking.
- **Multi-job stats & SDK polish**: added `MUTFORGE_STATS_PER_PID=1` in `fuzzer_bridge.cpp`, `find_dependency(Threads)` in `mutforgeConfig.cmake.in`, `Threads::Threads PUBLIC` on `mutforge_engine`, `../lib64` AFL++ plugin discovery, `MUTFORGE_SPECS_DIR` / `/usr/local/share/mutforge/specs` / `~/.local/share/mutforge/specs` lookup in `cli_common.cpp`, `LICENSE` + `NOTICE` installation and release tarball packaging, and ARM64 release builds inside `ubuntu:22.04` (glibc 2.35).
- **Benchmarks & TTY polish**: added side-by-side Plain LibFuzzer vs MutForge comparison in `benchmarks/real_crashes/vsomeip/run_repro.sh`, updated `benchmarks/libmodbus/run_evidence.py` (`--runs 6`, optional throughput floor), prebuilt `libmodbus` in `Release` mode in `Dockerfile` (`15s`, 1 shared seed in `quickstart.sh`), added aligned TTY table output in `mutforge bench` (no raw Markdown pipes or `N/A (corpus_only)`), and published full freshly measured `v0.8.0` results in `docs/benchmarks.md`.

### Performance
- Converted `mutator.cpp` spinlocks to TTAS with `cpu_pause()`, added a 64-entry `gain_factor()` LUT (fast-return `1.0` for `g == 0`), skipped `fast_hash64` when `external_credit_only` is true, and shared workspace memory in `crossover()` (`allow_shared = true`) while recording `ohcra.last_arm = 1`.

### Fixed
- **Safety & UB**: added `pipe2(..., O_CLOEXEC)` and graceful `SIGTERM` escalation (200 ms before `SIGKILL`) in `src/process.cpp`; replaced locale-sensitive `strtod`/`snprintf` with `std::from_chars`/`std::to_chars` (with AppleClang fallback) in `src/json.cpp`; prevented target stdout spoofing `SanitizerCrash` in `src/crash_prover.cpp` (`stderr` only) and isolated `.ddmin.<pid>.tmp`; added zero-byte `Repeat+count_field` guards in `SpanTape` (`scan_plan_into_tape`).
- **Mutator & `zlib` correctness**: fixed VarInt `+1` wraparound on `[0..UINT64_MAX]`; preserved `raw_transform_passthrough` on real compressed `zlib` seeds to prevent double-wrapping; converted `embedded_spec_storage()` to a Meyers singleton (fixes cross-TU SIOF); preferred `raw_mutator` (85%) on parse failure instead of discarding corpora; updated `scripts/install.sh` to resolve `latest` via HTTP 302 redirect and check argument count before `shift 2`; skipped `test_proto_extract` when `clang` is unavailable; cleared all Clang/GCC `-Wall -Wextra -Wpedantic` warnings.
- **Docs & CLI hygiene**: deduplicated `verify-patch` and grouped legacy aliases in `--help`, fixed stale references in `CONTRIBUTING.md`, `contrib/agent/mcp/mutforge_mcp.py`, and `workflows.md`, added a 6-node Mermaid diagram in `docs/architecture.md`, and replaced `docs/assets/demo.svg` with a clean native PTY capture.

## 0.7.0 (2026-12-29)

### Added
- **6-verb CLI surface** (`mutate`, `fuzz`/`run`, `prove`, `verify`/`verify-patch`, `spec`, `setup`: `build|init|doctor`) while preserving existing subcommands (`frontier`, `bench`, `init`, `extract`, `draft`, `dict`, `validate`, `inspect`, `seed`, `verify-patch`). Verified `--json` output across 22 CLI invocations in `tests/test_cli_contracts.py`.
- **Zero-config `mutforge mutate` & PCAP/sample inference** (`src/pcap_reader.cpp`, `src/sample_infer.cpp`, `src/cli/cmd_mutate.cpp`): infers magic bytes, enums, `length_of`, and trailing checksums (including 4-byte `adler32`) from sample directories or `.pcap`/`.pcapng` captures; uses `mkstemp`, default error-injection rates `3/3/5` (with `--strict` and override flags), `--exec`, `--stdin`, `-- @@`, and explicitly documents flat `header+payload+checksum` inference limits (`inferred_topology`, `infer_limitation`).
- **Universal crash prover & evidence bundles** (`src/crash_prover.cpp`, `src/cli/cmd_analysis.cpp`): supports `argv[1]`, `--stdin`, and `-- <args @@>`; structure-aware minimization before `ddmin`; `--bundle` (`min_poc.bin`, shell-quoted `repro.sh` / standalone `repro.c`, `evidence.json`, `verify.sh`, local-path-redacted `advisory.md`); `PatchStatus::Regression` and `verify --corpus`.
- **Single-source `specs/` registry (13 validated specs)**: consolidated all specs into `specs/{ai_infra,automotive,files,network}/` with `$schema` normalized on every file; verified `safetensors` (`json.loads` + `data_offsets` bounds checks), single-frame AUTOSAR `someip_sd`, and RFC 1950 `transform: "zlib"` (`zlib.decompress()`).
- **Standalone real-world crash reproducer** (`benchmarks/real_crashes/vsomeip/`): reproduces public `COVESA/vsomeip` commit `ac38f68` (Issue `#1083` / PR `#1084`) in 0.12s (`2,347` execs) without vendoring upstream code or requiring Boost.
- **FrameSpec v3** (`src/frame_v3.{hpp,cpp}`, `docs/framespec.schema.json`, `docs/framespec.md`): `align`, `offset_of`, `json_block`, zero-dep `TransformKind::Zlib` (stored blocks + Adler-32), and experimental `mode: "session"` (with explicit API guards on single-frame helpers).
- **Adaptive fast-path engine & `--evolve`** (`SpanTape`, `OH-CRA`, `D-UCB`, `MutatorOverlay`, `src/evolve.{hpp,cpp}`): zero-allocation `SpanTape` in-place leaf fast path, atomic `OH-CRA` field attribution (512B head+tail hash, O(1) direct-mapped recent table), 3-arm `D-UCB` scheduler with cached scores and strict `raw_fallback_percent` cap, `MUTFORGE_OVERLAY` (`extra_dict_tokens_hex`), `MUTFORGE_STATS_OUT`, and closed-loop `--evolve` waves (`--waves`, `--wave-time`, LibFuzzer only; fails closed on `--engine aflpp`).
- **Embedded SDK & supply-chain hardening**: `mutforge::register_embedded_spec()` (in `mutforge::engine`), `MUTFORGE_SPEC` built-in short-name resolution, `scripts/install.sh` (fail-closed SHA-256 verification), 3-platform `.github/workflows/release.yml` (`ubuntu-22.04` Linux x86_64, arm64, macOS arm64, least-privilege `contents: read` with `contents: write` scoped to `publish`), `.github/workflows/codeql.yml`, `.github/dependabot.yml`, SHA-pinned actions and Docker base image digest, `persist-credentials: false` across all checkouts, `SECURITY.md`, `NOTICE`, and `.github/PULL_REQUEST_TEMPLATE.md`.

### Changed
- Replaced `LICENSE` with verbatim official 201-line Apache-2.0 text and moved copyright notice to `NOTICE`.
- Trimmed non-core bloat: moved `mcp/` and `skills/` to `contrib/agent/` (no longer installed by CMake), removed `setup skill`, `setup ci-init`, `mutate --send` raw socket sender, `uds_session.spec.json`, `examples/`, `benchmarks/gguf/`, `benchmarks/someip/`, `benchmarks/run_mutator_evidence.py`, `packaging/homebrew/mutforge.rb`, `gguf.spec.json`, and `png_zlib.spec.json`.
- Updated CMake: removed hardcoded `-O2` (Release now uses `-O3`), wrapped sanitizer flags in `$<BUILD_INTERFACE:...>`, added PIC on `mutforge_core`/`mutforge_fuzzer_rt`, linked `Threads::Threads`, added `MUTFORGE_EMBED_SOURCE_DIR` (disabled in releases), and changed package version compatibility to `SameMajorVersion`.
- Made `afl_custom_post_process()` opt-in via `MUTFORGE_AFL_POST_PROCESS=1` so `SpanTape` speed and intentional bad-checksum mutations are preserved by default; added `try/catch` ABI boundaries and deterministic splice fallback on unconfigured `LLVMFuzzerCustomCrossOver`.
- Updated `benchmarks/mutator_microbench.cpp` to default to production `adaptive_scheduler = true` and report per-arm shares (`inplace_pct`, `structural_pct`, `raw_pct`) and `sampled_valid_pct`.
- Updated `benchmarks/c-ares/run_evidence.py` and `benchmarks/libmodbus/run_evidence.py` with `--initial-seeds`, `--shared-dict`, and exact two-sided permutation `p_value`, matching `benchmarks/run_ablation.py`.
- Replaced `docs/assets/demo.svg` with verbatim native PTY capture (`script -qec`) of `demo_proto` `bench`, `prove --bundle`, and `verify`.
- Updated CI (`.github/workflows/ci.yml`) with `clang-format --dry-run --Werror`, `mutforge spec check-all`, TSan concurrency job, `macos-latest` build/test job, `setup build` mixed `.c`+`.cpp` smoke, `prove --bundle`, `verify`, `mutate`, and `setup doctor`.

### Fixed
- **Thread safety**: replaced `OhcraState::field_gains` vector with `std::atomic<uint64_t>[]` (verified 0 races under Clang TSan).
- **Security & DoS resistance**: fixed shell injection in generated `repro.sh`, forwarded `argv_template` in `verify.sh`, replaced predictable temp path with `mkstemp` in `mutate`, removed fail-open checksum bypasses in `scripts/install.sh`, made `process.cpp` pre-fork env/argv setup async-signal-safe with `EINTR` retry and deadline-aware `WNOHANG` reaping, added `kMaxTotalExpandedFields = 4096` `$defs` DAG expansion budget, and blocked zero-byte `repeat` amplification attacks in `frame_wire.cpp`.
- **Engine, UBSan & wire correctness**: stopped D-UCB from leaking 34% calls into `RawHavoc` on zero-gain plateaus (both in `select_arm()` and the `parse_values_compiled()` fallback), guarded all `std::memcpy` calls against zero length (eliminating empty-session UBSan), guarded all `StructureMutator` methods against moved-from `!impl_`, accounted for 11-byte zlib overhead during `generate_values_into()`, excluded `length_field`/`count_field` sources from `is_inplace_safe`, prevented `D-UCB` lock-in via `record_failed_inplace()`, wired `field_boosts`/`global_enums`/`boundary_values` into Arm 1, decoded hex literals into binary tokens in `evolve.cpp`, merged `wave_N.dict` into `opt.dict_path`, expanded `kInterestingUints` to 16/32/64-bit boundaries, fixed `OffsetOf` recomputation after varint `LengthOf` expansion with ISO C++20 saturating arithmetic (0 GCC `-Wpedantic` warnings), added bounds/width guards to `read_uint`/`write_uint`, removed SafeTensors `kCommonDtypes` hardcoding and signed overflow in `frame_v3.cpp`, raised `safetensors.spec.json` `tensors.min_len` to `16`, threw explicit errors on `FrameMode::Session` in `parse_frame`/`serialize_frame`/`inspect_frame`, and fixed `emit_evidence_bundle()` self-copy (`File exists`).
- **Portability, SDK & CLI**: moved `register_embedded_spec()` into `mutforge::engine`, added `resolve_builtin_spec_path()` short-name lookup across CLI/LibFuzzer/AFL++, added constrained `std::integral` constructors to `Json` for AppleClang macOS arm64, fixed IWYU headers, fixed `setup build` separate C compilation and `--json` handling, fixed `setup doctor` (`llvm-profdata show --help` + real LibFuzzer probe), fixed `init` AFL++ build command (`afl-clang-fast++` + `AFL_USE_ASAN=1`), and fixed `--json` output across `seed`, `spec infer`, `spec repair`, `draft`, and `dict`.

## 0.6.0 (2026-12-22)

### Added
- **Native `charset` on `bytes` plus `alnum` and `hex` charsets**: `FieldKind::Bytes` now accepts optional `"charset"` (`"any"` default / `"ascii"` / `"printable"` / `"alnum"` / `"hex"`), enforced across parsing, strict validation, JSON Schema, generation, and mutation (`tests/test_frame_spec.cpp`, `tests/test_mutator.cpp`, `tests/test_schema_parity.py`).
- **Real-world findings section**: documented public upstream fixes found with MutForge (`COVESA/vsomeip` PR #1084 and `nanomq/NanoNNG` PR #1748) in `README.md` and `README.zh-CN.md`.

### Changed
- **Refined `c-ares` benchmark (`benchmarks/c-ares/cares_dns.spec.json`)**: replaced per-character `repeat` DNS labels/strings with native `length_of` + `bytes` (`charset: "alnum"` / `"printable"`). In paired 3×60s runs on `c-ares v1.34.9`, MutForge throughput improved from **29,261 to 35,973 exec/s (+22.9%)** and median branch coverage improved from **55.67% to 55.88%** (-0.85 pp → -0.81 pp vs Plain LibFuzzer).
- Bumped project version, `mutforge init` SDK requirement, and MCP server version to `0.6.0`.

### Fixed
- **Multi-job `crash_found` coverage fallback (`9288ada`)**: extracted `merge_and_analyze_profraws()` in `src/cli/campaign_runner.cpp`; when a multi-job campaign produces a non-empty coordinator `.profraw` with zero executed target counters despite `total_runs > 0`, MutForge now falls back to corpus+artifact replay and accurately reports `coverage_scope` / `coverage_complete` (with regression coverage in `tests/test_cli_contracts.py`).

## 0.5.0 (2026-12-22)

### Added
- **FrameSpec v2 primitives**: `cstring` (configurable `terminator` and `printable`/`ascii`/`any` charset), `varint` (`uleb128`, `mqtt`, `vlq`), varint `length_of` (reverse-order convergence with automatic span shifting), `count_of`, `bitfield` part `count_of`, `repeat` (struct arrays / multi-frame streams with self-delimiting validation), `struct`, and root `$defs` / `ref` / `item_ref` reuse with cycle detection.
- **New/upgraded multi-frame protocol specs**: upgraded `examples/dns.spec.json` to full RFC 1035 packet (`$defs`, `count_of`, `repeat`), added `examples/mqtt.spec.json` (multi-packet MQTT v3.1.1 stream using `encoding: "mqtt"`), and added `examples/modbus_tcp.spec.json` (multi-frame Modbus TCP MBAP + PDU stream).
- **Deep structural crossover & dictionary injection**: recursive `crossover_values` across `bytes`/`cstring`/`tlv_list`/`chunk_list`/`repeat`/`struct`/`switch`, `load_dict_file()` / `MUTFORGE_DICT`, and fast compiled `StructureMutator::repair()`.
- **First-class AFL++ support**: shared per-PID atomic SHA-256 handshake (`src/handshake_internal.hpp`), `afl_custom_havoc_mutation_probability`, `afl_custom_havoc_mutation`, fast `repair()` in `afl_custom_post_process`, `mutforge fuzz --engine aflpp` (`--afl-only`, `--target-arg`, `fuzzer_stats` parsing, unified crash triage), standalone `MUTFORGE_AFL_STANDALONE` mode in `targets/demo_proto/fuzz_demo.cpp`, and `aflpp-e2e` CI job.
- **Developer workflow & debugging commands**:
  - `mutforge dict` — extracts string literals, fourCC constants, and multi-byte hex constants (prioritizing stuck `--frontier` literals) into `.dict` format.
  - `mutforge init` — scaffolds `<proto>.spec.json`, dual-mode LibFuzzer/AFL++ harness, `CMakeLists.txt` (`find_package(mutforge 0.5)`), and `README.txt`.
  - `mutforge validate --sample-dir <dir>` — batch validation with `pass_rate` and `failure_clusters`.
  - `mutforge inspect --repair <out.bin>` — one-step auto-repair of parseable frames.
  - `cov_frontier` blocker classification (`blocker_hint` and `extracted_literals`).
- **MCP v0.5.0 (10 tools)**: added `mutforge_extract_dict` and `mutforge_repair_sample`, plus `sample_dir` on `mutforge_validate_spec` and `engine`/`afl_only`/`target_args` on `mutforge_run_fuzz`.
- **Release workflow**: added `.github/workflows/release.yml` to build and publish Linux x86_64 release tarballs and `SHA256SUMS.txt` on `v*` tags.
- Added `dns` and `mqtt` cases to `benchmarks/mutator_microbench.cpp` (5 specs total) and expanded `fuzz_mutforge_parsers` to self-fuzz `mutate`, `crossover`, `repair`, and `inspect_frame`.

### Fixed
- Clear stale `switch_values` on `Switch` branch fallback in `mutator.cpp`; fail closed on invalid `MUTFORGE_DICT` across LibFuzzer and AFL++ runtimes, and propagate `--dict` to LibFuzzer preflight and campaign env.
- Persist and validate AFL++ `afl_only`, `target_args`, and `MUTFORGE_AFL_HAVOC_PCT` in `run.json` on `--resume`, and pass AFL++-required `abort_on_error=1:symbolize=0` in `ASAN_OPTIONS`.
- Tighten UBSan `<file>:<line>[:<col>]: runtime error:` matching, filter TSan secondary stacks (`Previous write/read of size`, `Location is`, `Mutex M`), and add a time-budgeted delta-debugging (`ddmin`) fallback in `minimize_crash_input()` for standalone/AFL++ targets.
- Separate wire spans (`auto_repair=false`) from repaired spans (`auto_repair=true`) in `inspect_frame()` so variable-width varint `length_of` repairs never shift trailing field offsets.
- Extract chained single-character magic sequences and FourCC literals in `mutforge dict` and `cov_frontier`, filter common CRC polynomials in `dict`, and distinguish `llvm-cov` launch failures vs timeouts.
- Reject unpaired UTF-16 low surrogates and overflowing float literals in `Json::parse`, warn on zero-width bitfield barriers and unnamed/anonymous nested fields in `mutforge draft`, validate `--symbol` as a C identifier in `mutforge init`, and strictly validate all MCP tool argument types.

## 0.4.0 (2026-12-22)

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

## 0.3.0 (2026-12-22)

- Added `switch` conditional tagged-union primitive (nesting depth 4), `crc16_modbus`, `adler32`, five protocol specs, formal JSON Schema (`docs/framespec.schema.json`), `mutforge draft`, strict `validate --sample`, fast startup runtime handshake, SHA-256 `run.json` provenance manifests, and race-free streaming MCP cancellation.

## 0.2.0 (2026-12-21)

- Added `bitfield` and `chunk_list` primitives, `libmutforge_afl.so` C ABI bridge, `compile_commands.json` support, `fuzz_mutforge_parsers` self-fuzzer, CMake install/export package, and `libspng` / `libcoap` benchmarks.

## 0.1.0 (2026-12-21)

- Initial release: C++20 `FrameSpec` serializer/mutator, LibFuzzer runtime (`mutforge_fuzzer_rt`), Clang AST extractor, `llvm-cov` frontier analyzer, ASan/UBSan crash prover, and stdio MCP wrapper.
