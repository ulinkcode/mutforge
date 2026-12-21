# Architecture

MutForge separates offline protocol/coverage analysis (CLI or MCP) from native C++20 mutation inside the fuzzing loop.

## Library Layering

- **`mutforge::engine`** (compiled once as PIC static library): zero-dependency runtime engine (`json.cpp`, `checksum.cpp`, `frame_spec_parse.cpp`, `frame_wire.cpp`, `frame_validate.cpp`, `mutator.cpp`). Shared cleanly by `mutforge::core`, `mutforge::fuzzer_rt`, and `libmutforge_afl.so` without duplicate compilation or ODR conflicts.
- **`mutforge::core`**: links `PUBLIC mutforge::engine` and adds process control (`process.cpp`), `llvm-cov` frontier analysis (`cov_frontier.cpp`), crash proving (`crash_prover.cpp`), and Clang AST extraction (`proto_extract.cpp`).
- **`mutforge::fuzzer_rt`**: links `PUBLIC mutforge::engine` and exports `LLVMFuzzerCustomMutator` / `LLVMFuzzerCustomCrossOver` (`fuzzer_bridge.cpp`), with linker `-Wl,-u` retention flags, eager fail-closed startup loading, and per-PID atomic SHA-256 handshakes (`src/handshake_internal.hpp`).
- **`libmutforge_afl.so`**: shared library implementing the AFL++ custom mutator C ABI (`afl_bridge.cpp`: `afl_custom_init`, `afl_custom_fuzz`, `afl_custom_havoc_mutation_probability`, `afl_custom_havoc_mutation`, `afl_custom_post_process`, `afl_custom_deinit`) with shared atomic SHA-256 handshake reporting and fast compiled `repair()`.

## Core Modules

- `json.{hpp,cpp}`: RFC-8259 parser/serializer using `std::variant` with distinct `int64_t` and `uint64_t` slots, strict integer conversion (rejects fractional floats), depth limit (`256`), and trailing-token rejection.
- `checksum.{hpp,cpp}`: table-accelerated `crc32_ieee` (slice-by-8), `crc16_modbus` (slice-by-4), deferred-modulo `adler32`, `sum16`, `inet_csum16`, `xor8`, and FIPS 180-4 `sha256_hex` / `sha256_file_hex`.
- `frame_spec.hpp` + `frame_internal.hpp` + `frame_spec_parse.cpp` / `frame_wire.cpp` / `frame_validate.cpp`:
  - Public `FrameSpec` / `FieldSpec` stay pure declarative value types with zero internal cache fields (supporting v2 primitives: `cstring`, `varint`, `count_of`, `repeat`, `struct`/`$defs`/`ref`, varint `length_of`, and `bitfield` `count_of`).
  - Private `internal::CompiledSpec` pre-resolves all `length_field`, `count_field`, `count_of`, `length_of`, `bitfield`, `checksum` ranges, `trailing_fixed_bytes`, `switch` O(1) lookup tables, and nested `repeat`/`struct`/branch plans once at compile time.
  - 3-pass serializer (`Pass 1`: field emission & per-chunk checksums; `Pass 2`: reverse-order `count_of`/`length_of` with varint offset shifting & `bitfield` repair; `Pass 3`: frame checksums) using an explicit caller-owned `SerializeWorkspace`.
  - Strict validator (`validate_sample_strict`) and recursive field-by-field decoder (`inspect_frame`).
- `mutator.{hpp,cpp}`: Pimpl-encapsulated `StructureMutator` owning an immutable `CompiledSpec`, dictionary token support (`load_dict_file` / `MUTFORGE_DICT`), fast `repair()`, recursive structural `crossover()`, and contention-free per-instance `MutatorWorkspace`.
- `process.{hpp,cpp}`: POSIX `fork` + `execvp` (no shell), `FD_CLOEXEC` exec-status pipe distinguishing `chdir` vs `execvp` failures with exact `errno`, process-group timeout/signal forwarding, and streaming stdout callbacks.
- `proto_extract.{hpp,cpp}`: runs `clang`/`clang++ -Xclang -ast-dump=json -fsyntax-only` with optional `compile_commands.json` flag loading and streaming `CompoundStmtStripper`.
- `cov_frontier.{hpp,cpp}`: invokes `llvm-cov export -skip-expansions -skip-functions`, ranks one-sided stuck frontier branches with source snippets, classifies `blocker_hint`, and extracts line literals.
- `crash_prover.{hpp,cpp}`: classifies outcomes strictly (`clean_exit`, `sanitizer_crash` for ASan/UBSan/MSan/TSan/LSan/libFuzzer, `signal_crash`, `timeout`, `launch_error`, `nonzero_exit`), computes normalized `basename(file):line` stack hashes, minimizes PoCs with hash-stability checks, emits C reproducer harnesses, and verifies patches.
- `src/cli/` + `src/main.cpp`: modular CLI (`cli_common`, `cmd_draft`, `cmd_dict`, `cmd_init`, `cmd_spec`, `campaign_manifest`, `campaign_runner`, `cmd_fuzz_bench`, `cmd_analysis`) supporting both LibFuzzer and AFL++ (`--engine aflpp`), SHA-256 `run.json` provenance, ergonomic `--resume`, per-PID multi-job `.profraw` merging, and cross-device job log archiving.
- `mcp/mutforge_mcp.py`: stdlib-only JSON-RPC 2.0 stdio wrapper exposing 10 CLI workflows with single-fd unbuffered stdin queueing, wave-scaled timeouts, streaming progress, and race-free cancellation.
