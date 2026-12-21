# Architecture

MutForge separates offline protocol/coverage analysis (CLI or MCP) from native C++20 mutation inside the fuzzing loop.

## Modules

- `json.{hpp,cpp}`: RFC-8259 parser/serializer using `std::variant` with distinct `int64_t` and `uint64_t` slots, depth limit (`256`), and strict trailing-token rejection.
- `checksum.{hpp,cpp}`: `crc32_ieee`, `crc16_modbus`, `adler32`, `sum16`, `inet_csum16`, and `xor8`.
- `frame_spec.{hpp,cpp}`: Declarative schema parser, bounds-checked wire parser (`parse_frame`), and 3-pass serializer (`serialize_frame`):
  - Supported fields: `const_bytes`, `uint` (`u8`/`u16`/`u32`/`u64`), `bitfield` (MSB-to-LSB packed sub-fields with optional `const`, `enum`, ranges, and `length_of`), `bytes`, `length_of`, `checksum` (zeroing self-covered slots when applicable), `tlv_list`, `chunk_list` (`tlv`/`tlvc`/`ltv`/`ltvc` with per-chunk checksums), and `switch` (conditional tagged-union dispatched on an earlier scalar/bitfield discriminator, up to nesting depth 4).
  - Pass 1 emits fields (including active `switch` sub-frames and per-chunk lengths/checksums). Pass 2 recomputes `length_of` fields and `bitfield` length sub-parts. Pass 3 recomputes `checksum` fields.
- `mutator.{hpp,cpp}`: Precomputes mutable field and bitfield-part indices at construction, parses incoming seeds (or synthesizes one on parse failure), applies 1–3 semantic mutations (enum/range/delta, bitfield parts, `LLVMFuzzerMutate` on byte slices, insert/delete/duplicate/swap on lists, and in-branch mutation or discriminator switching on `switch` fields), re-serializes with auto-repair, and trims cleanly if output exceeds `max_size`. Supports optional env overrides (`MUTFORGE_BAD_LENGTH_PCT`, `MUTFORGE_BAD_CHECKSUM_PCT`, `MUTFORGE_RAW_FALLBACK_PCT`).
- `fuzzer_bridge.cpp`: Exports `LLVMFuzzerCustomMutator` and `LLVMFuzzerCustomCrossOver`. `CMakeLists.txt` attaches `-Wl,-u,LLVMFuzzerCustomMutator -Wl,-u,LLVMFuzzerCustomCrossOver` to `mutforge_fuzzer_rt` so linkers do not drop the weak-symbol overrides from the static archive.
- `afl_bridge.cpp`: Builds `libmutforge_afl.so` implementing `afl_custom_init`, `afl_custom_fuzz`, `afl_custom_post_process`, and `afl_custom_deinit` without AFL++ header dependencies.
- `process.{hpp,cpp}`: POSIX `fork` + `execvp` (no shell), `setpgid` + process-group `SIGKILL` on timeout, separate stdout/stderr pipes via `poll()`, optional `personality(ADDR_NO_RANDOMIZE)` for Linux ASan compatibility, and streaming stdout callbacks.
- `proto_extract.{hpp,cpp}`: Runs `clang`/`clang++ -Xclang -ast-dump=json -fsyntax-only` with optional `--compile-db` flag extraction from `compile_commands.json`. Streams stdout through `CompoundStmtStripper` to drop function-body subtrees on the fly before JSON parsing.
- `cov_frontier.{hpp,cpp}`: Parses `llvm-cov export` JSON and ranks branches with `min(true, false) == 0` and `max(true, false) >= min_hits`, attaching source context lines.
- `crash_prover.{hpp,cpp}`: Parses ASan/UBSan traces, strips runtime/fuzzer/libc wrapper frames and secondary alloc/free traces, computes FNV-1a `stack_hash`, minimizes crashing inputs (`-minimize_crash=1`), validates `target_fn` as a C identifier before emitting a standalone `.c` reproducer, and runs `verify-patch`.
- `mcp/mutforge_mcp.py`: Stdlib-only JSON-RPC 2.0 stdio wrapper exposing the 6 CLI workflows.
