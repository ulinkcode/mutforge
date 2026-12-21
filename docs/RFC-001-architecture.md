# RFC-001: MutForge Architecture & Data Contracts

- **Status**: Implemented (v0.1 Baseline)
- **Author**: ulinkcode
- **Updated**: 2026-12-21

## 1. Problem Statement

Existing LLM-assisted fuzzing tools suffer from two structural limitations:

1. **Fragile mutator/harness synthesis**: Asking an LLM to write raw C++ `LLVMFuzzerCustomMutator` code frequently breaks compilation or introduces mutator-side UB, while plain byte-level LibFuzzer/AFL++ stalls on protocol framing checks (magic bytes, length fields, nested TLV, CRC/checksums).
2. **High false-positive rate in AI-assisted vulnerability auditing**: Coding agents (Claude Code, Cursor, Codex, Antigravity) lack a fast, deterministic native engine to turn suspected C/C++ memory-safety bugs into ASan/UBSan-verified minimal PoCs.

MutForge separates **offline reasoning** (human or AI agent) from **native-speed execution** (C++20 engine): zero LLM calls in the fuzzing hot loop, zero API-key lock-in.

## 2. Architecture Overview

```text
  Human CLI (`mutforge`)      AI Agents (`mutforge-mcp`, stdio JSON-RPC)
             \                          /
              +------------+-----------+
                           v
      +----------------------------------------+
      |        MutForge C++20 Native Core      |
      +----------------------------------------+
      | 1. proto-extract  (Clang JSON AST)     |
      | 2. mutator-rt     (Declarative C++20)  |
      | 3. cov-frontier   (llvm-cov JSON)      |
      | 4. crash-prover   (ASan/UBSan triage)  |
      +----------------------------------------+
```

## 3. Core Components & Contracts

### 3.1 `proto-extract` (Static Protocol & Target IR)

Invokes `clang` / `clang++` with `-Xclang -ast-dump=json -fsyntax-only` (optionally pulling `-I`/`-D`/`-std=` flags from `compile_commands.json` via `--compile-db`) with zero `libclang-dev` header dependency, and emits a compact JSON IR (`ProtocolIR`):

- Target function signatures, parameter types (declared + desugared), pointer+size pair heuristics
- Referenced `struct` / `union` / `class` layouts (field names and types)
- Relevant `enum` constants (including auto-incremented and hex/decimal values)

### 3.2 `mutator-rt` (Declarative Structure-Aware Mutator Runtime)

Instead of generating ad-hoc C++ mutators per protocol, callers supply a small declarative JSON **FrameSpec**. `mutator-rt` loads the spec once at startup via `MUTFORGE_SPEC` and implements `LLVMFuzzerCustomMutator` + `LLVMFuzzerCustomCrossOver` at native C++20 speed (AFL++ `afl_custom_fuzz` planned for v0.2).

**v0.1 Supported Field Primitives**:
- `const_bytes`: fixed magic / protocol version header (`ascii` or `hex`)
- `uint` (`u8`, `u16`, `u32`, `u64`, `endian: le | be`, optional `enum` / `min` / `max`)
- `bytes`: variable-length payload with optional `min_len` / `max_len` / `length_field`
- `length_of`: integer field automatically recomputed from target field(s) (or remaining bytes) with optional `bias`
- `checksum`: automatically recomputed over a declared field range (`crc32_ieee`, `sum16`, `inet_csum16`, `xor8`), zeroing self-covered bytes when applicable
- `tlv_list`: repeated `(tag, length, value)` records with automatic length fixups and optional `length_field`

**Mutation Strategy (hot loop)**:
- Parse seed into structured `FrameInstance` if valid (fallback to structured synthesis if not)
- Apply weighted semantic mutations (flip enum/opcode, boundary/delta integers, insert/delete/duplicate/swap TLV items, mutate payload bytes via `LLVMFuzzerMutate`)
- Re-serialize and auto-repair all `length_of` and `checksum` fields before returning to LibFuzzer (with small configurable malformed-length/checksum injection rates so parser reject paths stay covered)

### 3.3 `cov-frontier` (Stuck-Branch Frontier Analyzer)

Consumes `llvm-cov export` JSON produced from a fuzzing campaign:
- Identifies branches where one side has high execution count (`>= min_hits`) and the opposite side has `0` hits
- Ranks frontier branches by hit frequency (hottest blockers first)
- Emits a compact JSON report with coverage summary (`branches`, `lines`, `functions`) and `file`, `line_start..col_end`, `true_count`, `false_count`, `stuck_side`, and source snippet

### 3.4 `crash-prover` (Deterministic Crash Triage & Patch Verification)

- Runs LibFuzzer/standalone target under `-fsanitize=address,undefined`
- Normalizes ASan/UBSan stack frames (ignoring runtime/libc/fuzzer wrappers and secondary alloc/free traces) into a deterministic cross-binary FNV-1a `stack_hash`
- Minimizes crashing input (`-minimize_crash=1`)
- Generates a standalone single-file C reproducer (targeting `LLVMFuzzerTestOneInput` or any C function via `--target-fn`)
- Supports `verify-patch`: re-runs PoC against before/after binaries (`FIXED` | `STILL_CRASHES` | `NO_REPRO`)

## 4. MCP Server Surface (`mutforge-mcp`, shipped in v0.1)

Zero-dependency Python stdlib stdio JSON-RPC MCP wrapper (`mcp/mutforge_mcp.py`) exposing 6 focused tools:

1. `mutforge_extract_ir(source_file, symbol?, compile_db?, clang_args?)` -> `ProtocolIR`
2. `mutforge_validate_spec(spec_path)` -> schema & round-trip check
3. `mutforge_run_fuzz(binary, spec_path?, time_sec?, out_dir?, filter?)` -> coverage summary + crash counts
4. `mutforge_stuck_branches(binary, profdata, min_hits?, top_k?, filter?)` -> frontier branch slices
5. `mutforge_prove_crash(binary, crash_input, minimize_out?, emit_repro_c?, target_fn?)` -> symbolized ASan/UBSan trace + minimized PoC + C reproducer
6. `mutforge_verify_patch(before_binary, after_binary, poc)` -> `FIXED | STILL_CRASHES | NO_REPRO`

## 5. v0.1 Exit Criteria Status

- Built with CMake + C++20 + Clang (Linux x86_64 / WSL2, zero external dependencies, CI via GitHub Actions) — **Done**
- Self-contained C++20 unit tests (`ctest`) under ASan+UBSan and Release builds — **Done**
- Built-in synthetic benchmark target (`targets/demo_proto`) with magic + length + CRC32 + stateful TLV + deep heap-buffer-overflow — **Done**
- Declarative protocol presets (`examples/someip.spec.json`, `examples/doip.spec.json`, `examples/png.spec.json`) — **Done**
- Zero-dependency stdio MCP server + full 6-tool end-to-end test — **Done**
- Real-world OSS C target benchmark (`randy408/libspng v0.7.4`, 3.3x branch coverage in 30s) — **Done**
- Additional OSS targets (`libcoap`, `vsomeip`) & AFL++ bridge — **Tracked for v0.2**
