# RFC-001: MutForge Architecture & Data Contracts

- **Status**: Draft (v0.1 Baseline)
- **Author**: ulinkcode
- **Updated**: 2026-12-21

## 1. Problem Statement

Existing LLM-assisted fuzzing tools suffer from two structural limitations:

1. **Fragile mutator/harness synthesis**: Asking an LLM to write raw C++ `LLVMFuzzerCustomMutator` code frequently breaks compilation or introduces mutator-side UB, while plain byte-level LibFuzzer/AFL++ stalls on protocol framing checks (magic bytes, length fields, nested TLV, CRC/checksums).
2. **High false-positive rate in AI-assisted vulnerability auditing**: Coding agents (Claude Code, Cursor, Codex, etc.) lack a fast, deterministic native engine to turn suspected C/C++ memory-safety bugs into ASan/UBSan-verified minimal PoCs.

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
      | 1. proto-extract  (Clang libclang AST) |
      | 2. mutator-rt     (Declarative C++20)  |
      | 3. cov-frontier   (llvm-cov JSON)      |
      | 4. crash-prover   (ASan/UBSan triage)  |
      +----------------------------------------+
```

## 3. Core Components & Contracts

### 3.1 `proto-extract` (Static Protocol & Target IR)

Consumes `compile_commands.json` + target function name(s) via `libclang` and emits a compact JSON IR (`ProtocolIR`):

- Target function signature, parameter types, pointer+size pair heuristics
- Referenced `struct` / `union` layouts (field names, primitive types, bit widths, array lengths)
- Relevant `enum` and `#define` constants (magic numbers, opcodes, message types)
- Candidate init/destroy helpers in the same translation unit

### 3.2 `mutator-rt` (Declarative Structure-Aware Mutator Runtime)

Instead of generating ad-hoc C++ mutators per protocol, callers supply a small declarative **Frame Spec** (JSON/YAML in v0.1). `mutator-rt` loads the spec once at startup and implements `LLVMFuzzerCustomMutator` (and later AFL++ `afl_custom_fuzz`) at native C++20 speed.

**v0.1 Supported Field Primitives**:
- `const_bytes`: fixed magic / protocol version header
- `uint` (`u8`, `u16`, `u32`, `u64`, `endian: le | be`, optional `enum_values` / `range`)
- `bytes`: variable-length payload with optional `min_len` / `max_len`
- `length_of`: integer field automatically recomputed from target field(s) or remaining frame length
- `checksum`: automatically recomputed over a declared byte range (`crc32_ieee`, `sum16`, `xor8`)
- `tlv_list`: repeated `(tag, length, value)` records with automatic length fixups

**Mutation Strategy (hot loop)**:
- Parse seed into structured AST if valid (fallback to structured synthesis if not)
- Apply weighted semantic mutations (flip enum/opcode, boundary integers, insert/delete/duplicate TLV items, mutate payload via `LLVMFuzzerMutate`)
- Re-serialize and auto-repair all `length_of` and `checksum` fields before returning to LibFuzzer

### 3.3 `cov-frontier` (Stuck-Branch Frontier Analyzer)

Consumes `llvm-cov export` JSON produced from a short fuzzing campaign (e.g., 60s):
- Identifies branches where one side has high execution count (`>= threshold`) and the opposite side has `0` hits
- Ranks frontier branches by hit frequency and proximity to target functions
- Emits a compact JSON report with `file`, `line`, `taken_count`, `untaken_count`, and a minimal `+/- 10` line source snippet

### 3.4 `crash-prover` (Deterministic Crash Triage & Patch Verification)

- Runs LibFuzzer/standalone harness under `-fsanitize=address,undefined`
- Deduplicates crashes by top-N normalized stack frames
- Minimizes crashing input (`-minimize_crash=1`)
- Generates a standalone single-file C/C++ reproducer (no fuzzing harness required)
- Supports `verify-patch`: re-runs minimized PoC against patched binary to confirm crash resolution

## 4. MCP Server Surface (`mutforge-mcp`, planned for v0.2)

Thin stdio MCP wrapper exposing 6 focused tools so any coding agent can drive MutForge directly:

1. `mutforge_extract_ir(compile_db, symbol)` -> `ProtocolIR`
2. `mutforge_validate_spec(spec)` -> schema & round-trip check
3. `mutforge_run_fuzz(target, spec, duration_sec, corpus_dir)` -> coverage summary + crash IDs
4. `mutforge_stuck_branches(profdata, binary, top_k)` -> frontier branch slices
5. `mutforge_prove_crash(target, crash_input)` -> symbolized ASan/UBSan trace + minimized PoC
6. `mutforge_verify_patch(target_before, target_after, poc)` -> `FIXED | STILL_CRASHES | NO_REPRO`

## 5. v0.1 Scope & Exit Criteria

- Built with CMake + C++20 + Clang (WSL2 / Linux x64 primary target, CI via GitHub Actions)
- Unit tests (GoogleTest) for `mutator-rt`, `cov-frontier`, and `crash-prover`
- Built-in synthetic benchmark target (`targets/demo_proto`) with magic + length + CRC32 + TLV + deep heap-buffer-overflow demonstrating:
  - Plain LibFuzzer (60s): blocked at framing/CRC checks, 0 crashes
  - MutForge (60s): penetrates framing, 4x+ branch coverage, reproducible ASan crash + minimized PoC
- Real-world benchmark verification on 2 OSS C targets (`can-utils`, `libcoap`)
