# MutForge

[![CI](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml/badge.svg)](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C.svg)](CMakeLists.txt)
[![Dependencies: Zero](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)](CMakeLists.txt)

**Native-speed C++20 structure-aware fuzzing and ASan crash-proving engine for C/C++ developers and AI agents.**

Stop filing unverified static-analysis false positives. MutForge pairs a zero-dependency C++20 declarative structure-aware mutator (`LLVMFuzzerCustomMutator`), LLVM branch-frontier coverage slicing, and deterministic ASan/UBSan crash triage behind a single CLI and stdio MCP server.

<p align="center">
  <img src="docs/demo.svg" alt="MutForge CLI benchmark and ASan crash-proving demo" width="860" />
</p>

---

## Why MutForge?

Byte-level fuzzers (`libFuzzer`, `AFL++`) spend most of their budget failing protocol framing checks (magic headers, length fields, nested TLV records, CRC32/checksums). On the other hand, calling an LLM inside the fuzzing loop is orders of magnitude too slow, and asking LLMs to generate raw C++ mutators often fails to compile or introduces mutator-side UB.

MutForge separates **offline reasoning** (human or AI coding agent) from **native-speed execution**:

```text
C/C++ Target ──▶ [proto-extract] ──▶ ProtocolIR (Clang JSON AST + compile_commands.json)
                                            │
                  Human / AI Agent ◀────────┘  (or MCP: mcp/mutforge_mcp.py)
                         │ writes / refines declarative FrameSpec JSON
                         ▼
   [mutator-rt: LLVMFuzzerCustomMutator / CrossOver] ──▶ 60k–100k+ exec/s, 0 LLM calls in loop
           │                                       │
           ▼                                       ▼
    [cov-frontier]                          [crash-prover]
   stuck branches +                       ASan/UBSan triage, stable stack_hash,
   source snippets                        -minimize_crash=1, standalone .c repro,
                                          verify-patch (FIXED / STILL_CRASHES)
```

Core components:

1. **`proto-extract`** — Extracts compact `ProtocolIR` (target signatures, buffer-entry heuristics, structs, enums) from C/C++ source via Clang's JSON AST (`clang -Xclang -ast-dump=json`) with streaming `CompoundStmt` stripping (handles multi-thousand-line C files without blowing RAM) and `--compile-db` (`compile_commands.json`) support.
2. **`mutator-rt`** — Loads a declarative JSON **FrameSpec** (`const_bytes`, `uint`/`u8..u64`, `bytes`, `length_of`, `checksum` with `crc32_ieee`/`sum16`/`inet_csum16`/`xor8`, `tlv_list`) and drives `LLVMFuzzerCustomMutator` + `LLVMFuzzerCustomCrossOver` in native C++20, auto-repairing lengths and checksums on every mutation.
3. **`cov-frontier`** — Parses `llvm-cov export` branch data to rank **stuck frontier branches** (high hit count on one side, zero on the other) with exact source snippets.
4. **`crash-prover`** — Runs ASan/UBSan verification, normalizes stack frames into a deterministic cross-binary crash hash, minimizes crashing inputs (`-minimize_crash=1`), emits standalone single-file C reproducers (`--target-fn`), and verifies fixes (`verify-patch`: `FIXED` / `STILL_CRASHES` / `NO_REPRO`).
5. **`mutforge-mcp`** — Zero-dependency stdio MCP server exposing all 6 workflow primitives directly to Claude Code, Cursor, Codex, or Antigravity with zero extra API keys.

---

## Benchmarks

### 1. Real-World OSS C Target: `randy408/libspng v0.7.4` (Unmodified, 30s, Zero Seeds)

Unmodified [`libspng v0.7.4`](https://github.com/randy408/libspng) (`spng.c`, 4,390 lines of C) with strict PNG chunk CRC32 verification enabled (`SPNG_CRC_ERROR`), zero initial seed corpus, and **0 lines of custom C++ mutator code** — driven purely by the 20-line declarative [`examples/png.spec.json`](examples/png.spec.json):

| Engine | Elapsed (s) | Execs | Branch Coverage (`spng.c`) | Line Coverage (`spng.c`) |
| :--- | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 31.0 | 9,035,651 | 227 / 3,164 (7.2%) | 385 / 4,390 (8.8%) |
| **MutForge** (`png.spec.json`) | **31.0** | **1,946,786** | **755 / 3,164 (23.9%)** | **1,220 / 4,390 (27.8%)** |

- **3.3× branch coverage** and **3.2× line coverage** in 30 seconds at **~63k exec/s** (0 LLM calls in loop).
- Reproduce locally in one command: `./benchmarks/libspng/run_bench.sh ./build 30`.

### 2. Built-In Stateful Protocol Target: `targets/demo_proto` (15s)

`targets/demo_proto` is a binary protocol parser with a 4-byte magic header (`MFP1`), exact big-endian payload length, IEEE CRC32 verification, and a stateful TLV sequence (`AUTH` → `ROUTE_ENTRY` → `DIAG_CMD`) guarding a heap-buffer-overflow.

Measured on Linux x86_64 (Clang 14, `-fsanitize=fuzzer,address,undefined -fprofile-instr-generate -fcoverage-mapping`, 15s budget):

| Engine | Elapsed (s) | Execs | Branch Coverage | Line Coverage | Unique Crashes |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 16.0 | 15,327,041 | 27/74 (36.5%) | 42/105 (40.0%) | 0 |
| **MutForge** | **2.6** | **269,049** | **65/74 (87.8%)** | **95/105 (90.5%)** | **1** |

- Plain LibFuzzer executes 15.3M times and stalls behind the framing/CRC32/message-dispatch gates (`36.5%` branch coverage, `0` crashes).
- MutForge maintains valid framing, lengths, TLV structure, and IEEE CRC32 at ~103k exec/s, reaching `87.8%` branch coverage and proving the heap-buffer-overflow in **2.6 seconds** (consistent 0.9–2.6s across runs).

---

## Quickstart

### Build (Linux / WSL2, Clang + Ninja + CMake)

```bash
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DMUTFORGE_BUILD_DEMO_FUZZERS=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

*(Building `mutforge` and `mutforge_fuzzer_rt` without demo fuzzers also works cleanly with GCC 11+ via `-DMUTFORGE_BUILD_DEMO_FUZZERS=OFF`, and supports `cmake --install build --prefix /usr/local`.)*

### Run the 60-Second End-to-End Demo

```bash
# 1. Extract Protocol IR from C/C++ source (optionally pass --compile-db build/compile_commands.json)
./build/mutforge extract targets/demo_proto/demo_proto.c --symbol demo_proto_parse

# 2. Validate declarative FrameSpec (round-trip + CRC invariants)
./build/mutforge validate targets/demo_proto/demo_proto.spec.json

# 3. Head-to-head benchmark (Plain LibFuzzer vs MutForge)
./build/mutforge bench \
  --plain ./build/demo_fuzzer_plain \
  --mutforge ./build/demo_fuzzer_mutforge \
  --spec targets/demo_proto/demo_proto.spec.json \
  --filter demo_proto.c \
  --time 15

# 4. Inspect why Plain LibFuzzer got stuck
./build/mutforge frontier \
  --binary ./build/demo_fuzzer_plain \
  --profdata mutforge_bench/plain/campaign.profdata \
  --filter demo_proto.c --top 5

# 5. Prove crash, minimize PoC, emit standalone C reproducer, and verify patch
CRASH=$(ls mutforge_bench/mutforge/artifacts/* | head -n 1)
./build/mutforge prove --binary ./build/demo_fuzzer_mutforge --crash "$CRASH" \
  --minimize min_poc.bin --emit-repro repro.c --target-fn demo_proto_parse
./build/mutforge verify-patch \
  --before ./build/demo_fuzzer_plain \
  --after ./build/demo_fuzzer_patched \
  --poc min_poc.bin

# 6. Compile and run the standalone C reproducer (crashes unpatched, exits 0 patched)
clang -fsanitize=address,undefined -g targets/demo_proto/demo_proto.c repro.c -o repro_vuln
./repro_vuln   # triggers AddressSanitizer: heap-buffer-overflow
clang -DDEMO_PROTO_FIXED=1 -fsanitize=address,undefined -g targets/demo_proto/demo_proto.c repro.c -o repro_fixed
./repro_fixed  # exits 0 cleanly
```

### Example Protocol FrameSpecs

Ready-to-validate declarative specs are included under [`examples/`](examples/):

- [`examples/png.spec.json`](examples/png.spec.json) — PNG (`IHDR` + ancillary chunk + `IDAT` + `IEND`) with per-chunk IEEE CRC32 (used in the `libspng` benchmark above).
- [`examples/someip.spec.json`](examples/someip.spec.json) — AUTOSAR SOME/IP header with multi-field `length_of`, protocol version constant, and message/return-code enums.
- [`examples/doip.spec.json`](examples/doip.spec.json) — ISO 13400 DoIP framing (`0x02FD` version pair, payload type enum, `length_field`-bound payload).

```bash
./build/mutforge validate examples/png.spec.json
./build/mutforge validate examples/someip.spec.json
./build/mutforge validate examples/doip.spec.json
```

---

## Integrating Your Own LibFuzzer Target

Link `mutforge_fuzzer_rt` into any LibFuzzer executable — no changes to `LLVMFuzzerTestOneInput` are needed:

```cmake
target_link_libraries(my_fuzzer PRIVATE mutforge_fuzzer_rt)
```

Then pass your FrameSpec at runtime:

```bash
MUTFORGE_SPEC=path/to/protocol.spec.json ./my_fuzzer corpus/
```

---

## Connecting to AI Coding Agents (MCP)

`mcp/mutforge_mcp.py` uses Python's standard library only (no `pip install`). Add to your MCP client config:

```json
{
  "mcpServers": {
    "mutforge": {
      "command": "python3",
      "args": ["/path/to/mutforge/mcp/mutforge_mcp.py"],
      "env": {
        "MUTFORGE_BIN": "/path/to/mutforge/build/mutforge"
      }
    }
  }
}
```

Exposed tools (all 6 verified end-to-end in [`tests/test_mcp.py`](tests/test_mcp.py)):
- `mutforge_extract_ir`
- `mutforge_validate_spec`
- `mutforge_run_fuzz`
- `mutforge_stuck_branches`
- `mutforge_prove_crash`
- `mutforge_verify_patch`

---

## Roadmap

- **v0.1** (current): C++20 `mutator-rt`, `proto-extract` (with `compile_commands.json` + streaming AST filter), `cov-frontier`, `crash-prover`, `mutforge-mcp`, `demo_proto` & `libspng` benchmarks, CI.
- **v0.2**: Multi-frame stateful sequence specs, AFL++ custom mutator bridge (`afl_custom_fuzz`), additional real-world OSS benchmarks (`libcoap`, `vsomeip`).
- **v0.3**: Expanded automotive/IoT protocol preset library (UDS, CAN-ISOTP, MQTT) and public vulnerability trophy case.

## License

Apache-2.0 — see [LICENSE](LICENSE).
