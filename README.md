# MutForge

[![CI](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml/badge.svg)](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml)

English | [简体中文](README.zh-CN.md)

Zero-dependency C++20 structure-aware mutator, coverage frontier analyzer, and crash prover for LibFuzzer and AFL++ (with a stdio MCP server).

## Overview

MutForge loads a declarative JSON [FrameSpec](docs/framespec.md) (`const_bytes`, `uint`, `varint`, `bitfield`, `bytes` with optional `charset`, `cstring`, `length_of`, `count_of`, `checksum`, `tlv_list`, `chunk_list`, `switch`, `repeat`, `struct`, `$defs`/`ref`) and repairs lengths (fixed or varint), item counts, bitfields, and checksums (`crc32_ieee`, `crc16_modbus`, `adler32`, `sum16`, `inet_csum16`, `xor8`) in native C++20 on every mutation.

Components:
- `mutforge::fuzzer_rt` — static library exporting `LLVMFuzzerCustomMutator` and `LLVMFuzzerCustomCrossOver` (fails closed at startup if `MUTFORGE_SPEC` cannot be loaded, and writes a per-PID atomic SHA-256 handshake verified by `fuzz --spec` and `bench`)
- `mutforge::core` / `mutforge::engine` — reusable C++20 SDK for FrameSpec parsing, wire serialization, recursive structural mutation/crossover, dictionary injection, `llvm-cov` frontier analysis (with blocker hints), and ASan/UBSan/MSan/TSan/LSan/signal crash proving
- `libmutforge_afl.so` — AFL++ custom mutator C ABI (`afl_custom_init`, `afl_custom_fuzz`, `afl_custom_havoc_mutation_probability`, `afl_custom_havoc_mutation`, `afl_custom_post_process`, `afl_custom_deinit`) with shared atomic SHA-256 handshake and fast `repair()`, integrated via `mutforge fuzz --engine aflpp`
- `mutforge` CLI — `init`, `extract`, `draft`, `dict`, `validate`, `inspect`, `seed`, `fuzz`, `frontier`, `prove`, `verify-patch`, `bench`
- `mcp/mutforge_mcp.py` — stdlib-only stdio MCP server exposing 10 CLI workflows, with streaming `notifications/progress` and race-free `notifications/cancelled`

No external C++ or Python dependencies. See [docs/framespec.md](docs/framespec.md), [docs/framespec.schema.json](docs/framespec.schema.json), and [docs/architecture.md](docs/architecture.md).

## Quickstart (Docker)

Run a reproducible 60-second A/B comparison (Plain LibFuzzer vs MutForge) on unmodified `stephane/libmodbus v3.1.11` with zero host toolchain setup:

```bash
docker build -f benchmarks/libmodbus/Dockerfile -t mutforge-libmodbus .
docker run --rm mutforge-libmodbus
```

## Supported Platforms

| Platform | Status | Notes |
| :--- | :--- | :--- |
| Linux x86_64 | Supported | Clang 14+ for LibFuzzer / `extract` / `draft`; GCC 11+ for core CLI & tests |
| Windows WSL2 (Linux) | Supported | Wrap ASan runs with `setarch x86_64 -R` if kernel ASLR conflicts with shadow memory |
| Native Windows (MSVC/MinGW) | Unsupported | Process control and AFL bridge rely on POSIX `fork`, process groups, and `dlopen` |

## Build & Install

Requires CMake 3.20+, Ninja, and Clang (for LibFuzzer demo targets, `extract`, and `draft`). Core CLI, unit tests, and `libmutforge_afl.so` also build with GCC 11+ (`-DMUTFORGE_BUILD_DEMO_FUZZERS=OFF`).

```bash
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DMUTFORGE_BUILD_DEMO_FUZZERS=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

Install binary, C++ SDK (`mutforge::engine`, `mutforge::core`, `mutforge::fuzzer_rt`), `libmutforge_afl.so`, headers, MCP server, JSON Schema, and example specs:

```bash
cmake --install build --prefix /usr/local
```

## Usage

### Authoring and Debugging a FrameSpec

Scaffold a full dual-mode target project or a spec skeleton from C/C++ source, extract a dictionary, batch-validate real captures, and inspect/repair frames:

```bash
# Scaffold a ready-to-build LibFuzzer + AFL++ project
./build/mutforge init --name my_proto -o /tmp/my_proto_fuzz --source targets/demo_proto/demo_proto.c --struct DemoFrameHeader

# Inspect Clang AST IR (functions, structs, enums) and extract a .dict file
./build/mutforge extract targets/demo_proto/demo_proto.c --symbol demo_proto_parse
./build/mutforge dict targets/demo_proto/demo_proto.c -o /tmp/my_proto.dict

# Generate samples, batch-validate with failure clustering, and inspect/repair a capture
./build/mutforge seed targets/demo_proto/demo_proto.spec.json -o /tmp/demo_seeds --count 4
./build/mutforge validate targets/demo_proto/demo_proto.spec.json --sample-dir /tmp/demo_seeds
./build/mutforge inspect targets/demo_proto/demo_proto.spec.json /tmp/demo_seeds/seed_00000.bin
```

### LibFuzzer Integration

Link `mutforge::fuzzer_rt` without modifying `LLVMFuzzerTestOneInput`:

```cmake
find_package(mutforge 0.6 REQUIRED)
target_link_libraries(my_fuzzer PRIVATE mutforge::fuzzer_rt)
```

```bash
MUTFORGE_SPEC=examples/png.spec.json ./my_fuzzer corpus/
```

By default, the mutator injects a small rate of malformed frames to exercise error-handling paths: `MUTFORGE_BAD_LENGTH_PCT=3`, `MUTFORGE_BAD_CHECKSUM_PCT=3`, and `MUTFORGE_RAW_FALLBACK_PCT=5`. Set any of these environment variables to `0` for strictly repaired frames only. Optional `MUTFORGE_DICT=/path/to/proto.dict` enables dictionary token injection into `bytes`/`cstring`/TLV fields.

### AFL++ Integration

Run directly through the unified CLI (handles `AFL_CUSTOM_MUTATOR_LIBRARY`, auto-seeding, SHA-256 handshake verification, `fuzzer_stats`, and crash triage):

```bash
AFL_USE_ASAN=1 AFL_USE_UBSAN=1 afl-clang-fast++ -DMUTFORGE_AFL_STANDALONE \
  -std=c++20 targets/demo_proto/fuzz_demo.cpp targets/demo_proto/demo_proto.c -o demo_afl
./build/mutforge fuzz ./demo_afl --engine aflpp \
  --spec targets/demo_proto/demo_proto.spec.json --time 30
```

Or load `libmutforge_afl.so` manually:

```bash
AFL_CUSTOM_MUTATOR_LIBRARY=./build/libmutforge_afl.so \
MUTFORGE_SPEC=examples/png.spec.json \
afl-fuzz -i in/ -o out/ -- ./my_target @@
```

### CLI Workflow (`demo_proto`)

Run `mutforge <command> --help` for per-subcommand flags. `fuzz` and `bench` write isolated timestamped directories under `./mutforge_runs/` with a SHA-256 `run.json` provenance manifest; resume a previous run directly via `mutforge fuzz --resume --out <run_dir> --time 60`. Toolchain binaries can be overridden with `MUTFORGE_CLANG`, `MUTFORGE_CLANGXX`, `MUTFORGE_LLVM_PROFDATA`, and `MUTFORGE_LLVM_COV`.

```bash
./build/mutforge bench \
  --plain ./build/demo_fuzzer_plain \
  --mutforge ./build/demo_fuzzer_mutforge \
  --spec targets/demo_proto/demo_proto.spec.json \
  --filter demo_proto.c --time 15 --out ./bench_demo

./build/mutforge frontier \
  --binary ./build/demo_fuzzer_plain \
  --profdata ./bench_demo/plain/campaign.profdata \
  --filter demo_proto.c --top 5

CRASH=$(find ./bench_demo/mutforge/artifacts -type f | head -n 1)
./build/mutforge prove --binary ./build/demo_fuzzer_mutforge --crash "$CRASH" \
  --minimize min_poc.bin --emit-repro repro.c --target-fn demo_proto_parse

./build/mutforge verify-patch \
  --before ./build/demo_fuzzer_plain \
  --after ./build/demo_fuzzer_patched \
  --poc min_poc.bin
```

### MCP Server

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

Tools: `mutforge_extract_ir`, `mutforge_draft_spec`, `mutforge_extract_dict`, `mutforge_validate_spec`, `mutforge_inspect_sample`, `mutforge_repair_sample`, `mutforge_run_fuzz`, `mutforge_stuck_branches`, `mutforge_prove_crash`, `mutforge_verify_patch`.

## Real-World Findings

- **`COVESA/vsomeip` v3.8.1** (`ac38f68`) — 1-byte heap buffer over-read & `size_t` overflow in `deserializer::look_ahead()` (all 3 overloads, hit in 0.10s via standalone SOME/IP-SD harness); fix submitted in [PR #1084](https://github.com/COVESA/vsomeip/pull/1084) (fixes `#1083`).
- **`nanomq/NanoNNG`** (`87c4034`) — NULL pointer passed to `memchr()` on empty MQTT v5 `RESPONSE_TOPIC` across 3 property validators (hit in 4.05s); fix submitted in [PR #1748](https://github.com/nanomq/NanoNNG/pull/1748).
- Additional finding(s) are currently under coordinated disclosure.

## Benchmarks

Measured on Linux x86_64 (WSL2) with Clang 14 (`-fsanitize=fuzzer,address,undefined -fprofile-instr-generate -fcoverage-mapping`). Both engines start from **0 initial seeds** (empty corpus) under identical time budgets. Raw multi-run benchmark bundles are attached to GitHub Releases rather than committed to git.

### `stephane/libmodbus` v3.1.11 (`modbus.c`, 3× 5-minute paired runs, identical seeds)

Spec: [examples/modbus_rtu.spec.json](examples/modbus_rtu.spec.json). Reproduce: `python3 benchmarks/libmodbus/run_evidence.py ./build /tmp/modbus-evidence --duration 300 --runs 3` or `./benchmarks/libmodbus/run_bench.sh ./build 60`.

| Engine | Median Branch Coverage | Wins (3 pairs) | Coverage Scope |
| :--- | ---: | ---: | :--- |
| Plain LibFuzzer | 21.5% | 0/3 | `campaign` (complete) |
| **MutForge** | **28.2%** (+6.7 pp) | **3/3** | `campaign` (complete) |

### `randy408/libspng` v0.7.4 (`spng.c`, `SPNG_CRC_ERROR`, 30s)

Spec: [examples/png.spec.json](examples/png.spec.json). Reproduce: `./benchmarks/libspng/run_bench.sh ./build 30`.

| Engine | Elapsed (s) | Stop Reason | Execs | Branch Coverage | Line Coverage |
| :--- | ---: | :--- | ---: | ---: | ---: |
| Plain LibFuzzer | 31.0 | `time_budget` | 8,472,041 | 656/3,164 (20.7%) | 1,048/4,392 (23.9%) |
| **MutForge** | 31.0 | `time_budget` | 1,724,600 | **913/3,164 (28.9%)** | **1,364/4,392 (31.1%)** |

### `targets/demo_proto` — Crash Discovery (magic + length + CRC32 + stateful TLV, 15s budget)

LibFuzzer stops upon its first crash and ASan exits before flushing `.profraw`, so coverage on the crashing side is marked `N/A (corpus_only)` rather than comparing an incomplete corpus replay against Plain's full 15s campaign.

| Engine | Elapsed (s) | Stop Reason | Coverage Scope | Execs | Branch Coverage | Line Coverage | Unique Crashes |
| :--- | ---: | :--- | :--- | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 16.0 | `time_budget` | `campaign` | 11,959,481 | 27/74 (36.5%) | 40/103 (38.8%) | 0 |
| **MutForge** | **0.9** | `crash_found` | `corpus_only` | 77,266 | N/A (`corpus_only`) | N/A (`corpus_only`) | **1** |

### `c-ares/c-ares` v1.34.9 (`ares_dns_*.c`, no checksum, 3× 60s paired runs, identical seeds)

Spec: [benchmarks/c-ares/cares_dns.spec.json](benchmarks/c-ares/cares_dns.spec.json). Reproduce: `setarch x86_64 -R python3 benchmarks/c-ares/run_evidence.py ./build /var/tmp/mf_cares_evidence --duration 60 --runs 3 --seed-base 2000 --overwrite`.

| Engine | Median Branch Coverage | Median Line Coverage | Median exec/s | Wins (3 pairs) | Coverage Scope |
| :--- | ---: | ---: | ---: | ---: | :--- |
| Plain LibFuzzer | **56.69%** | **61.19%** | 69,340 | 3/3 | `campaign` (complete) |
| MutForge | 55.88% (-0.81 pp) | 60.24% (-0.94 pp) | 35,973 | 0/3 | `campaign` (complete) |

DNS wire parsing in `c-ares` has no checksums or multi-byte magic gates, and `cares_dns.spec.json` does not model DNS compression pointers. Switching labels from per-character `repeat` to native `bytes` with `charset` (`alnum`/`printable`) raised MutForge throughput from **29,261 to 35,973 exec/s (+22.9%, 0.37× → 0.52× Plain)** and lifted median branch coverage from **55.67% to 55.88%** (narrowing the gap from -0.85 pp to -0.81 pp; -1.05 pp in the initial pass).

### `obgm/libcoap` v4.3.5 (`coap_pdu.c`, UDP, no checksum, 20s)

Spec: [examples/coap.spec.json](examples/coap.spec.json). Reproduce: `./benchmarks/libcoap/run_bench.sh ./build 20`.

| Engine | Elapsed (s) | Stop Reason | Execs | Branch Coverage | Line Coverage |
| :--- | ---: | :--- | ---: | ---: | ---: |
| Plain LibFuzzer | 21.0 | `time_budget` | 1,289,831 | 291/742 (39.2%) | 482/1,191 (40.5%) |
| MutForge | 21.1 | `time_budget` | 1,239,868 | 276/742 (37.2%) | 475/1,191 (39.9%) |

For thin unchecksummed headers like CoAP UDP, byte-level LibFuzzer already penetrates easily and both run near parity; gains come from formats with checksums, length bindings, or multi-chunk framing.

## Example Specs

- [examples/png.spec.json](examples/png.spec.json) — PNG (`IHDR` + `chunk_list` with per-chunk CRC32 + `IEND`)
- [examples/modbus_rtu.spec.json](examples/modbus_rtu.spec.json) — Modbus RTU (`switch` over function codes + LE `crc16_modbus`)
- [examples/modbus_tcp.spec.json](examples/modbus_tcp.spec.json) — Modbus TCP multi-frame MBAP + PDU session (`repeat` + `length_of` + `switch`)
- [examples/mqtt.spec.json](examples/mqtt.spec.json) — MQTT v3.1.1 multi-packet stream (`repeat` + `length_of` `encoding: "mqtt"` + `switch`)
- [examples/dns.spec.json](examples/dns.spec.json) — RFC 1035 DNS (`$defs` + `count_of` + `repeat` questions/answers + RDATA length binding; compression pointers not modeled)
- [examples/uds.spec.json](examples/uds.spec.json) — ISO 14229 UDS (`switch` over automotive diagnostic service IDs)
- [examples/icmp.spec.json](examples/icmp.spec.json) — ICMPv4 (self-covering `inet_csum16` + `switch` on type)
- [examples/coap.spec.json](examples/coap.spec.json) — RFC 7252 CoAP UDP (`bitfield` with `tkl` length binding)
- [examples/someip.spec.json](examples/someip.spec.json) — AUTOSAR SOME/IP header skeleton
- [examples/doip.spec.json](examples/doip.spec.json) — ISO 13400 DoIP frame
- [examples/zlib.spec.json](examples/zlib.spec.json) — RFC 1950 zlib **envelope skeleton** (header + `adler32`; deflate bitstream kept as opaque `bytes`)

## License

Apache-2.0. See [LICENSE](LICENSE).
