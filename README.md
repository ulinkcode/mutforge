# MutForge

[![CI](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml/badge.svg)](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml)

English | [简体中文](README.zh-CN.md)

C++20 structure-aware mutator, coverage frontier analyzer, and crash prover for LibFuzzer (with an AFL++ C ABI shared library and stdio MCP wrapper).

## Overview

MutForge loads a declarative JSON [FrameSpec](docs/framespec.md) (`const_bytes`, `uint`, `bitfield`, `bytes`, `length_of`, `checksum`, `tlv_list`, `chunk_list`, `switch`) and repairs lengths, bitfields, and checksums (`crc32_ieee`, `crc16_modbus`, `adler32`, `sum16`, `inet_csum16`, `xor8`) in native C++20 on every mutation.

## Ten-minute quickstart: libmodbus

Docker is the only host prerequisite. The image pins Ubuntu, Clang/LLVM, and the `libmodbus v3.1.11` commit, builds the ASan/coverage/MutForge targets, and runs a 60-second comparison:

```bash
docker build -f benchmarks/libmodbus/Dockerfile -t mutforge-libmodbus .
docker run --rm mutforge-libmodbus quickstart
```

The formal evidence bundle uses three 5-minute paired runs with identical seeds: all six runs had complete coverage, MutForge's median branch coverage rose from 22.55% (Plain) to 28.19% (+5.64 percentage points), and MutForge won 3/3 pairs. Raw results and reproduction commands are in [`benchmarks/evidence/libmodbus-v3.1.11/`](benchmarks/evidence/libmodbus-v3.1.11/README.md).

The v0.4 line includes the hot-path optimization. Across five interleaved release microbenchmark rounds of 1,000,000 operations each, median ns/op fell by about 50.1% / 53.2% / 54.6% (2.01x–2.20x) for `modbus_rtu` / `png` / `demo_proto`; full 1,000,000-mutation trajectory hashes matched. Median peak RSS rose from 4,408 to 4,448 KiB (+0.9%, within the 1.25x gate). Raw rounds and host metadata are in [`benchmarks/evidence/mutator-v0.4/`](benchmarks/evidence/mutator-v0.4/README.md).

The v0.4 libmodbus rerun also had complete coverage in all runs: MutForge median branches were 28.19% versus Plain 21.51% (+6.68 pp, 3/3 wins). MutForge median throughput was 70,659 exec/s, about 19% above v0.3 but below the 120,000 exec/s target, so the 60-minute long-run gate remains closed. The full negative result is in [`benchmarks/evidence/libmodbus-v3.1.11-v0.4/`](benchmarks/evidence/libmodbus-v3.1.11-v0.4/README.md).

Components:
- `mutforge_fuzzer_rt` — static library exporting `LLVMFuzzerCustomMutator` and `LLVMFuzzerCustomCrossOver` (fails closed at startup if `MUTFORGE_SPEC` cannot be loaded, and writes a runtime handshake marker verified by `fuzz --spec` and `bench`)
- `libmutforge_afl.so` — AFL++ custom mutator C ABI prototype (`afl_custom_init`, `afl_custom_fuzz`, `afl_custom_post_process`, `afl_custom_deinit`; verified via `dlopen` ABI tests in `tests/test_afl_bridge.cpp`, end-to-end `afl-fuzz` is not run in CI)
- `mutforge` CLI — `extract` (Clang AST IR), `draft` (scaffold FrameSpec from a C/C++ struct with packed/padding/bitfield layout warnings), `validate` (strict schema + min-size + self-roundtrip + strict `--sample` verification), `seed` (validates every generated seed), `fuzz` (fail-closed, runtime handshake check, isolated run dirs), `frontier` (`llvm-cov`), `prove` (ASan/UBSan or fatal-signal triage, `-minimize_crash=1`, C reproducer harness), `verify-patch`, `bench` (identical initial corpus, runtime handshake + required coverage gate)
- `mcp/mutforge_mcp.py` — stdlib-only stdio MCP server wrapping 7 CLI workflows, with streaming `notifications/progress` and `notifications/cancelled` support

No external C++ or Python dependencies. See [docs/framespec.md](docs/framespec.md), [docs/framespec.schema.json](docs/framespec.schema.json), and [docs/architecture.md](docs/architecture.md).

## Supported Platforms

| Platform | Status | Notes |
| :--- | :--- | :--- |
| Linux x86_64 | Supported | Clang 14+ for LibFuzzer / `extract` / `draft`; GCC 11+ for core CLI & tests |
| Windows WSL2 (Linux) | Supported | Wrap ASan runs with `setarch x86_64 -R` if kernel ASLR conflicts with shadow memory |
| Native Windows (MSVC/MinGW) | Unsupported | Process control and AFL bridge rely on POSIX `fork`, process groups, and `dlopen` |

## Build

Requires CMake 3.20+, Ninja, and Clang (for LibFuzzer demo targets, `extract`, and `draft`). Core CLI, unit tests, and `libmutforge_afl.so` also build with GCC 11+ (`-DMUTFORGE_BUILD_DEMO_FUZZERS=OFF`).

```bash
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DMUTFORGE_BUILD_DEMO_FUZZERS=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

Install binary, C++ SDK (`mutforge::core`, `mutforge::fuzzer_rt`), `libmutforge_afl.so`, headers, MCP server, JSON Schema, and example specs:

```bash
cmake --install build --prefix /usr/local
```

## Usage

### Writing a FrameSpec

Start from a C/C++ header or source file to scaffold a draft, then edit magic constants, `length_of`, and `checksum` bindings (see [docs/framespec.md](docs/framespec.md)):

```bash
# Inspect Clang AST IR (functions, structs, enums)
./build/mutforge extract targets/demo_proto/demo_proto.c --symbol demo_proto_parse

# Scaffold an editable FrameSpec from a C struct
./build/mutforge draft targets/demo_proto/demo_proto.c --struct DemoFrameHeader -o my.spec.json

# Generate a valid seed and strictly validate it (or pass real captured packets)
./build/mutforge seed targets/demo_proto/demo_proto.spec.json -o /tmp/demo_seeds --count 1
./build/mutforge validate targets/demo_proto/demo_proto.spec.json --sample /tmp/demo_seeds/seed_00000.bin
```

### LibFuzzer

Link `mutforge::fuzzer_rt` (via `find_package(mutforge)` or `add_subdirectory`) without modifying `LLVMFuzzerTestOneInput`:

```cmake
find_package(mutforge REQUIRED)
target_link_libraries(my_fuzzer PRIVATE mutforge::fuzzer_rt)
```

```bash
MUTFORGE_SPEC=examples/png.spec.json ./my_fuzzer corpus/
```

By default, the mutator intentionally injects a small rate of malformed frames to exercise parser error-handling paths: `MUTFORGE_BAD_LENGTH_PCT=3` (3% bad `length_of`), `MUTFORGE_BAD_CHECKSUM_PCT=3` (3% bad checksum), and `MUTFORGE_RAW_FALLBACK_PCT=5` (5% raw `LLVMFuzzerMutate` fallback). Set any of these environment variables to `0` if you want strictly valid repaired frames only.

### AFL++ (C ABI prototype)

```bash
AFL_CUSTOM_MUTATOR_LIBRARY=./build/libmutforge_afl.so \
MUTFORGE_SPEC=examples/png.spec.json \
afl-fuzz -i in/ -o out/ -- ./my_target @@
```

### CLI workflow (`demo_proto`)

Run `mutforge <command> --help` for per-subcommand flags. `fuzz` and `bench` create fresh timestamped directories under `./mutforge_runs/` with a `run.json` provenance manifest; `--resume` verifies the target binary, spec, dictionary, input corpus, fuzzer arguments, effective jobs/workers, auto-seed count, target cwd, and mutator environment, then appends each invocation to `runs[]`. Without explicit `--workers`, manifests record `workers: 0, workers_mode: "auto"`; multi-job logs are archived under the run's `job_logs/` directory and totals are summed across every job. Single-job runs inherit the caller cwd by default, multi-job runs use `job_logs/`, and `--target-cwd <dir>` applies the same target cwd to pre-flight and the campaign. `fuzz` also supports `--dict`, `--jobs`, `--workers`, `--rss-limit-mb`, `--timeout-per-input`, and repeatable `--fuzzer-arg`; `bench --json` emits versioned configuration, raw per-engine metrics, coverage completeness, and comparison values. Override toolchain paths via `MUTFORGE_CLANG`, `MUTFORGE_CLANGXX`, `MUTFORGE_LLVM_PROFDATA`, and `MUTFORGE_LLVM_COV`.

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
# Emits a C reproducer harness (link against the target implementation to compile)
./build/mutforge prove --binary ./build/demo_fuzzer_mutforge --crash "$CRASH" \
  --minimize min_poc.bin --emit-repro repro.c --target-fn demo_proto_parse

# Requires a sanitizer/signal crash on --before and a clean exit (0) on --after
./build/mutforge verify-patch \
  --before ./build/demo_fuzzer_plain \
  --after ./build/demo_fuzzer_patched \
  --poc min_poc.bin
```

### MCP server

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

Tools: `mutforge_extract_ir`, `mutforge_draft_spec`, `mutforge_validate_spec`, `mutforge_run_fuzz`, `mutforge_stuck_branches`, `mutforge_prove_crash`, `mutforge_verify_patch`.

## Benchmarks

Measured on Linux x86_64 (WSL2) with Clang 14 (`-fsanitize=fuzzer,address,undefined -fprofile-instr-generate -fcoverage-mapping`). Both engines start from **0 initial seeds** (empty corpus) under identical time budgets.

### `randy408/libspng` v0.7.4 (`spng.c`, `SPNG_CRC_ERROR`, 30s)

Spec: [examples/png.spec.json](examples/png.spec.json). Reproduce: `./benchmarks/libspng/run_bench.sh ./build 30`.

| Engine | Elapsed (s) | Stop Reason | Execs | Branch Coverage | Line Coverage |
| :--- | ---: | :--- | ---: | ---: | ---: |
| Plain LibFuzzer | 31.0 | `time_budget` | 8,472,041 | 656/3,164 (20.7%) | 1,048/4,392 (23.9%) |
| MutForge | 31.0 | `time_budget` | 1,724,600 | 913/3,164 (28.9%) | 1,364/4,392 (31.1%) |

### `stephane/libmodbus` v3.1.11 (`modbus.c`, RTU `check_integrity` + `modbus_reply`, 20s)

Spec: [examples/modbus_rtu.spec.json](examples/modbus_rtu.spec.json) (`switch` over function codes + `crc16_modbus`). Reproduce: `./benchmarks/libmodbus/run_bench.sh ./build 20`.

| Engine | Elapsed (s) | Stop Reason | Execs | Branch Coverage | Line Coverage |
| :--- | ---: | :--- | ---: | ---: | ---: |
| Plain LibFuzzer | 21.0 | `time_budget` | 8,589,711 | 91/674 (13.5%) | 271/1,545 (17.5%) |
| MutForge | 18.9 | `time_budget` | 1,094,180 | 188/674 (27.9%) | 526/1,545 (34.0%) |

### `targets/demo_proto` — Crash Discovery (magic + length + CRC32 + stateful TLV, 15s budget)

Note: LibFuzzer stops upon its first crash and ASan exits before flushing `.profraw`, so MutForge stopped early at `0.9s` (`crash_found`, `coverage_scope: corpus_only`). Coverage is marked `N/A (corpus_only)` in the A/B table rather than comparing an incomplete corpus replay against Plain's full 15s campaign (partial `corpus_only` replay on MutForge covered 69/74 branches and 95/103 lines before the crashing artifact).

| Engine | Elapsed (s) | Stop Reason | Coverage Scope | Execs | Branch Coverage | Line Coverage | Unique Crashes |
| :--- | ---: | :--- | :--- | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 16.0 | `time_budget` | `campaign` | 11,959,481 | 27/74 (36.5%) | 40/103 (38.8%) | 0 |
| MutForge | 0.9 | `crash_found` | `corpus_only` | 77,266 | N/A (`corpus_only`) | N/A (`corpus_only`) | 1 |

### `obgm/libcoap` v4.3.5 (`coap_pdu.c`, UDP, no checksum, 20s)

Spec: [examples/coap.spec.json](examples/coap.spec.json). Reproduce: `./benchmarks/libcoap/run_bench.sh ./build 20`.

| Engine | Elapsed (s) | Stop Reason | Execs | Branch Coverage | Line Coverage |
| :--- | ---: | :--- | ---: | ---: | ---: |
| Plain LibFuzzer | 21.0 | `time_budget` | 1,289,831 | 291/742 (39.2%) | 482/1,191 (40.5%) |
| MutForge | 21.1 | `time_budget` | 1,239,868 | 276/742 (37.2%) | 475/1,191 (39.9%) |

For thin unchecksummed headers like CoAP UDP (2-bit version check), byte-level LibFuzzer already penetrates easily and both run near parity; gains come from formats with checksums, length bindings, or multi-chunk framing.

## Example Specs

- [examples/png.spec.json](examples/png.spec.json) — PNG (`IHDR` + `chunk_list` with per-chunk CRC32 + `IEND`)
- [examples/modbus_rtu.spec.json](examples/modbus_rtu.spec.json) — Modbus RTU (`switch` over function codes + LE `crc16_modbus`)
- [examples/uds.spec.json](examples/uds.spec.json) — ISO 14229 UDS (`switch` over automotive diagnostic service IDs)
- [examples/icmp.spec.json](examples/icmp.spec.json) — ICMPv4 (self-covering `inet_csum16` + `switch` on type)
- [examples/coap.spec.json](examples/coap.spec.json) — RFC 7252 CoAP UDP (`bitfield` with `tkl` length binding)
- [examples/someip.spec.json](examples/someip.spec.json) — AUTOSAR SOME/IP header skeleton
- [examples/doip.spec.json](examples/doip.spec.json) — ISO 13400 DoIP frame
- [examples/dns.spec.json](examples/dns.spec.json) — RFC 1035 DNS **header skeleton** (12-byte header & 16-bit `bitfield` flags; question/RR sections kept as opaque `bytes`)
- [examples/zlib.spec.json](examples/zlib.spec.json) — RFC 1950 zlib **envelope skeleton** (header + `adler32`; deflate bitstream kept as opaque `bytes`)

## License

Apache-2.0. See [LICENSE](LICENSE).
