# MutForge

[![CI](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml/badge.svg)](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml)

English | [简体中文](README.zh-CN.md)

C++20 structure-aware mutator, coverage frontier analyzer, and ASan crash prover for LibFuzzer and AFL++, with an optional stdio MCP wrapper.

## Overview

MutForge loads a declarative JSON frame specification (`const_bytes`, `uint`, `bitfield`, `bytes`, `length_of`, `checksum`, `tlv_list`, `chunk_list`, `switch`) and repairs lengths, bitfields, and checksums (`crc32_ieee`, `crc16_modbus`, `adler32`, `sum16`, `inet_csum16`, `xor8`) in native C++20 on every mutation.

Components:
- `mutforge_fuzzer_rt` — static library implementing `LLVMFuzzerCustomMutator` and `LLVMFuzzerCustomCrossOver`
- `libmutforge_afl.so` — AFL++ custom mutator shared library (`afl_custom_init`, `afl_custom_fuzz`, `afl_custom_post_process`, `afl_custom_deinit`)
- `mutforge` CLI — `extract` (Clang AST + `compile_commands.json`), `validate`, `seed`, `fuzz`, `frontier` (`llvm-cov`), `prove` (ASan/UBSan triage, `-minimize_crash=1`, C reproducer), `verify-patch`, `bench`
- `mcp/mutforge_mcp.py` — stdlib-only stdio MCP server wrapping the CLI

No external C++ or Python dependencies. See [docs/architecture.md](docs/architecture.md) for internals.

## Build

Requires CMake 3.20+, Ninja, and Clang (for LibFuzzer demo targets and `extract`). Core CLI, tests, and `libmutforge_afl.so` also build with GCC 11+ (`-DMUTFORGE_BUILD_DEMO_FUZZERS=OFF`).

```bash
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DMUTFORGE_BUILD_DEMO_FUZZERS=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

Install binary, headers, and mutator libraries:

```bash
cmake --install build --prefix /usr/local
```

## Usage

### LibFuzzer

Link `mutforge::fuzzer_rt` (via `find_package(mutforge)` or `add_subdirectory`) without modifying `LLVMFuzzerTestOneInput`:

```cmake
find_package(mutforge REQUIRED)
target_link_libraries(my_fuzzer PRIVATE mutforge::fuzzer_rt)
```

```bash
MUTFORGE_SPEC=examples/png.spec.json ./my_fuzzer corpus/
```

### AFL++

```bash
AFL_CUSTOM_MUTATOR_LIBRARY=./build/libmutforge_afl.so \
MUTFORGE_SPEC=examples/png.spec.json \
afl-fuzz -i in/ -o out/ -- ./my_target @@
```

### CLI workflow (`demo_proto`)

```bash
./build/mutforge extract targets/demo_proto/demo_proto.c --symbol demo_proto_parse
./build/mutforge validate targets/demo_proto/demo_proto.spec.json

./build/mutforge bench \
  --plain ./build/demo_fuzzer_plain \
  --mutforge ./build/demo_fuzzer_mutforge \
  --spec targets/demo_proto/demo_proto.spec.json \
  --filter demo_proto.c --time 15

./build/mutforge frontier \
  --binary ./build/demo_fuzzer_plain \
  --profdata mutforge_bench/plain/campaign.profdata \
  --filter demo_proto.c --top 5

CRASH=$(ls mutforge_bench/mutforge/artifacts/* | head -n 1)
./build/mutforge prove --binary ./build/demo_fuzzer_mutforge --crash "$CRASH" \
  --minimize min_poc.bin --emit-repro repro.c --target-fn demo_proto_parse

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

Tools: `mutforge_extract_ir`, `mutforge_validate_spec`, `mutforge_run_fuzz`, `mutforge_stuck_branches`, `mutforge_prove_crash`, `mutforge_verify_patch`.

## Benchmarks

Measured on Linux x86_64 with Clang 14 (`-fsanitize=fuzzer,address,undefined -fprofile-instr-generate -fcoverage-mapping`), empty initial corpus.

### `randy408/libspng` v0.7.4 (`spng.c`, `SPNG_CRC_ERROR`, 30s)

Spec: [examples/png.spec.json](examples/png.spec.json). Reproduce: `./benchmarks/libspng/run_bench.sh ./build 30`.

| Engine | Elapsed (s) | Execs | Branch Coverage | Line Coverage |
| :--- | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 29.8 | 8,412,851 | 227/3,164 (7.2%) | 385/4,392 (8.8%) |
| MutForge | 31.0 | 1,863,821 | 832/3,164 (26.3%) | 1,288/4,392 (29.3%) |

### `stephane/libmodbus` v3.1.11 (`modbus.c`, RTU `check_integrity` + `modbus_reply`, 20s)

Spec: [examples/modbus_rtu.spec.json](examples/modbus_rtu.spec.json) (`switch` over function codes + `crc16_modbus`). Reproduce: `./benchmarks/libmodbus/run_bench.sh ./build 20`.

| Engine | Elapsed (s) | Execs | Branch Coverage | Line Coverage |
| :--- | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 21.0 | 10,605,758 | 88/674 (13.1%) | 264/1,537 (17.2%) |
| MutForge | 21.0 | 1,155,801 | 188/674 (27.9%) | 530/1,537 (34.5%) |

### `targets/demo_proto` (magic + length + CRC32 + stateful TLV, 15s)

| Engine | Elapsed (s) | Execs | Branch Coverage | Line Coverage | Unique Crashes |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 16.0 | 15,327,041 | 27/74 (36.5%) | 42/105 (40.0%) | 0 |
| MutForge | 2.6 | 269,049 | 65/74 (87.8%) | 95/105 (90.5%) | 1 |

### `obgm/libcoap` v4.3.5 (`coap_pdu.c`, UDP, no checksum, 20s)

Spec: [examples/coap.spec.json](examples/coap.spec.json). Reproduce: `./benchmarks/libcoap/run_bench.sh ./build 20`.

| Engine | Elapsed (s) | Execs | Branch Coverage | Line Coverage |
| :--- | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 21.0 | 1,381,057 | 292/742 (39.4%) | 483/1,191 (40.6%) |
| MutForge | 21.1 | 1,294,720 | 276/742 (37.2%) | 475/1,191 (39.9%) |

For thin unchecksummed headers like CoAP UDP (2-bit version check), byte-level LibFuzzer already penetrates easily and both run near parity; gains come from formats with checksums, length bindings, or multi-chunk framing.

## Example Specs

- [examples/png.spec.json](examples/png.spec.json) — PNG (`IHDR` + `chunk_list` with per-chunk CRC32 + `IEND`)
- [examples/modbus_rtu.spec.json](examples/modbus_rtu.spec.json) — Modbus RTU (`switch` over function codes + LE `crc16_modbus`)
- [examples/uds.spec.json](examples/uds.spec.json) — ISO 14229 UDS (`switch` over automotive diagnostic service IDs)
- [examples/icmp.spec.json](examples/icmp.spec.json) — ICMPv4 (self-covering `inet_csum16` + `switch` on type)
- [examples/dns.spec.json](examples/dns.spec.json) — RFC 1035 DNS (16-bit `bitfield` flags)
- [examples/zlib.spec.json](examples/zlib.spec.json) — RFC 1950 zlib stream (`adler32`)
- [examples/coap.spec.json](examples/coap.spec.json) — RFC 7252 CoAP UDP (`bitfield` with `tkl` length binding)
- [examples/someip.spec.json](examples/someip.spec.json) — AUTOSAR SOME/IP header
- [examples/doip.spec.json](examples/doip.spec.json) — ISO 13400 DoIP frame

## License

Apache-2.0. See [LICENSE](LICENSE).
