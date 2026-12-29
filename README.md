# MutForge

[![CI](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml/badge.svg)](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml)

English | [简体中文](README.zh-CN.md)

Zero-dependency C++20 declarative binary structure mutator for LibFuzzer and AFL++, with sanitizer crash verification.

Write (or infer) a JSON [FrameSpec](docs/framespec.md) once; MutForge maintains lengths (including `scale_mul`/`scale_div`), counts, bitfields, and checksums (`crc32_ieee`, `crc32c`, `crc16_modbus`, `adler32`, `sum16`, `inet_csum16`, `xor8`, `sha256`) in-loop without writing custom C++ mutators or Protobuf glue:

```json
{
  "name": "packet",
  "fields": [
    { "name": "magic",   "type": "const_bytes", "ascii": "MFP1" },
    { "name": "cmd",     "type": "u8", "enum": [1, 2, 3] },
    { "name": "len",     "type": "length_of", "width": 2, "endian": "be", "target": "payload" },
    { "name": "payload", "type": "bytes", "length_field": "len", "min_len": 0, "max_len": 256 },
    { "name": "crc",     "type": "checksum", "algo": "crc32_ieee", "endian": "be", "from": "magic", "to": "payload" }
  ]
}
```

## Real-World Findings

- **`COVESA/vsomeip` (`ac38f68`, [Issue #1083](https://github.com/COVESA/vsomeip/issues/1083) / [PR #1084](https://github.com/COVESA/vsomeip/pull/1084))**: Heap-buffer-overflow in `deserializer::look_ahead()`. Reproducible side-by-side via `bash benchmarks/real_crashes/vsomeip/run_repro.sh ./build 10` (0 seeds): **MutForge triggers it in `1,495` execs (`0.09s`)**; because this 30-byte bug has no checksum gate, **Plain LibFuzzer also reproduces it in `3,267` execs (`<1s`)** (`2.19×` fewer executions with MutForge).
- **`nanomq/NanoNNG` ([PR #1748](https://github.com/nanomq/NanoNNG/pull/1748), merged)**: Heap-buffer-overflow in MQTT v5 handling found with a custom MQTT v5 FrameSpec + MutForge. *(Note: bundled `specs/network/mqtt.spec.json` targets MQTT v3.1.1; no standalone NanoNNG repro harness is bundled in-tree.)*

![Verbatim native PTY demo_proto CLI output](docs/assets/demo.svg)

## Headline Benchmark (`v0.8.0`)

Measured on WSL2 Ubuntu 22.04 x86_64, Clang 14.0.0 Release, `setarch x86_64 -R`.

| Target | Setup | Plain LibFuzzer | MutForge | Delta |
| :--- | :--- | ---: | ---: | ---: |
| **`stephane/libmodbus v3.1.11`** (`modbus.c`) | **6×30s, 1 shared valid seed**, no dict | 14.17% branches (417,794 exec/s) | **28.04% branches** (72,896 exec/s) | **+13.87 pp** (paired +13.80 pp, `6/6` wins, exact `p=0.0390`) |
| `randy408/libspng v0.7.4` (`spng.c`) | 30s, 0 seeds (single paired run) | 7.2% branches / 8.8% lines | **36.9% branches / 45.3% lines** | **+29.7 pp branches / +36.5 pp lines** |

Full per-run tables, negative controls (**`c-ares v1.34.9`**, 5×30s 1-seed + shared 64-token dict: **`-0.61 pp`**, exact `p=0.1190`, `1W/0T/4L`; **`libcoap v4.3.5`**, 20s 0-seed: **`-0.8 pp`**, `1.03×` execs), and 3-mode `mutator_microbench` ablations live in **[docs/benchmarks.md](docs/benchmarks.md)**.

## When to Use MutForge

| Tool | Best For | Trade-off |
| :--- | :--- | :--- |
| **MutForge** | Binary frames with checksums, scaled/nested length & count bindings, bitfields, or `switch` PDUs without writing custom C++ mutators | Requires a FrameSpec; slower than raw byte mutation on unchecksummed text/header parsers (see `c-ares` in [docs/benchmarks.md](docs/benchmarks.md)) |
| **AFL++ CMPLOG / RedQueen** | Thin, unchecksummed headers, magic comparisons, string parsers | Zero grammar needed, but cannot reliably maintain CRCs or multi-field length chains |
| **`libprotobuf-mutator`** | Projects already using Protobuf or bespoke C++ AST converters | Heavier build/dependency footprint; you still write Protobuf-to-wire serialization |
| **Radamsa** | Quick black-box CLI/file fuzzing with zero setup | Byte-level edits break checksums and length fields immediately |

## Quickstart

### Option A — Zero-Build CLI (prebuilt release)

```bash
curl -fsSL https://raw.githubusercontent.com/ulinkcode/mutforge/main/scripts/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"

mutforge spec seed icmp -o ./icmp_seeds --count 5
mutforge mutate ./icmp_seeds --out ./icmp_mutated -n 20 --save-spec ./inferred.spec.json
```

*(Sample inference recovers flat `header + payload + checksum` layouts — not `switch` PDUs. Edit the generated spec or start from `specs/` for tagged-union protocols.)*

### Option B — Build from Source

Requires CMake 3.20+, Ninja, and Clang 14+ (or GCC 11+ without demo fuzzers). On Ubuntu/Debian, install `llvm` too for `llvm-cov` and `llvm-profdata` (`sudo apt-get install -y clang llvm ninja-build cmake`).

```bash
# Add -DMUTFORGE_BUILD_DEMO_FUZZERS=ON on Clang to build demo_fuzzer_* (defaults OFF for AppleClang portability).
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DMUTFORGE_BUILD_DEMO_FUZZERS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure

# End-to-end demo (wrap with `setarch x86_64 -R` on WSL2 if ASLR conflicts with ASan)
./build/mutforge bench --plain ./build/demo_fuzzer_plain --mutforge ./build/demo_fuzzer_mutforge \
  --spec targets/demo_proto/demo_proto.spec.json --time 15 --out ./demo_run
./build/mutforge prove ./build/demo_fuzzer_mutforge ./demo_run/mutforge/artifacts/crash-* \
  --spec targets/demo_proto/demo_proto.spec.json --bundle ./demo_evidence
./build/mutforge verify ./build/demo_fuzzer_mutforge ./build/demo_fuzzer_patched ./demo_evidence/min_poc.bin
```

> **macOS note:** AppleClang ships without `-fsanitize=fuzzer`. Plain builds succeed with default flags (`-DMUTFORGE_BUILD_DEMO_FUZZERS=OFF`); install Homebrew LLVM (`brew install llvm`) and point `CC`/`CXX` to it when building LibFuzzer harnesses.

### Option C — Docker Quickstart (`libmodbus`, 15s, 1 shared valid seed)

```bash
docker build -f benchmarks/libmodbus/Dockerfile -t mutforge-libmodbus .
docker run --rm mutforge-libmodbus
```

## Integration

### LibFuzzer (`mutforge::fuzzer_rt`)

```cmake
find_package(mutforge 0.8 REQUIRED)
target_link_libraries(my_fuzzer PRIVATE mutforge::fuzzer_rt)
```

- **Environment mode:** `MUTFORGE_SPEC=modbus_rtu ./my_fuzzer corpus/` (`MUTFORGE_SPEC` accepts file paths or built-in short names resolved via `MUTFORGE_SPECS_DIR`, `<exe>/../share/mutforge/specs`, `/usr/local/share/mutforge/specs`, and `~/.local/share/mutforge/specs`).
- **Zero-env embedded mode (e.g. OSS-Fuzz):** call `mutforge::register_embedded_spec(spec_json)` in `LLVMFuzzerInitialize` (hosted in `mutforge::engine`).
- **Multi-job telemetry:** set `MUTFORGE_STATS_OUT=/path/stats.json` and `MUTFORGE_STATS_PER_PID=1` under `-jobs=N`.

### AFL++ (`mutforge::afl` / `libmutforge_afl.so`)

No target recompilation required. For checksummed protocols, pass `AFL_CUSTOM_MUTATOR_ONLY=1` so AFL++ havoc does not corrupt CRCs and lengths:

```bash
AFL_CUSTOM_MUTATOR_ONLY=1 \
AFL_CUSTOM_MUTATOR_LIBRARY="$HOME/.local/lib/libmutforge_afl.so" \
MUTFORGE_SPEC=modbus_rtu \
afl-fuzz -i seeds -o out -- ./my_afl_target @@
```

`libmutforge_afl.so` exports `afl_custom_splice_optout`, routes `MUTFORGE_RAW_FALLBACK_PCT` through its built-in Arm 2 callback, verifies FNV-1a hashes before crediting `afl_custom_queue_new_entry`, and keeps `afl_custom_post_process` opt-in (`MUTFORGE_AFL_POST_PROCESS=1`).

## CLI Verbs

Core verbs: `mutate`, `fuzz` (alias `run`), `prove`, `verify` (alias `verify-patch`), `spec` (`list`, `check-all`, `validate`, `inspect`, `repair`, `seed`, `infer`, `scan`, `draft`, `dict`), and `setup` (`build`, `init`, `doctor`). Legacy top-level aliases remain under `Compat Aliases` in `mutforge --help`.

## Built-In Specs (13)

| Category | Specs | Known Scope Boundaries |
| :--- | :--- | :--- |
| `network` | `modbus_rtu`, `modbus_tcp`, `mqtt`, `dns`, `coap`, `icmp` | `modbus_rtu` couples FC16 `quantity = length_of(reg_bytes) / 2`. `mqtt` targets v3.1.1. `dns` uses single-label questions (no `0xC0` compression pointers). `coap` models options as opaque `bytes`. |
| `automotive` | `someip`, `someip_sd`, `doip`, `uds` | `someip_sd` models single-frame SD headers with length framing and raw `entries`/`options` slices. |
| `files` | `png`, `zlib` | `zlib` emits RFC 1951 stored blocks (`BTYPE=00`); existing Huffman/LZ77 streams from seed corpora stay in passthrough without double-wrapping. `png` leaves `IDAT` payloads outside zlib transform. |
| `ai_infra` | `safetensors` | Static generated seeds pass `json.loads` + `data_offsets` bounds checks; unconstrained `json_block` mutations can still desync `data_offsets` from payload length. |

Experimental `mode: "session"` performs stateless multi-frame concatenation inside `StructureMutator` only (rejected explicitly by single-frame `parse_frame`, `serialize_frame`, and `inspect_frame`).

Optional agent integrations (stdlib-only 4-tool MCP server and skill docs) live in [`contrib/agent/`](contrib/agent/) and are excluded from core CMake installs.

## Roadmap

- Parameterized CRC polynomials (`width`/`poly`/`init`/`refin`/`refout`/`xorout`) and custom transform hooks.
- Recursive `$defs` and DNS `0xC0` label compression pointers.
- CoAP delta option chain modeling and MQTT v5 property support.
- Multi-segment TCP stream reassembly in `pcap_reader`.
- Native `afl_custom_init_trim` / `trim` / `post_trim` structural trimming.

## Docs & License

- [FrameSpec Reference](docs/framespec.md) · [Benchmarks](docs/benchmarks.md) · [Architecture](docs/architecture.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)
- Licensed under [Apache-2.0](LICENSE) (see [NOTICE](NOTICE)).
