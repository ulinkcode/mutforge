# MutForge

[![CI](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml/badge.svg)](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml)

English | [简体中文](README.zh-CN.md)

Zero-dependency C++20 declarative structure-aware mutator for LibFuzzer and AFL++, plus sanitizer crash proving and minimization.

Write (or infer) a JSON [FrameSpec](docs/framespec.md) once. MutForge preserves lengths, counts, bitfields, and checksums (`crc32_ieee`, `crc16_modbus`, `adler32`, `sum16`, `inet_csum16`, `xor8`) at millions of ops/sec inside LibFuzzer or AFL++, minimizes crashes under ASan/UBSan/MSan/TSan/LSan with path-redacted evidence bundles, and verifies patches against regression corpora.

![Verbatim native PTY demo_proto CLI output](docs/assets/demo.svg)

## When to Use MutForge

| Tool | Best For | Trade-off |
| :--- | :--- | :--- |
| **MutForge** | Binary frames with checksums, nested length/count bindings, bitfields, or `switch` PDUs (C/C++ targets without writing custom C++ mutators) | Requires a FrameSpec; slower on thin unchecksummed formats |
| **AFL++ CMPLOG / RedQueen** | Thin, unchecksummed headers, magic checks, string parsers | Needs no grammar, but cannot reliably maintain CRCs or multi-field length chains |
| **`libprotobuf-mutator`** | Projects already using Protobuf or writing bespoke C++ AST converters | Higher build/dependency weight; you still write Protobuf-to-wire glue |
| **Radamsa** | Quick black-box CLI/file fuzzing with zero setup | Byte-level heuristics break checksums and length fields immediately |

## Build & Install

**Requirements:** CMake 3.20+, Ninja, and Clang 14+ (or GCC 11+ with `-DMUTFORGE_BUILD_DEMO_FUZZERS=OFF`). On Ubuntu/Debian, install `llvm` as well so `llvm-cov` and `llvm-profdata` are available (`sudo apt-get install -y clang llvm ninja-build cmake`).

```bash
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DMUTFORGE_BUILD_DEMO_FUZZERS=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

Install the CLI, C++20 SDK (`mutforge::engine`, `mutforge::core`, `mutforge::fuzzer_rt`), `libmutforge_afl.so`, headers, and built-in `specs/`:

```bash
cmake --install build --prefix /usr/local
```

**Prebuilt installer** (Linux x86_64/arm64, macOS arm64; fail-closed SHA-256 verification, installs to `~/.local` by default):

```bash
curl -fsSL https://raw.githubusercontent.com/ulinkcode/mutforge/main/scripts/install.sh | sh
```

**Docker quickstart** (pinned `ubuntu:22.04` digest, reproducible A/B comparison on unmodified `stephane/libmodbus v3.1.11`):

```bash
docker build -f benchmarks/libmodbus/Dockerfile -t mutforge-libmodbus .
docker run --rm mutforge-libmodbus
```

> **Platforms:** Linux x86_64/arm64 and WSL2 (wrap ASan binaries with `setarch x86_64 -R` if ASLR conflicts with shadow memory). On macOS arm64, AppleClang builds the core CLI and tests, but lacks `-fsanitize=fuzzer`; install Homebrew LLVM (`brew install llvm`) and pass `MUTFORGE_CLANGXX=/opt/homebrew/opt/llvm/bin/clang++` for LibFuzzer targets. Native Windows MSVC/MinGW is unsupported (POSIX `fork`/process groups/`dlopen`).

## Quickstart (`demo_proto`, copy-pasteable after build)

```bash
# 1. Compare Plain LibFuzzer vs MutForge on targets/demo_proto (10s, 0 initial seeds)
./build/mutforge bench \
  --plain ./build/demo_fuzzer_plain \
  --mutforge ./build/demo_fuzzer_mutforge \
  --spec targets/demo_proto/demo_proto.spec.json \
  --filter demo_proto.c --time 10 --seed 2000 --out ./bench_demo --overwrite

# 2. Prove, minimize, and emit a path-redacted evidence bundle (min_poc.bin, repro.c, advisory.md)
CRASH=$(find ./bench_demo/mutforge/artifacts -type f | head -n 1)
./build/mutforge prove ./build/demo_fuzzer_mutforge "$CRASH" \
  --spec targets/demo_proto/demo_proto.spec.json \
  --target-fn demo_proto_parse --bundle ./bundle --runs 5

# 3. Verify the patched target fixes the PoC cleanly
./build/mutforge verify ./build/demo_fuzzer_plain ./build/demo_fuzzer_patched ./bundle/min_poc.bin
```

Zero-config mutation from existing samples or `.pcap`/`.pcapng`:

```bash
./build/mutforge spec seed modbus_rtu -o /tmp/seeds --count 5
./build/mutforge mutate /tmp/seeds -n 50 -o /tmp/mut_out --save-spec /tmp/inferred.spec.json
```

Note: `mutate` infers a flat header+payload+checksum template (it does not recover protocol `switch` PDUs); check `inferred_topology` and `infer_limitation` in `--json` output.

All CLI subcommands accept `--json` (verified by `tests/test_cli_contracts.py` across 22 invocations). Core 6-verb surface: `mutate`, `fuzz`/`run`, `prove`, `verify`/`verify-patch`, `spec` (`list|infer|validate|inspect|repair|seed|scan|check-all`), `setup` (`build|init|doctor`). Existing subcommands remain available: `frontier`, `bench`, `init`, `extract`, `draft`, `dict`, `validate`, `inspect`, `seed`, `verify-patch`.

## SDK Integration (LibFuzzer & AFL++)

**LibFuzzer** — link `mutforge::fuzzer_rt` with zero changes to `LLVMFuzzerTestOneInput`:

```cmake
find_package(mutforge 0.7 REQUIRED)
target_link_libraries(my_fuzzer PRIVATE mutforge::fuzzer_rt)
```

Pass either a file path or a built-in short name (resolved via `MUTFORGE_SPECS_DIR`, executable-relative `../share/mutforge/specs`, `/usr/local/share/mutforge/specs`, or `~/.local/share/mutforge/specs`):

```bash
MUTFORGE_SPEC=png ./my_fuzzer corpus/
```

For zero-env integration (e.g., OSS-Fuzz), call `mutforge::register_embedded_spec(spec_json)` (implemented in `mutforge::engine`, usable when linking `mutforge::core` or `mutforge::fuzzer_rt`).

**AFL++** — run via CLI or load `libmutforge_afl.so` directly:

```bash
AFL_CUSTOM_MUTATOR_LIBRARY=/usr/local/lib/libmutforge_afl.so \
MUTFORGE_SPEC=mqtt afl-fuzz -i in/ -o out/ -- ./my_target @@
```

`afl_custom_post_process()` is pass-through by default so `SpanTape` speed and intentional malformed checksums are preserved; opt in with `MUTFORGE_AFL_POST_PROCESS=1`. Key env knobs: `MUTFORGE_BAD_LENGTH_PCT=3`, `MUTFORGE_BAD_CHECKSUM_PCT=3`, `MUTFORGE_RAW_FALLBACK_PCT=5`, `MUTFORGE_DICT`, `MUTFORGE_SCHEDULER=adaptive|fixed`, `MUTFORGE_INPLACE=1|0`, `MUTFORGE_OVERLAY`, `MUTFORGE_STATS_OUT`.

## Built-in Specs (13, validated by `mutforge spec check-all`)

| Domain | Specs (`specs/<domain>/<name>.spec.json`) |
| :--- | :--- |
| `ai_infra` | `safetensors` (`json_block` header verified by Python `json.loads` and `data_offsets` bounds checks) |
| `automotive` | `doip`, `someip`, `someip_sd` (single-frame AUTOSAR `entries_len`/`options_len`), `uds` |
| `files` | `png`, `zlib` (`transform: "zlib"` stored blocks verified by Python `zlib.decompress`) |
| `network` | `coap`, `dns`, `icmp`, `modbus_rtu`, `modbus_tcp`, `mqtt` |

See [docs/framespec.md](docs/framespec.md), [docs/framespec.schema.json](docs/framespec.schema.json), and [docs/architecture.md](docs/architecture.md).

## Real-World Findings

- **`COVESA/vsomeip` v3.8.1** (`ac38f68`) — 1-byte heap buffer over-read & `size_t` overflow in `deserializer::look_ahead()` (all 3 overloads); fix submitted in [PR #1084](https://github.com/COVESA/vsomeip/pull/1084) (fixes `#1083`). **Standalone reproducer:** [`benchmarks/real_crashes/vsomeip/`](benchmarks/real_crashes/vsomeip/) (hits `crash_found` in **0.12s / 2,347 execs**).
- **`nanomq/NanoNNG`** (`87c4034`) — NULL pointer passed to `memchr()` on empty MQTT v5 `RESPONSE_TOPIC` across 3 property validators (hit in 4.05s); fix **merged** (`2026-12-28`) in [PR #1748](https://github.com/nanomq/NanoNNG/pull/1748).
- Additional finding(s) are under coordinated disclosure.

## Benchmarks (all freshly measured on v0.7.0)

Measured on Linux x86_64 (WSL2), Clang 14 Release (`-O3` for `mutforge::engine`). Raw multi-run bundles stay out of git.

### `mutator_microbench` — v0.7.0 (200k iterations, `raw_fallback_percent=5`)

| Spec | Base Tree (no-inplace, no-adaptive) | `SpanTape` Only (no-adaptive) | Production (`adaptive=true`) | Arm Split (in / st / raw) | Sampled Valid (200) |
| :--- | ---: | ---: | ---: | :--- | ---: |
| `modbus_rtu` | 182.64 ns/op (76.0% valid) | **144.11 ns/op** (81.0% valid) | 179.89 ns/op (5.56M ops/s) | 47.9% / 47.9% / 5.0% | 75.5% |
| `png` | 310.90 ns/op (44.0% valid) | **206.30 ns/op** (53.5% valid) | 287.17 ns/op (3.48M ops/s) | 48.2% / 48.2% / 5.1% | 46.5% |
| `demo_proto` | 264.50 ns/op (42.5% valid) | **181.75 ns/op** (51.0% valid) | 239.23 ns/op (4.18M ops/s) | 48.0% / 48.0% / 5.0% | 41.5% |
| `dns` | 644.86 ns/op (15.0% valid) | **452.92 ns/op** (24.5% valid) | 528.95 ns/op (1.89M ops/s) | 48.1% / 48.1% / 5.1% | 21.5% |
| `mqtt` | 625.87 ns/op (28.0% valid) | **397.23 ns/op** (25.0% valid) | 494.58 ns/op (2.02M ops/s) | 48.6% / 48.6% / 5.1% | 29.5% |

Production `adaptive=true` strictly caps Arm 2 (`RawHavoc`) at `raw_fallback_percent` (`5.0%–5.1%`) on zero-gain plateaus. Enabling OH-CRA + D-UCB adds ~17–39% over `SpanTape` alone while remaining faster than full-tree mutation on all 5 specs (sampled validity reflects cumulative default `3%` bad-length + `3%` bad-checksum + `5%` raw injection across sequential mutations).

### `stephane/libmodbus` v3.1.11 — v0.7.0 Fair Paired (1 valid seed, no dict, 3×30s, seeds 1000–1002)

| Engine | Median Branch | Median Line | Median exec/s | Paired Branch Delta (W/T/L) | Exact p (two-sided) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 14.09% | 19.16% | 421,925 | — | — |
| **MutForge v0.7.0** | **28.19%** | **34.69%** | 58,854 (0.14×) | **+14.09 pp** (3/0/0) | `0.2000` |

Throughput verdict: **NOT MET** vs the script's 120,000 exec/s target (`58,854 exec/s`), yet valid `crc16_modbus` frames double branch coverage within 30s (`n=3` pairs has minimum reachable exact two-sided `p=0.10`). Reproduce:

```bash
setarch x86_64 -R python3 benchmarks/libmodbus/run_evidence.py \
  ./build ./out_modbus --duration 30 --runs 3 --seed-base 1000 --initial-seeds 1 --overwrite --allow-performance-miss
```

### `c-ares` v1.34.9 — v0.7.0 Fair Paired (1 valid DNS seed + shared 64-token dict, 5×30s, seeds 2000–2004)

| Engine | Median Branch | Median Line | Median exec/s | Paired Branch Delta (W/T/L) | Exact p (two-sided) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Plain LibFuzzer** | **55.51%** | 59.75% | **75,600** | — | — |
| MutForge v0.7.0 | 55.11% | **59.77%** | 36,797 (0.49×) | -0.45 pp (0/0/5) | `0.0476` |

`c-ares` DNS has no checksums; with an identical valid seed and 64-token dict, Plain LibFuzzer runs **2.05×** faster and finishes **+0.41 pp** higher in median branch coverage (`p = 0.0476`, line coverage `+0.02 pp`). For unchecksummed thin headers, use AFL++ CMPLOG or LibFuzzer with a seed+dict. Reproduce:

```bash
setarch x86_64 -R python3 benchmarks/c-ares/run_evidence.py \
  ./build ./out_cares --duration 30 --runs 5 --seed-base 2000 --initial-seeds 1 --shared-dict --max-dict-tokens 64 --overwrite
```

### `targets/demo_proto` — v0.7.0 End-to-End Crash Discovery (10s, 0 seeds, seed 2000)

| Engine | Elapsed (s) | Stop Reason | Coverage Scope | Execs | Branch Coverage | Unique Crashes |
| :--- | ---: | :--- | :--- | ---: | ---: | ---: |
| Plain LibFuzzer | 11.0 | `time_budget` | `campaign` | 11,149,399 | 27/74 (36.5%) | 0 |
| **MutForge v0.7.0** | **0.3** | `crash_found` | `corpus_only` | 42,686 | N/A (`corpus_only`) | **1** |

`prove --bundle` minimized the crash to **62 B** (`heap-buffer-overflow`, `stack_hash=301352e0f382176a`), and `verify` printed `[FIXED] before=sanitizer_crash after=clean_exit` on `demo_fuzzer_patched`.

## Optional Integrations (`contrib/agent/`, not installed by default)

- **MCP server** (stdlib-only, 4 high-level tools: `mutforge_forge_spec`, `mutforge_run_fuzz`, `mutforge_analyze_frontier`, `mutforge_prove_and_verify`): run `python3 contrib/agent/mcp/mutforge_mcp.py` with `MUTFORGE_BIN=/path/to/mutforge`.
- **Agent Skill**: [contrib/agent/skills/mutforge-fuzz/SKILL.md](contrib/agent/skills/mutforge-fuzz/SKILL.md).
- **Ablation harness**: [benchmarks/run_ablation.py](benchmarks/run_ablation.py) (default `--runs 10`, exact two-sided permutation test).

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Licensed under [Apache-2.0](LICENSE) (copyright notice in [NOTICE](NOTICE)).
