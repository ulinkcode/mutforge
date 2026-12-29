# Benchmarks (`v0.8.0`)

All numbers below were freshly measured in the same session on **MutForge `v0.8.0`** (WSL2 Ubuntu 22.04 x86_64, Clang 14.0.0, `-DCMAKE_BUILD_TYPE=Release`, `setarch x86_64 -R`). No cherry-picked runs or stale cross-version tables are included.

## 1. Checksum-Gated Real Library: `stephane/libmodbus v3.1.11` (6×30s, 1 shared valid seed)

Commit `5190e5e141780ae481f24be16d7b39a5f3ad8f8f`, spec `specs/network/modbus_rtu.spec.json` (FC16 `quantity` coupled to `reg_bytes` via `scale_div: 2` + `crc16_modbus` LE auto-repair). Both engines start from the **same 1 valid seed** and no dictionary.

**Coverage verdict: PASS** — MutForge wins **6/6** runs. Median branch coverage **`28.04%` vs `14.17%`** (**`+13.87 pp`**, paired median **`+13.80 pp`**, exact two-sided permutation **`p = 0.0390`**). Throughput median: `72,896` vs `417,794 exec/s`.

| Run | Seed | Plain branches | MutForge branches | Delta pp | Plain exec/s | MutForge exec/s | Crashes | Complete |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| 1 | 1000 | 14.69% | 28.04% | +13.35 | 421,248 | 74,989 | 0 / 0 | yes |
| 2 | 1001 | 9.64% | 28.04% | +18.40 | 393,146 | 75,690 | 0 / 0 | yes |
| 3 | 1002 | 16.02% | 28.04% | +12.02 | 385,840 | 72,303 | 0 / 0 | yes |
| 4 | 1003 | 16.62% | 28.19% | +11.57 | 462,341 | 70,272 | 0 / 0 | yes |
| 5 | 1004 | 12.61% | 28.19% | +15.58 | 414,340 | 71,382 | 0 / 0 | yes |
| 6 | 1005 | 13.65% | 27.89% | +14.24 | 535,866 | 73,489 | 0 / 0 | yes |

Reproduce:

```bash
setarch x86_64 -R python3 benchmarks/libmodbus/run_evidence.py \
  ./build ./evidence_modbus --duration 30 --runs 6 --seed-base 1000 --initial-seeds 1 --overwrite
```

## 2. Negative Control (No Checksum): `c-ares/c-ares v1.34.9` (5×30s, 1 valid seed + shared 64-token dict)

When a target has **no checksum or strict length gate**, Plain LibFuzzer runs faster and matches or slightly exceeds MutForge. Median branch delta: **`-0.61 pp`** (paired median **`-0.77 pp`**, Plain `55.59%` vs MutForge `54.98%`, exact permutation **`p = 0.1190`**); median line delta: **`-0.33 pp`** (`59.82%` vs `59.49%`); record: **`1W / 0T / 4L`**; median throughput: `38,705` vs `75,028 exec/s`.

| Run | Seed | Plain branches | MutForge branches | Delta pp | Plain lines | MutForge lines | Plain exec/s | MutForge exec/s | Complete |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| 1 | 2000 | 55.59% | 54.82% | -0.77 | 59.82% | 59.40% | 76,934 | 36,620 | yes |
| 2 | 2001 | 55.27% | 55.06% | -0.20 | 59.23% | 59.54% | 68,762 | 37,626 | yes |
| 3 | 2002 | 55.79% | 54.82% | -0.97 | 59.89% | 59.42% | 87,894 | 38,705 | yes |
| 4 | 2003 | 54.98% | 55.23% | +0.24 | 59.37% | 59.49% | 75,028 | 39,418 | yes |
| 5 | 2004 | 56.36% | 54.98% | -1.38 | 60.79% | 59.49% | 74,311 | 39,179 | yes |

Reproduce:

```bash
setarch x86_64 -R python3 benchmarks/c-ares/run_evidence.py \
  ./build ./evidence_cares --duration 30 --runs 5 --seed-base 2000 --initial-seeds 1 --shared-dict --max-dict-tokens 64 --overwrite
```

## 3. Single Paired Runs: `libspng v0.7.4` & `libcoap v4.3.5` (0 seeds)

Single paired smoke runs (not multi-seed statistical trials; shown transparently as measured):

| Target | Budget | Engine | Execs | Branches | Lines | Crashes |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: |
| `randy408/libspng v0.7.4` (`spng.c`) | 30s | Plain LibFuzzer | 9,716,904 | 227/3,164 (7.2%) | 385/4,392 (8.8%) | 0 |
| `randy408/libspng v0.7.4` (`spng.c`) | 30s | **MutForge** | 2,736,114 | **1,168/3,164 (36.9%)** | **1,989/4,392 (45.3%)** | 0 |
| `obgm/libcoap v4.3.5` (`coap_pdu.c`) | 20s | Plain LibFuzzer | 1,422,400 | 290/742 (39.1%) | 483/1,191 (40.6%) | 0 |
| `obgm/libcoap v4.3.5` (`coap_pdu.c`) | 20s | **MutForge** | **1,470,260** (1.03×) | 284/742 (38.3%) | 479/1,191 (40.2%) | 0 |

Reproduce:

```bash
bash benchmarks/libspng/run_bench.sh ./build 30
bash benchmarks/libcoap/run_bench.sh ./build 20
```

`libspng` shows a large cold-start win (**+29.7 pp branches, +36.5 pp lines**) because PNG requires valid chunk framing, CRC-32, and zlib framing to enter `spng.c` decode paths. `libcoap` has no checksum gate; MutForge runs slightly faster (`1.03×`) and sits `-0.8 pp` behind Plain LibFuzzer on branches because CoAP delta options are currently modeled as opaque `bytes`.

## 4. Real-World Crash Side-by-Side: `COVESA/vsomeip` (`ac38f68`, 0 seeds, 10s budget)

Reproduces public `COVESA/vsomeip` Issue `#1083` / PR `#1084` (`vsomeip_v3::deserializer::look_ahead` heap-buffer-overflow, 30-byte read).

| Engine | Execs to crash | Time | Crash found |
| :--- | ---: | ---: | :--- |
| Plain LibFuzzer | 3,267 | <1s | yes (`seed=1337`) |
| **MutForge** | **1,495** | **0.09s** | yes (`2.19×` fewer execs) |

Because this bug is shallow and has no checksum gate, **both** engines reproduce it quickly from zero seeds.

Reproduce:

```bash
bash benchmarks/real_crashes/vsomeip/run_repro.sh ./build 10
```

## 5. Mutator Microbenchmark Ablation (`200,000` iterations, Release)

`mutforge_mutator_microbench` isolates raw `StructureMutator::mutate()` cost on a single in-memory buffer with **no** target execution, ASan, coverage instrumentation, or corpus scheduling.

| Case | Production (`adaptive=true`, `inplace=true`) | SpanTape Only (`adaptive=false`, `inplace=true`) | Tree Only (`adaptive=false`, `inplace=false`) |
| :--- | ---: | ---: | ---: |
| `modbus_rtu` | 177.2 ns/op (5.64M/s, raw 5.1%, valid 80.0%) | 143.3 ns/op (6.98M/s, valid 73.0%) | 176.3 ns/op (5.67M/s, valid 68.0%) |
| `png` | 303.3 ns/op (3.30M/s, raw 5.1%, valid 49.0%) | 197.9 ns/op (5.05M/s, valid 45.0%) | 260.1 ns/op (3.85M/s, valid 39.5%) |
| `demo_proto` | 259.6 ns/op (3.85M/s, raw 5.1%, valid 41.5%) | 178.1 ns/op (5.62M/s, valid 33.0%) | 238.0 ns/op (4.20M/s, valid 37.5%) |
| `dns` | 544.7 ns/op (1.84M/s, raw 7.8%, valid 21.5%) | 401.2 ns/op (2.49M/s, valid 19.5%) | 549.8 ns/op (1.82M/s, valid 15.0%) |
| `mqtt` | 490.9 ns/op (2.04M/s, raw 5.1%, valid 27.0%) | 390.3 ns/op (2.56M/s, valid 30.5%) | 560.7 ns/op (1.78M/s, valid 20.5%) |

**Why end-to-end target throughput is lower than microbench `ns/op`:** Inside LibFuzzer, each target execution may run up to `mutate_depth=5` chained mutations plus `crossover`, copy/hash buffers, execute ASan/UBSan-instrumented parser code (valid frames enter deeper parser paths than rejected garbage), and update coverage maps. The microbench measures the mutator itself, not target execution speed.
