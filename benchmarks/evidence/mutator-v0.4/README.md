# Mutator v0.4 performance evidence

This directory contains five interleaved baseline/optimized rounds of
`mutforge_mutator_microbench --case all --iterations 1000000`. Execution order is
reversed on alternating rounds to avoid biasing the second process by CPU state.

## Result

- `modbus_rtu`: 345.978 -> 172.798 ns/op, **2.002x**
- `png`: 595.138 -> 279.762 ns/op, **2.127x**
- `demo_proto`: 493.386 -> 226.092 ns/op, **2.182x**
- Full 1,000,000-mutation trajectory hashes and final sizes match for all cases.
- Median peak RSS: 4,416 KiB baseline vs 4,416 KiB optimized.

Each `*-round-XX.json` is an unmodified microbenchmark result. `summary.json`
contains medians, thresholds, hashes, and host/toolchain metadata.

## Reproduce

Build a release baseline at `50f2195` and a release optimized build at the v0.4
release commit, then run:

```bash
python3 benchmarks/run_mutator_evidence.py \
  /path/to/baseline/mutforge_mutator_microbench \
  /path/to/optimized/mutforge_mutator_microbench \
  benchmarks/evidence/mutator-v0.4 --iterations 1000000 --rounds 5 --overwrite
```

The optimized build must use `-DMUTFORGE_BUILD_BENCHMARKS=ON`.
