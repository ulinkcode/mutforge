# libmodbus v3.1.11 evidence bundle

Coverage verdict: **PASS**

Throughput verdict: **NOT MET** (median 70,659 vs target 120,000 exec/s)

| Run | Seed | Plain branches | MutForge branches | Delta pp | Plain exec/s | MutForge exec/s | Plain crashes | MutForge crashes | Complete |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| 1 | 1000 | 24.04% | 28.19% | +4.15 | 729,655 | 70,659 | 0 | 0 | yes |
| 2 | 1001 | 19.58% | 28.19% | +8.61 | 734,681 | 69,306 | 0 | 0 | yes |
| 3 | 1002 | 21.51% | 28.19% | +6.68 | 717,447 | 73,695 | 0 | 0 | yes |

Median delta: **+6.68 percentage points**; MutForge wins: **3/3**.

Coverage acceptance passed. The v0.4 performance target was not met on the real target: MutForge
median throughput is 70,659 exec/s, about 19% above the v0.3 median of 59,332 exec/s but below
120,000 exec/s. The 60-minute long-run gate therefore remains closed.

From the repository root, regenerate this bundle on Linux/WSL2 with:

```bash
setarch x86_64 -R python3 benchmarks/libmodbus/run_evidence.py \
  ./build benchmarks/evidence/libmodbus-v3.1.11-v0.4 \
  --duration 300 --runs 3 --seed-base 1000 --overwrite \
  --allow-performance-miss
```

The machine-specific commands, working directories, and seeds used for these runs are recorded in
`run-XX.command.json`; compiler and host details are in `summary.json` and `build.log`.
