# libmodbus v3.1.11 evidence bundle

Verdict: **PASS**

| Run | Seed | Plain branches | MutForge branches | Delta pp | Plain exec/s | MutForge exec/s | Plain crashes | MutForge crashes | Complete |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| 1 | 1000 | 23.74% | 28.19% | +4.45 | 757,730 | 59,332 | 0 | 0 | yes |
| 2 | 1001 | 19.58% | 28.19% | +8.61 | 738,026 | 58,863 | 0 | 0 | yes |
| 3 | 1002 | 22.55% | 28.19% | +5.64 | 708,994 | 61,307 | 0 | 0 | yes |

Median delta: **+5.64 percentage points**; MutForge wins: **3/3**.

The coverage acceptance criterion passed. MutForge executes fewer inputs per second by design;
throughput is reported above and was not part of the pass threshold.

From the repository root, regenerate this bundle on Linux/WSL2 with:

```bash
setarch x86_64 -R python3 benchmarks/libmodbus/run_evidence.py \
  ./build benchmarks/evidence/libmodbus-v3.1.11 \
  --duration 300 --runs 3 --seed-base 1000 --overwrite
```

The machine-specific commands, working directories, and seeds used for these
runs are recorded in `run-XX.command.json`; compiler and host details are in
`summary.json` and `build.log`.
