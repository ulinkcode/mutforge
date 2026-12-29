---
name: mutforge-fuzz
description: Zero-false-positive C/C++ structure-aware fuzzing, crash proving, PoC minimization, and patch regression verification using MutForge CLI. Use when auditing C/C++ parsers, verifying suspected memory-safety bugs under ASan/UBSan, fuzzing binary protocols or AI model formats, or verifying patches against regressions.
---

# MutForge Fuzzing & Crash-Proving Skill

**Golden rule: Never report a suspected C/C++ vulnerability as confirmed until MutForge produces a sanitizer-verified PoC with a reproducible stack hash.**

## Quick Workflows

### 1. Zero-Spec Crash Verification (Any C/C++ Binary)
Verify a suspected crashing input without writing a FrameSpec:

```sh
# LibFuzzer / argv[1] target
mutforge prove ./target crash.bin --bundle ./evidence

# Stdin target
mutforge prove ./target crash.bin --stdin --bundle ./evidence

# CLI target with custom flags (@@ is replaced with the input file)
mutforge prove ./llama-cli crash.gguf --bundle ./evidence -- -m @@ -p hi -n 1
```

Outputs `min_poc.bin`, `repro.c` (or `repro.sh`), `evidence.json`, `verify.sh`, and a path-redacted `advisory.md` with determinism rate (`repro_hits/repro_runs`).

### 2. Zero-Config Structure-Aware Mutation (Samples or `.pcap`)
When you have sample files or packet captures and no spec yet:

```sh
mutforge mutate ./samples/ -n 200 --exec ./my_parser --stop-on-crash
mutforge mutate capture.pcapng --port 502 --save-spec proto.spec.json -n 100 -o ./mutated/
```

### 3. Build, Fuzz, and Evolve Coverage (CLI-First)
```sh
# 1-line harness compilation with ASan, UBSan, Coverage, and MutForge runtime
mutforge setup build fuzz_target.cpp parser.c -o ./fuzz_target

# Use a built-in spec short name (`mutforge spec list`) or a custom JSON
mutforge fuzz ./fuzz_target --spec png --evolve --waves 4 --wave-time 15 --out ./run_out --json

# Check stuck branches directly
mutforge frontier --binary ./fuzz_target --profdata ./run_out/campaign.profdata --top 10
```

### 4. Double-Verify a Patch (Prevent Regressions)
```sh
mutforge verify ./before_bin ./after_bin ./evidence/min_poc.bin --corpus ./valid_seeds/ --json
```

Only treat the fix as complete when `status` is `"FIXED"` (crashes before, exits 0 after, zero regressions in `--corpus`).

## Token-Saving Guidelines
- Prefer `--json` when piping CLI results into automated steps.
- Run `mutforge spec scan <file.c> --symbol <fn>` to inspect AST layout instead of reading entire source files.
- See [workflows.md](references/workflows.md) for detailed FrameSpec authoring, AFL++ usage, and WSL2 notes.
