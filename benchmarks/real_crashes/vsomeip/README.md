# COVESA/vsomeip SOME/IP-SD Reproducer (`#1083` / PR `#1084`)

Standalone reproducer for the public memory-safety issue in `COVESA/vsomeip`
(commit `ac38f68`, public Issue `#1083` / PR `#1084`).

## Reproduce

From the MutForge repository root (Linux / WSL2 with Clang + ASan + LibFuzzer):

```bash
bash benchmarks/real_crashes/vsomeip/run_repro.sh ./build 10
```

If you already have a local `vsomeip` checkout at commit `ac38f68`:

```bash
VSOMEIP_SRC=/path/to/vsomeip/src \
  bash benchmarks/real_crashes/vsomeip/run_repro.sh ./build 10
```

The harness compiles only the message and service-discovery deserializers with
minimal link stubs (`stubs.cpp`), links `libmutforge_fuzzer_rt.a`, and runs
`mutforge fuzz` with `someip_sd.spec.json`.

## Scope

This directory contains only the harness, FrameSpec, and build script for the
publicly reported `vsomeip` Issue `#1083` / PR `#1084`. No third-party source code
is vendored.
