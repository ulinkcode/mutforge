# Contributing to MutForge

## Requirements

- Linux x86_64 or Windows WSL2
- CMake 3.20+, Ninja, Python 3.10+
- Clang 14+ (for LibFuzzer targets, `extract`, and `draft`) or GCC 11+ (for core CLI and tests)
- `clang-format` (matching `.clang-format`)

## Local Verification

Before opening a pull request, run:

```bash
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DMUTFORGE_ENABLE_SANITIZERS=ON \
  -DMUTFORGE_BUILD_DEMO_FUZZERS=ON \
  -DMUTFORGE_BUILD_BENCHMARKS=ON
cmake --build build -j"$(nproc)"
setarch x86_64 -R ctest --test-dir build --output-on-failure
setarch x86_64 -R python3 tests/test_schema_parity.py build/mutforge
setarch x86_64 -R python3 tests/test_cli_contracts.py \
  build/mutforge build/demo_fuzzer_plain build/demo_fuzzer_mutforge targets/demo_proto/demo_proto.spec.json
setarch x86_64 -R python3 tests/test_mcp.py build/mutforge
./build/mutforge_mutator_microbench --case all --iterations 1000000
clang-format --dry-run --Werror include/mutforge/*.hpp src/*.hpp src/*.cpp src/cli/*.hpp src/cli/*.cpp tests/*.cpp tests/*.hpp benchmarks/*.cpp
```

## Guidelines

- Keep `mutforge_core`, `mutforge_fuzzer_rt`, and `mcp/mutforge_mcp.py` free of external runtime dependencies.
- Keep `docs/framespec.schema.json` in sync with `src/frame_spec_parse.cpp` (verified by `tests/test_schema_parity.py`).
- Add regression tests for any parser, mutator, crash-prover, or CLI fix.
- Report security issues privately via GitHub Security Advisories on this repository.
