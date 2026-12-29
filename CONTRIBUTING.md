# Contributing to MutForge

Thanks for helping grow MutForge! The fastest way to land a meaningful PR is contributing a new protocol or binary format spec in `specs/`.

## Add a Format Spec in 15 Minutes

1. Pick a category under `specs/`:
   - `specs/ai_infra/` — model containers and tensor formats (`safetensors`, ...)
   - `specs/automotive/` — in-vehicle diagnostics & Ethernet protocols (`someip`, `someip_sd`, `doip`, `uds`, ...)
   - `specs/network/` — wire protocols (`modbus_rtu`, `modbus_tcp`, `mqtt`, `dns`, `coap`, `icmp`, ...)
   - `specs/files/` — binary file formats (`png`, `zlib`, ...)
2. Create `specs/<category>/<name>.spec.json` referencing `"$schema": "../../docs/framespec.schema.json"`.
3. Verify your spec against self-roundtrips and real samples:
   ```sh
   mutforge spec check-all
   mutforge spec validate specs/<category>/<name>.spec.json --sample-dir ./your_samples
   ```
4. Open a PR with a brief description of the format and RFC/spec reference.

## Code Changes & Checks

MutForge core C++20 and optional `contrib/agent/mcp/mutforge_mcp.py` have **zero third-party dependencies**. Before opening a code PR, run the same checks as [CI](.github/workflows/ci.yml):

```sh
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DMUTFORGE_ENABLE_SANITIZERS=ON \
  -DMUTFORGE_BUILD_DEMO_FUZZERS=ON \
  -DMUTFORGE_EMBED_SOURCE_DIR=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
build/mutforge spec check-all
python3 tests/test_schema_parity.py build/mutforge
python3 tests/test_cli_contracts.py build/mutforge build/demo_fuzzer_plain build/demo_fuzzer_mutforge targets/demo_proto/demo_proto.spec.json
python3 tests/test_mcp.py build/mutforge
clang-format --dry-run --Werror $(find include src tests benchmarks/mutator_microbench.cpp -type f \( -name '*.hpp' -o -name '*.cpp' \) | sort)
```

Please keep changes focused, warning-free under `-Wall -Wextra -Wpedantic` (Clang and GCC), LF-terminated, and free of unpatched vulnerability details.
