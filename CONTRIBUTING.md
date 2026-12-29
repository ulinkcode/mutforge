# Contributing to MutForge

Thanks for helping grow MutForge! The fastest way to land a meaningful PR is contributing a new protocol or binary format spec in `specs/`.

## Add a Format Spec in 15 Minutes

1. Pick a category under `specs/`:
   - `specs/ai_infra/` — model containers and tensor formats (`gguf`, `safetensors`, ...)
   - `specs/automotive/` — in-vehicle diagnostics & Ethernet protocols (`someip_sd`, `doip`, `uds`, ...)
   - `specs/network/` — wire protocols (`modbus_rtu`, `mqtt`, `dns`, `coap`, ...)
   - `specs/files/` — binary file formats (`png`, `zlib`, ...)
2. Create `specs/<category>/<name>.spec.json` referencing `"$schema": "../../docs/framespec.schema.json"`.
3. Verify your spec against self-roundtrips and real samples:
   ```sh
   mutforge spec check-all
   mutforge spec validate specs/<category>/<name>.spec.json --sample-dir ./your_samples
   ```
4. Open a PR with a brief description of the format and RFC/spec reference.

## Code Changes & Checks

MutForge core C++20 and `mcp/mutforge_mcp.py` have **zero third-party dependencies**. Before opening a code PR:

```sh
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DMUTFORGE_ENABLE_SANITIZERS=ON \
  -DMUTFORGE_BUILD_DEMO_FUZZERS=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
python3 tests/test_schema_parity.py build/mutforge
python3 tests/test_mcp.py build/mutforge
clang-format --dry-run --Werror include/mutforge/*.hpp src/*.cpp src/cli/*.hpp src/cli/*.cpp tests/*.cpp
```

Please keep changes focused, warning-free under `-Wall -Wextra -Wpedantic` (Clang and GCC), and free of unpatched vulnerability details.
