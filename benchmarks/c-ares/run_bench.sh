#!/usr/bin/env bash
# Reproducible real-world benchmark: Plain LibFuzzer vs MutForge on unmodified c-ares/c-ares v1.34.9
# Exercises FrameSpec v2 ($defs/ref, count_of, repeat, bitfield, length_of, switch, tlv_list).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${1:-$REPO_ROOT/build}"
DURATION="${2:-60}"
WORK_DIR="${MUTFORGE_CARES_WORK:-/tmp/mutforge-cares-bench}"
CARES_TAG="v1.34.9"
CARES_COMMIT="bc91829cce983a35ec01f5dbc05465858a3df469"

if [ ! -x "$BUILD_DIR/mutforge" ] || [ ! -f "$BUILD_DIR/libmutforge_fuzzer_rt.a" ] || [ ! -f "$BUILD_DIR/libmutforge_engine.a" ]; then
  echo "Usage: $0 [mutforge_build_dir] [duration_sec]" >&2
  exit 2
fi

mkdir -p "$WORK_DIR"
if [ ! -d "$WORK_DIR/c-ares" ]; then
  git clone --depth 1 --branch "$CARES_TAG" https://github.com/c-ares/c-ares.git "$WORK_DIR/c-ares"
fi
ACTUAL_COMMIT="$(git -C "$WORK_DIR/c-ares" rev-parse HEAD)"
if [ "$ACTUAL_COMMIT" != "$CARES_COMMIT" ]; then
  echo "c-ares commit mismatch: expected $CARES_COMMIT, got $ACTUAL_COMMIT" >&2
  exit 2
fi
if [ -n "$(git -C "$WORK_DIR/c-ares" status --porcelain)" ]; then
  echo "c-ares checkout is dirty: $WORK_DIR/c-ares" >&2
  exit 2
fi

CARES_BUILD="$WORK_DIR/cares-build"
CC=clang cmake -S "$WORK_DIR/c-ares" -B "$CARES_BUILD" -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_FLAGS="-fsanitize=fuzzer-no-link,address,undefined -fprofile-instr-generate -fcoverage-mapping -g -O1" \
  -DCARES_STATIC=ON \
  -DCARES_SHARED=OFF \
  -DCARES_BUILD_TOOLS=OFF \
  -DCARES_BUILD_TESTS=OFF
cmake --build "$CARES_BUILD" -j"$(nproc)"

LIBCARES="$(find "$CARES_BUILD" -name 'libcares.a' | head -n 1)"
if [ -z "$LIBCARES" ]; then
  echo "Error: libcares.a not found under $CARES_BUILD" >&2
  exit 2
fi

INC="-I$WORK_DIR/c-ares/include -I$CARES_BUILD"
FFLAGS="-fsanitize=fuzzer,address,undefined -fprofile-instr-generate -fcoverage-mapping -g -O1 -DCARES_STATICLIB $INC"
clang++ -std=c++20 $FFLAGS "$SCRIPT_DIR/fuzz_cares.cpp" "$LIBCARES" \
  -o "$WORK_DIR/cares_fuzzer_plain"
clang++ -std=c++20 $FFLAGS "$SCRIPT_DIR/fuzz_cares.cpp" "$LIBCARES" \
  "$BUILD_DIR/libmutforge_fuzzer_rt.a" "$BUILD_DIR/libmutforge_engine.a" \
  -Wl,-u,LLVMFuzzerCustomMutator -Wl,-u,LLVMFuzzerCustomCrossOver \
  -o "$WORK_DIR/cares_fuzzer_mutforge"

if [ "${MUTFORGE_BUILD_ONLY:-0}" = "1" ]; then
  echo "Built c-ares targets in $WORK_DIR"
  exit 0
fi

BENCH_OUT="${MUTFORGE_BENCH_OUT:-$WORK_DIR/bench_$(date +%Y%m%d_%H%M%S)}"
"$BUILD_DIR/mutforge" bench \
  --plain "$WORK_DIR/cares_fuzzer_plain" \
  --mutforge "$WORK_DIR/cares_fuzzer_mutforge" \
  --spec "$SCRIPT_DIR/cares_dns.spec.json" \
  --filter "ares_dns_" \
  --time "$DURATION" \
  --out "$BENCH_OUT"
