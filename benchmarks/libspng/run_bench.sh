#!/usr/bin/env bash
# Reproducible real-world benchmark: Plain LibFuzzer vs MutForge on unmodified randy408/libspng v0.7.4
# Requirements: clang, clang++, llvm-profdata, llvm-cov, git, zlib1g-dev, and a built MutForge directory.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${1:-$REPO_ROOT/build}"
DURATION="${2:-30}"
WORK_DIR="${MUTFORGE_BENCH_WORK:-/tmp/mutforge-libspng-bench}"

if [ ! -x "$BUILD_DIR/mutforge" ] || [ ! -f "$BUILD_DIR/libmutforge_fuzzer_rt.a" ] || [ ! -f "$BUILD_DIR/libmutforge_engine.a" ]; then
  echo "Usage: $0 [mutforge_build_dir] [duration_sec]" >&2
  echo "Error: expected $BUILD_DIR/mutforge, libmutforge_fuzzer_rt.a, and libmutforge_engine.a" >&2
  exit 2
fi

mkdir -p "$WORK_DIR"
if [ ! -d "$WORK_DIR/libspng" ]; then
  git clone --depth 1 --branch v0.7.4 https://github.com/randy408/libspng.git "$WORK_DIR/libspng"
fi

COMMON_FLAGS="-fsanitize=fuzzer,address,undefined -fprofile-instr-generate -fcoverage-mapping -g -O1 -I$WORK_DIR/libspng/spng"
clang $COMMON_FLAGS -c "$WORK_DIR/libspng/spng/spng.c" -o "$WORK_DIR/spng.o"
clang++ -std=c++20 $COMMON_FLAGS "$SCRIPT_DIR/fuzz_spng.cpp" "$WORK_DIR/spng.o" \
  -lz -lm -o "$WORK_DIR/spng_fuzzer_plain"
clang++ -std=c++20 $COMMON_FLAGS "$SCRIPT_DIR/fuzz_spng.cpp" "$WORK_DIR/spng.o" \
  "$BUILD_DIR/libmutforge_fuzzer_rt.a" "$BUILD_DIR/libmutforge_engine.a" \
  -Wl,-u,LLVMFuzzerCustomMutator -Wl,-u,LLVMFuzzerCustomCrossOver \
  -lz -lm -o "$WORK_DIR/spng_fuzzer_mutforge"

"$BUILD_DIR/mutforge" bench \
  --plain "$WORK_DIR/spng_fuzzer_plain" \
  --mutforge "$WORK_DIR/spng_fuzzer_mutforge" \
  --spec "$REPO_ROOT/specs/files/png.spec.json" \
  --filter "spng.c" \
  --time "$DURATION" \
  --out "$WORK_DIR/bench_$(date +%Y%m%d_%H%M%S)"
