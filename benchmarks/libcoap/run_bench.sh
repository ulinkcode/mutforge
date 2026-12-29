#!/usr/bin/env bash
# Reproducible real-world benchmark: Plain LibFuzzer vs MutForge on unmodified obgm/libcoap v4.3.5
# Demonstrates bitfield + sub-field length_of (CoAP version/type/tkl) and baseline throughput parity.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${1:-$REPO_ROOT/build}"
DURATION="${2:-20}"
WORK_DIR="${MUTFORGE_COAP_WORK:-/tmp/mutforge-libcoap-bench}"

if [ ! -x "$BUILD_DIR/mutforge" ] || [ ! -f "$BUILD_DIR/libmutforge_fuzzer_rt.a" ] || [ ! -f "$BUILD_DIR/libmutforge_engine.a" ]; then
  echo "Usage: $0 [mutforge_build_dir] [duration_sec]" >&2
  exit 2
fi

mkdir -p "$WORK_DIR"
if [ ! -d "$WORK_DIR/libcoap" ]; then
  git clone --depth 1 --branch v4.3.5 https://github.com/obgm/libcoap.git "$WORK_DIR/libcoap"
fi

CC=clang cmake -S "$WORK_DIR/libcoap" -B "$WORK_DIR/build-coap" -G Ninja \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_FLAGS="-fsanitize=fuzzer-no-link,address,undefined -fprofile-instr-generate -fcoverage-mapping -g -O1" \
  -DBUILD_SHARED_LIBS=OFF \
  -DENABLE_DTLS=OFF \
  -DENABLE_EXAMPLES=OFF \
  -DENABLE_TESTS=OFF \
  -DENABLE_DOCS=OFF
cmake --build "$WORK_DIR/build-coap" -j"$(nproc)" --target coap-3

COAP_INC="-I$WORK_DIR/libcoap/include -I$WORK_DIR/build-coap/include"
COAP_LIB="$WORK_DIR/build-coap/libcoap-3.a"
FUZZ_FLAGS="-fsanitize=fuzzer,address,undefined -fprofile-instr-generate -fcoverage-mapping -g -O1"

clang++ -std=c++20 $FUZZ_FLAGS $COAP_INC "$SCRIPT_DIR/fuzz_coap.cpp" "$COAP_LIB" -o "$WORK_DIR/coap_fuzzer_plain"
clang++ -std=c++20 $FUZZ_FLAGS $COAP_INC "$SCRIPT_DIR/fuzz_coap.cpp" "$COAP_LIB" \
  "$BUILD_DIR/libmutforge_fuzzer_rt.a" "$BUILD_DIR/libmutforge_engine.a" \
  -Wl,-u,LLVMFuzzerCustomMutator -Wl,-u,LLVMFuzzerCustomCrossOver \
  -o "$WORK_DIR/coap_fuzzer_mutforge"

"$BUILD_DIR/mutforge" bench \
  --plain "$WORK_DIR/coap_fuzzer_plain" \
  --mutforge "$WORK_DIR/coap_fuzzer_mutforge" \
  --spec "$REPO_ROOT/specs/network/coap.spec.json" \
  --filter "coap_pdu.c" \
  --time "$DURATION" \
  --out "$WORK_DIR/bench_$(date +%Y%m%d_%H%M%S)"
