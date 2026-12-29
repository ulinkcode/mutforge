#!/usr/bin/env bash
# Reproducible real-world benchmark: Plain LibFuzzer vs MutForge on unmodified stephane/libmodbus v3.1.11
# Exercises switch (Modbus function-code dispatch) + little-endian crc16_modbus auto-repair.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${1:-$REPO_ROOT/build}"
DURATION="${2:-20}"
WORK_DIR="${MUTFORGE_MODBUS_WORK:-/tmp/mutforge-libmodbus-bench}"
LIBMODBUS_COMMIT="5190e5e141780ae481f24be16d7b39a5f3ad8f8f"

if [ ! -x "$BUILD_DIR/mutforge" ] || [ ! -f "$BUILD_DIR/libmutforge_fuzzer_rt.a" ] || [ ! -f "$BUILD_DIR/libmutforge_engine.a" ]; then
  echo "Usage: $0 [mutforge_build_dir] [duration_sec]" >&2
  exit 2
fi

mkdir -p "$WORK_DIR/gen"
if [ ! -d "$WORK_DIR/libmodbus" ]; then
  git clone --depth 1 --branch v3.1.11 https://github.com/stephane/libmodbus.git "$WORK_DIR/libmodbus"
fi
ACTUAL_COMMIT="$(git -C "$WORK_DIR/libmodbus" rev-parse HEAD)"
if [ "$ACTUAL_COMMIT" != "$LIBMODBUS_COMMIT" ]; then
  echo "libmodbus commit mismatch: expected $LIBMODBUS_COMMIT, got $ACTUAL_COMMIT" >&2
  exit 2
fi
if [ -n "$(git -C "$WORK_DIR/libmodbus" status --porcelain)" ]; then
  echo "libmodbus checkout is dirty: $WORK_DIR/libmodbus" >&2
  exit 2
fi

cat > "$WORK_DIR/gen/config.h" << 'EOF'
#define HAVE_INTTYPES_H 1
#define HAVE_STDINT_H 1
#define HAVE_ARPA_INET_H 1
#define HAVE_BYTESWAP_H 1
#define HAVE_FCNTL_H 1
#define HAVE_LIMITS_H 1
#define HAVE_NETDB_H 1
#define HAVE_NETINET_IN_H 1
#define HAVE_NETINET_TCP_H 1
#define HAVE_SYS_IOCTL_H 1
#define HAVE_SYS_SOCKET_H 1
#define HAVE_SYS_TIME_H 1
#define HAVE_SYS_TYPES_H 1
#define HAVE_TERMIOS_H 1
#define HAVE_TIME_H 1
#define HAVE_UNISTD_H 1
#define HAVE_DECL_TIOCSRS485 1
#define HAVE_DECL_TIOCM_RTS 1
#define PACKAGE_VERSION "3.1.11"
EOF

sed \
  -e 's/@LIBMODBUS_VERSION_MAJOR@/3/g' \
  -e 's/@LIBMODBUS_VERSION_MINOR@/1/g' \
  -e 's/@LIBMODBUS_VERSION_MICRO@/11/g' \
  -e 's/@LIBMODBUS_VERSION@/3.1.11/g' \
  "$WORK_DIR/libmodbus/src/modbus-version.h.in" > "$WORK_DIR/gen/modbus-version.h"

INC="-I$WORK_DIR/gen -I$WORK_DIR/libmodbus/src"
CFLAGS="-fsanitize=fuzzer-no-link,address,undefined -fprofile-instr-generate -fcoverage-mapping -g -O1 $INC"
clang $CFLAGS -c "$WORK_DIR/libmodbus/src/modbus.c" -o "$WORK_DIR/modbus.o"
clang $CFLAGS -c "$WORK_DIR/libmodbus/src/modbus-rtu.c" -o "$WORK_DIR/modbus-rtu.o"
clang $CFLAGS -c "$WORK_DIR/libmodbus/src/modbus-data.c" -o "$WORK_DIR/modbus-data.o"

FFLAGS="-fsanitize=fuzzer,address,undefined -fprofile-instr-generate -fcoverage-mapping -g -O1 $INC"
clang++ -std=c++20 $FFLAGS "$SCRIPT_DIR/fuzz_modbus.cpp" "$WORK_DIR/modbus.o" "$WORK_DIR/modbus-rtu.o" "$WORK_DIR/modbus-data.o" \
  -o "$WORK_DIR/modbus_fuzzer_plain"
clang++ -std=c++20 $FFLAGS "$SCRIPT_DIR/fuzz_modbus.cpp" "$WORK_DIR/modbus.o" "$WORK_DIR/modbus-rtu.o" "$WORK_DIR/modbus-data.o" \
  "$BUILD_DIR/libmutforge_fuzzer_rt.a" "$BUILD_DIR/libmutforge_engine.a" \
  -Wl,-u,LLVMFuzzerCustomMutator -Wl,-u,LLVMFuzzerCustomCrossOver \
  -o "$WORK_DIR/modbus_fuzzer_mutforge"

if [ "${MUTFORGE_BUILD_ONLY:-0}" = "1" ]; then
  echo "Built libmodbus targets in $WORK_DIR"
  exit 0
fi

BENCH_OUT="${MUTFORGE_BENCH_OUT:-$WORK_DIR/bench_$(date +%Y%m%d_%H%M%S)}"
"$BUILD_DIR/mutforge" bench \
  --plain "$WORK_DIR/modbus_fuzzer_plain" \
  --mutforge "$WORK_DIR/modbus_fuzzer_mutforge" \
  --spec "$REPO_ROOT/specs/network/modbus_rtu.spec.json" \
  --filter "modbus.c" \
  --time "$DURATION" \
  --out "$BENCH_OUT"
