#!/usr/bin/env bash
# Reproduce public COVESA/vsomeip Issue #1083 / PR #1084 (commit ac38f68) using MutForge.
# Usage:
#   bash benchmarks/real_crashes/vsomeip/run_repro.sh [mutforge_build_dir] [duration_sec]
# Environment overrides:
#   VSOMEIP_SRC   Path to an existing COVESA/vsomeip checkout at commit ac38f68
#   WORK_DIR      Scratch directory for build objects and fuzzing output
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
BUILD_DIR="${1:-$REPO_ROOT/build}"
DURATION="${2:-10}"
WORK_DIR="${WORK_DIR:-/tmp/mutforge-vsomeip-repro}"
TARGET_COMMIT="ac38f68"

if [ ! -x "$BUILD_DIR/mutforge" ] || [ ! -f "$BUILD_DIR/libmutforge_fuzzer_rt.a" ] || [ ! -f "$BUILD_DIR/libmutforge_engine.a" ]; then
  echo "Usage: $0 [mutforge_build_dir] [duration_sec]" >&2
  echo "Build MutForge first with -DMUTFORGE_BUILD_DEMO_FUZZERS=ON or default targets." >&2
  exit 2
fi

mkdir -p "$WORK_DIR"
SRC_DIR="${VSOMEIP_SRC:-$WORK_DIR/vsomeip}"
if [ ! -d "$SRC_DIR/.git" ]; then
  git clone https://github.com/COVESA/vsomeip.git "$SRC_DIR"
  git -C "$SRC_DIR" checkout "$TARGET_COMMIT"
fi

OBJ_DIR="$WORK_DIR/objs"
CONF_DIR="$WORK_DIR/conf_header"
rm -rf "$OBJ_DIR" "$CONF_DIR"
mkdir -p "$OBJ_DIR" "$CONF_DIR"

# Render minimal internal.hpp from internal.hpp.in without requiring Boost/full CMake configure.
python3 - "$SRC_DIR/implementation/configuration/include/internal.hpp.in" "$CONF_DIR/internal.hpp" << 'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
txt = open(src, encoding="utf-8").read()
subs = {
    "@DEFAULT_CONFIGURATION_FILE@": "/etc/vsomeip.json",
    "@DEFAULT_CONFIGURATION_FOLDER@": "/etc/vsomeip",
    "@VSOMEIP_BASE_PATH@": "/tmp",
    "@VSOMEIP_UNICAST_ADDRESS@": "127.0.0.1",
    "@VSOMEIP_IPC_PORT_WAIT_TIME@": "100",
    "@VSOMEIP_IPC_PORT_MAX_WAIT_TIME@": "5000",
    "@VSOMEIP_DIAGNOSIS_ADDRESS@": "0x01",
    "@VSOMEIP_ROUTING_READY_MESSAGE@": "VSOMEIP_READY",
    "@VSOMEIP_INTERNAL_ROUTING_READY_MESSAGE@": "VSOMEIP_INTERNAL_READY",
}
for k, v in subs.items():
    txt = txt.replace(k, v)
open(dst, "w", encoding="utf-8").write(txt)
PY

CXXFLAGS=(
  -std=c++17 -g -O1
  -fsanitize=fuzzer-no-link,address,undefined
  -DVSOMEIP_INTERNAL_SUPPRESS_DEPRECATED
  -I"$CONF_DIR"
  -I"$SRC_DIR/interface"
  -I"$SRC_DIR"
)

MSG_SRCS=(
  deserializer.cpp
  message_base_impl.cpp
  message_header_impl.cpp
  message_impl.cpp
  payload_impl.cpp
  serializer.cpp
)
SD_SRCS=(
  configuration_option_impl.cpp
  deserializer.cpp
  entry_impl.cpp
  eventgroupentry_impl.cpp
  ip_option_impl.cpp
  ipv4_option_impl.cpp
  ipv6_option_impl.cpp
  load_balancing_option_impl.cpp
  message_element_impl.cpp
  message_impl.cpp
  option_impl.cpp
  protection_option_impl.cpp
  selective_option_impl.cpp
  serviceentry_impl.cpp
  unknown_option_impl.cpp
)

OBJS=()
for f in "${MSG_SRCS[@]}"; do
  obj="$OBJ_DIR/msg_${f%.cpp}.o"
  clang++ "${CXXFLAGS[@]}" -c "$SRC_DIR/implementation/message/src/$f" -o "$obj"
  OBJS+=("$obj")
done
for f in "${SD_SRCS[@]}"; do
  obj="$OBJ_DIR/sd_${f%.cpp}.o"
  clang++ "${CXXFLAGS[@]}" -c "$SRC_DIR/implementation/service_discovery/src/$f" -o "$obj"
  OBJS+=("$obj")
done

clang++ "${CXXFLAGS[@]}" -c "$SCRIPT_DIR/stubs.cpp" -o "$OBJ_DIR/z_stubs.o"
clang++ "${CXXFLAGS[@]}" -c "$SCRIPT_DIR/fuzz_someip_sd.cpp" -o "$OBJ_DIR/fuzz_someip_sd.o"
OBJS+=("$OBJ_DIR/z_stubs.o" "$OBJ_DIR/fuzz_someip_sd.o")

BIN_PLAIN="$WORK_DIR/fuzz_someip_sd_plain"
clang++ -std=c++20 -g -O1 -fsanitize=fuzzer,address,undefined \
  "${OBJS[@]}" \
  -o "$BIN_PLAIN"

BIN_MF="$WORK_DIR/fuzz_someip_sd_mutforge"
clang++ -std=c++20 -g -O1 -fsanitize=fuzzer,address,undefined \
  "${OBJS[@]}" \
  "$BUILD_DIR/libmutforge_fuzzer_rt.a" "$BUILD_DIR/libmutforge_engine.a" \
  -Wl,-u,LLVMFuzzerCustomMutator -Wl,-u,LLVMFuzzerCustomCrossOver \
  -o "$BIN_MF"

RUN_OUT="$WORK_DIR/run_out"
rm -rf "$RUN_OUT"
mkdir -p "$RUN_OUT/plain/corpus" "$RUN_OUT/mutforge"
setarch_prefix=()
if command -v setarch >/dev/null 2>&1 && grep -qi microsoft /proc/version 2>/dev/null; then
  setarch_prefix=(setarch "$(uname -m)" -R)
fi

echo "=== Plain LibFuzzer (${DURATION}s budget, 0 seeds) ==="
set +e
"${setarch_prefix[@]}" "$BIN_PLAIN" -max_total_time="$DURATION" -seed=1337 \
  -artifact_prefix="$RUN_OUT/plain/" "$RUN_OUT/plain/corpus" >"$RUN_OUT/plain.log" 2>&1
PLAIN_RC=$?
set -e
PLAIN_CRASHES="$(find "$RUN_OUT/plain" -maxdepth 1 -name 'crash-*' | wc -l | tr -d ' ')"
PLAIN_SUMMARY="$(grep -E 'SUMMARY:|Done [0-9]+ runs|stat::number_of_executed_units:' "$RUN_OUT/plain.log" | tail -n 3 || true)"
echo "plain_rc=$PLAIN_RC plain_crashes=$PLAIN_CRASHES"
echo "$PLAIN_SUMMARY"

echo "=== MutForge (${DURATION}s budget, 0 seeds) ==="
"${setarch_prefix[@]}" "$BUILD_DIR/mutforge" fuzz "$BIN_MF" \
  --spec "$SCRIPT_DIR/someip_sd.spec.json" \
  --time "$DURATION" \
  --jobs 1 --workers 1 \
  --out "$RUN_OUT/mutforge"
