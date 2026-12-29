#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="/opt/mutforge"
BUILD_DIR="/opt/mutforge-build"
PREBUILT_WORK="/opt/libmodbus-work"
DURATION="${MUTFORGE_QUICKSTART_SECONDS:-15}"
INITIAL_SEEDS="${MUTFORGE_INITIAL_SEEDS:-1}"
WORK_DIR="${MUTFORGE_QUICKSTART_WORK:-/tmp/mutforge-quickstart}"

if [ "${MUTFORGE_QUICKSTART_KEEP:-0}" != "1" ]; then
  rm -rf "$WORK_DIR"
fi
mkdir -p "$WORK_DIR"

CORPUS_ARGS=()
if [ "$INITIAL_SEEDS" -gt 0 ]; then
  CORPUS_DIR="$WORK_DIR/shared_corpus"
  mkdir -p "$CORPUS_DIR"
  "$BUILD_DIR/mutforge" spec seed "$REPO_ROOT/specs/network/modbus_rtu.spec.json" \
    -o "$CORPUS_DIR" --count "$INITIAL_SEEDS" >/dev/null
  CORPUS_ARGS=(--corpus "$CORPUS_DIR")
fi

setarch_prefix=()
if command -v setarch >/dev/null 2>&1 && grep -qi microsoft /proc/version 2>/dev/null; then
  setarch_prefix=(setarch "$(uname -m)" -R)
fi

"${setarch_prefix[@]}" "$BUILD_DIR/mutforge" bench \
  --plain "$PREBUILT_WORK/modbus_fuzzer_plain" \
  --mutforge "$PREBUILT_WORK/modbus_fuzzer_mutforge" \
  --spec "$REPO_ROOT/specs/network/modbus_rtu.spec.json" \
  --filter "modbus.c" \
  --time "$DURATION" \
  "${CORPUS_ARGS[@]}" \
  --out "$WORK_DIR/bench" \
  | tee "$WORK_DIR/quickstart.log"

cat <<EOF

Quickstart complete (${DURATION}s per engine, ${INITIAL_SEEDS} shared valid seed(s)).
Run directory: $WORK_DIR/bench
Log: $WORK_DIR/quickstart.log
Reproduce: docker run --rm mutforge-libmodbus
Keep artifacts: docker run --rm -v "\$PWD/evidence:/evidence" \\
  -e MUTFORGE_QUICKSTART_WORK=/evidence \\
  -e MUTFORGE_QUICKSTART_KEEP=1 \\
  mutforge-libmodbus
EOF
