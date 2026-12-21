#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="/opt/mutforge"
BUILD_DIR="/opt/mutforge-build"
DURATION="${MUTFORGE_QUICKSTART_SECONDS:-60}"
WORK_DIR="${MUTFORGE_QUICKSTART_WORK:-/tmp/mutforge-quickstart}"

if [ "${MUTFORGE_QUICKSTART_KEEP:-0}" != "1" ]; then
  rm -rf "$WORK_DIR"
fi
mkdir -p "$WORK_DIR"
ln -sfn /opt/libmodbus-src "$WORK_DIR/libmodbus"

export MUTFORGE_MODBUS_WORK="$WORK_DIR"
export MUTFORGE_BENCH_OUT="$WORK_DIR/bench"

MUTFORGE_BUILD_ONLY=1 \
  bash "$REPO_ROOT/benchmarks/libmodbus/run_bench.sh" "$BUILD_DIR" 0

bash "$REPO_ROOT/benchmarks/libmodbus/run_bench.sh" "$BUILD_DIR" "$DURATION" \
  | tee "$WORK_DIR/quickstart.log"

cat <<EOF

Quickstart complete.
Run directory: $WORK_DIR/bench
Log: $WORK_DIR/quickstart.log
Reproduce: docker run --rm mutforge-libmodbus quickstart
Keep artifacts: docker run --rm -v "\$PWD/evidence:/evidence" \\
  -e MUTFORGE_QUICKSTART_WORK=/evidence \\
  -e MUTFORGE_QUICKSTART_KEEP=1 \\
  mutforge-libmodbus quickstart
EOF
