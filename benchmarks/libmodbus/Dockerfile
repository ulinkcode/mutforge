FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates clang cmake git llvm ninja-build python3 \
    && rm -rf /var/lib/apt/lists/*

ARG LIBMODBUS_COMMIT=5190e5e141780ae481f24be16d7b39a5f3ad8f8f

WORKDIR /opt/mutforge
COPY LICENSE NOTICE CMakeLists.txt ./
COPY cmake ./cmake
COPY include ./include
COPY src ./src
COPY specs ./specs
COPY benchmarks/libmodbus ./benchmarks/libmodbus

RUN CC=clang CXX=clang++ cmake -S . -B /opt/mutforge-build -G Ninja \
      -DCMAKE_BUILD_TYPE=Release \
      -DMUTFORGE_BUILD_TESTS=OFF \
      -DMUTFORGE_BUILD_DEMO_FUZZERS=OFF \
    && cmake --build /opt/mutforge-build -j"$(nproc)"

RUN git clone --depth 1 --branch v3.1.11 \
      https://github.com/stephane/libmodbus.git /opt/libmodbus-src \
    && test "$(git -C /opt/libmodbus-src rev-parse HEAD)" = "$LIBMODBUS_COMMIT" \
    && test -z "$(git -C /opt/libmodbus-src status --porcelain)" \
    && mkdir -p /opt/libmodbus-work \
    && ln -sfn /opt/libmodbus-src /opt/libmodbus-work/libmodbus \
    && MUTFORGE_MODBUS_WORK=/opt/libmodbus-work MUTFORGE_BUILD_ONLY=1 \
       bash /opt/mutforge/benchmarks/libmodbus/run_bench.sh /opt/mutforge-build 0

COPY benchmarks/libmodbus/quickstart.sh /usr/local/bin/quickstart
RUN chmod +x /usr/local/bin/quickstart

ENTRYPOINT ["/usr/local/bin/quickstart"]
