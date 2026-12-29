FROM ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates clang cmake git llvm ninja-build python3 \
    && rm -rf /var/lib/apt/lists/*

ARG LIBMODBUS_COMMIT=5190e5e141780ae481f24be16d7b39a5f3ad8f8f

WORKDIR /opt/mutforge
COPY CMakeLists.txt ./
COPY cmake ./cmake
COPY include ./include
COPY src ./src
COPY specs ./specs
COPY benchmarks/libmodbus ./benchmarks/libmodbus

RUN CC=clang CXX=clang++ cmake -S . -B /opt/mutforge-build -G Ninja \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DMUTFORGE_BUILD_TESTS=OFF \
      -DMUTFORGE_BUILD_DEMO_FUZZERS=OFF \
    && cmake --build /opt/mutforge-build -j"$(nproc)"

RUN git clone --depth 1 --branch v3.1.11 \
      https://github.com/stephane/libmodbus.git /opt/libmodbus-src \
    && test "$(git -C /opt/libmodbus-src rev-parse HEAD)" = "$LIBMODBUS_COMMIT" \
    && test -z "$(git -C /opt/libmodbus-src status --porcelain)"

COPY benchmarks/libmodbus/quickstart.sh /usr/local/bin/quickstart
RUN chmod +x /usr/local/bin/quickstart

ENTRYPOINT ["/usr/local/bin/quickstart"]
