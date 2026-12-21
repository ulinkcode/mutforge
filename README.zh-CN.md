# MutForge

[![CI](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml/badge.svg)](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml)

[English](README.md) | 简体中文

C++20 结构感知变异器、覆盖率卡点分支分析器与 ASan 崩溃验真工具，支持 LibFuzzer、AFL++ 与 stdio MCP。

## 简介

MutForge 通过声明式 JSON 描述二进制协议帧结构（`const_bytes`、`uint`、`bitfield`、`bytes`、`length_of`、`checksum`、`tlv_list`、`chunk_list`、`switch`），在 C++20 变异热路径中自动维护长度、位域与校验和（`crc32_ieee`、`crc16_modbus`、`adler32`、`sum16`、`inet_csum16`、`xor8`）。

包含组件：
- `mutforge_fuzzer_rt` — 静态库，提供 `LLVMFuzzerCustomMutator` 与 `LLVMFuzzerCustomCrossOver`
- `libmutforge_afl.so` — AFL++ 自定义变异共享库（`afl_custom_init` / `afl_custom_fuzz` / `afl_custom_post_process` / `afl_custom_deinit`）
- `mutforge` CLI — `extract`（Clang AST + `compile_commands.json`）、`validate`、`seed`、`fuzz`、`frontier`（`llvm-cov`）、`prove`（ASan/UBSan 归类、`-minimize_crash=1`、导出独立 C 复现器）、`verify-patch`、`bench`
- `mcp/mutforge_mcp.py` — 仅依赖 Python 标准库的 stdio MCP 封装

无第三方 C++/Python 依赖。实现细节见 [docs/architecture.md](docs/architecture.md)。

## 构建

需要 CMake 3.20+、Ninja 与 Clang（用于 LibFuzzer 示例靶标及 `extract`）。核心 CLI、单元测试与 `libmutforge_afl.so` 也支持 GCC 11+（`-DMUTFORGE_BUILD_DEMO_FUZZERS=OFF`）。

```bash
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DMUTFORGE_BUILD_DEMO_FUZZERS=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

安装可执行文件、头文件与变异库：

```bash
cmake --install build --prefix /usr/local
```

## 使用

### LibFuzzer

通过 `find_package(mutforge)` 或 `add_subdirectory` 链接 `mutforge::fuzzer_rt`，无需修改 `LLVMFuzzerTestOneInput`：

```cmake
find_package(mutforge REQUIRED)
target_link_libraries(my_fuzzer PRIVATE mutforge::fuzzer_rt)
```

```bash
MUTFORGE_SPEC=examples/png.spec.json ./my_fuzzer corpus/
```

### AFL++

```bash
AFL_CUSTOM_MUTATOR_LIBRARY=./build/libmutforge_afl.so \
MUTFORGE_SPEC=examples/png.spec.json \
afl-fuzz -i in/ -o out/ -- ./my_target @@
```

### CLI 基本流程（`demo_proto`）

```bash
./build/mutforge extract targets/demo_proto/demo_proto.c --symbol demo_proto_parse
./build/mutforge validate targets/demo_proto/demo_proto.spec.json

./build/mutforge bench \
  --plain ./build/demo_fuzzer_plain \
  --mutforge ./build/demo_fuzzer_mutforge \
  --spec targets/demo_proto/demo_proto.spec.json \
  --filter demo_proto.c --time 15

./build/mutforge frontier \
  --binary ./build/demo_fuzzer_plain \
  --profdata mutforge_bench/plain/campaign.profdata \
  --filter demo_proto.c --top 5

CRASH=$(ls mutforge_bench/mutforge/artifacts/* | head -n 1)
./build/mutforge prove --binary ./build/demo_fuzzer_mutforge --crash "$CRASH" \
  --minimize min_poc.bin --emit-repro repro.c --target-fn demo_proto_parse

./build/mutforge verify-patch \
  --before ./build/demo_fuzzer_plain \
  --after ./build/demo_fuzzer_patched \
  --poc min_poc.bin
```

### MCP 接入

```json
{
  "mcpServers": {
    "mutforge": {
      "command": "python3",
      "args": ["/path/to/mutforge/mcp/mutforge_mcp.py"],
      "env": {
        "MUTFORGE_BIN": "/path/to/mutforge/build/mutforge"
      }
    }
  }
}
```

提供工具：`mutforge_extract_ir`、`mutforge_validate_spec`、`mutforge_run_fuzz`、`mutforge_stuck_branches`、`mutforge_prove_crash`、`mutforge_verify_patch`。

## 实测数据

环境：Linux x86_64，Clang 14（`-fsanitize=fuzzer,address,undefined -fprofile-instr-generate -fcoverage-mapping`），空初始语料库。

### `randy408/libspng` v0.7.4（`spng.c`，`SPNG_CRC_ERROR`，30s）

协议描述：[examples/png.spec.json](examples/png.spec.json)，复现：`./benchmarks/libspng/run_bench.sh ./build 30`。

| 引擎 | 耗时 (s) | 执行次数 | 分支覆盖率 | 行覆盖率 |
| :--- | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 29.8 | 8,412,851 | 227/3,164 (7.2%) | 385/4,392 (8.8%) |
| MutForge | 31.0 | 1,863,821 | 832/3,164 (26.3%) | 1,288/4,392 (29.3%) |

### `stephane/libmodbus` v3.1.11（`modbus.c`，RTU `check_integrity` + `modbus_reply`，20s）

协议描述：[examples/modbus_rtu.spec.json](examples/modbus_rtu.spec.json)（`switch` 按功能码分发 + `crc16_modbus`），复现：`./benchmarks/libmodbus/run_bench.sh ./build 20`。

| 引擎 | 耗时 (s) | 执行次数 | 分支覆盖率 | 行覆盖率 |
| :--- | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 21.0 | 10,605,758 | 88/674 (13.1%) | 264/1,537 (17.2%) |
| MutForge | 21.0 | 1,155,801 | 188/674 (27.9%) | 530/1,537 (34.5%) |

### `targets/demo_proto`（魔数 + 长度 + CRC32 + 有状态 TLV，15s）

| 引擎 | 耗时 (s) | 执行次数 | 分支覆盖率 | 行覆盖率 | 唯一崩溃 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 16.0 | 15,327,041 | 27/74 (36.5%) | 42/105 (40.0%) | 0 |
| MutForge | 2.6 | 269,049 | 65/74 (87.8%) | 95/105 (90.5%) | 1 |

### `obgm/libcoap` v4.3.5（`coap_pdu.c`，UDP，无校验和，20s）

协议描述：[examples/coap.spec.json](examples/coap.spec.json)，复现：`./benchmarks/libcoap/run_bench.sh ./build 20`。

| 引擎 | 耗时 (s) | 执行次数 | 分支覆盖率 | 行覆盖率 |
| :--- | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 21.0 | 1,381,057 | 292/742 (39.4%) | 483/1,191 (40.6%) |
| MutForge | 21.1 | 1,294,720 | 276/742 (37.2%) | 475/1,191 (39.9%) |

对于 CoAP UDP 这类无校验和、仅 2-bit 版本判断的协议头，字节级 LibFuzzer 本身就容易穿透，两者覆盖率接近；结构感知变异的收益主要体现在含校验和、长度绑定与多块帧头的协议解析器上。

## 示例协议

- [examples/png.spec.json](examples/png.spec.json) — PNG（`IHDR` + 逐块 CRC32 的 `chunk_list` + `IEND`）
- [examples/modbus_rtu.spec.json](examples/modbus_rtu.spec.json) — Modbus RTU（功能码 `switch` + 小端 `crc16_modbus`）
- [examples/uds.spec.json](examples/uds.spec.json) — ISO 14229 UDS（车联网诊断服务 `switch`）
- [examples/icmp.spec.json](examples/icmp.spec.json) — ICMPv4（自覆盖 `inet_csum16` + 类型 `switch`）
- [examples/dns.spec.json](examples/dns.spec.json) — RFC 1035 DNS（16-bit `bitfield` 标志位）
- [examples/zlib.spec.json](examples/zlib.spec.json) — RFC 1950 zlib 流（`adler32`）
- [examples/coap.spec.json](examples/coap.spec.json) — RFC 7252 CoAP UDP（`bitfield` 与 `tkl` 长度绑定）
- [examples/someip.spec.json](examples/someip.spec.json) — AUTOSAR SOME/IP 报文头
- [examples/doip.spec.json](examples/doip.spec.json) — ISO 13400 DoIP 帧

## 协议

Apache-2.0。详见 [LICENSE](LICENSE)。
