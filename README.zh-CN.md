# MutForge

[![CI](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml/badge.svg)](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml)

[English](README.md) | 简体中文

零第三方依赖的 C++20 结构感知变异器、覆盖率卡点分支分析器与崩溃验真工具，面向 LibFuzzer（附带 AFL++ C ABI 共享库原型与 stdio MCP 服务）。

## 简介

MutForge 通过声明式 JSON（[FrameSpec 参考文档](docs/framespec.md)）描述二进制协议帧结构（`const_bytes`、`uint`、`bitfield`、`bytes`、`length_of`、`checksum`、`tlv_list`、`chunk_list`、`switch`），在原生 C++20 变异热路径中自动维护长度、位域与校验和（`crc32_ieee`、`crc16_modbus`、`adler32`、`sum16`、`inet_csum16`、`xor8`）。

核心组件：
- `mutforge::fuzzer_rt` — 静态库，导出 `LLVMFuzzerCustomMutator` 与 `LLVMFuzzerCustomCrossOver`（`MUTFORGE_SPEC` 无效时进程启动即 fail-closed 退出，并写入按 PID 隔离的原子握手标记供 `fuzz --spec` / `bench` 校验）
- `mutforge::core` / `mutforge::engine` — 可复用的 C++20 SDK，涵盖 FrameSpec 解析、线格式编解码、变异、覆盖率卡点分析与 ASan/UBSan/MSan/TSan/LSan/信号崩溃验真
- `libmutforge_afl.so` — AFL++ 自定义变异 C ABI 原型（通过 `tests/test_afl_bridge.cpp` 做 `dlopen` ABI 单测，CI 未运行端到端 `afl-fuzz`）
- `mutforge` CLI — `extract`、`draft`、`validate`、`inspect`、`seed`、`fuzz`、`frontier`、`prove`、`verify-patch`、`bench`
- `mcp/mutforge_mcp.py` — 仅依赖 Python 标准库的 stdio MCP 服务（封装 8 个 CLI 工具，支持 `notifications/progress` 流式进度与无竞态 `notifications/cancelled` 取消）

无第三方 C++/Python 依赖。详见 [docs/framespec.md](docs/framespec.md)、[docs/framespec.schema.json](docs/framespec.schema.json) 和 [docs/architecture.md](docs/architecture.md)。

## 快速体验（Docker）

无需配置本地工具链，直接对未修改的 `stephane/libmodbus v3.1.11` 跑一次 60 秒 Plain LibFuzzer vs MutForge 对比：

```bash
docker build -f benchmarks/libmodbus/Dockerfile -t mutforge-libmodbus .
docker run --rm mutforge-libmodbus
```

## 平台支持

| 平台 | 支持状态 | 说明 |
| :--- | :--- | :--- |
| Linux x86_64 | 支持 | Clang 14+ 支持 LibFuzzer / `extract` / `draft`；GCC 11+ 支持核心 CLI 与单测 |
| Windows WSL2 (Linux) | 支持 | 若内核 ASLR 与 ASan 冲突，运行前加 `setarch x86_64 -R` |
| 原生 Windows (MSVC/MinGW) | 不支持 | 进程管理与 AFL 桥接依赖 POSIX `fork`、进程组与 `dlopen` |

## 构建与安装

需要 CMake 3.20+、Ninja 与 Clang（用于 LibFuzzer 示例靶标、`extract` 及 `draft`）。核心 CLI、单元测试与 `libmutforge_afl.so` 也支持 GCC 11+（`-DMUTFORGE_BUILD_DEMO_FUZZERS=OFF`）。

```bash
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DMUTFORGE_BUILD_DEMO_FUZZERS=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

安装可执行文件、C++ SDK（`mutforge::engine`、`mutforge::core`、`mutforge::fuzzer_rt`）、`libmutforge_afl.so`、头文件、MCP 脚本、JSON Schema 与示例协议：

```bash
cmake --install build --prefix /usr/local
```

## 使用

### 编写与调试 FrameSpec

从 C/C++ 源码生成协议草稿，对照真实抓包做严格校验与逐字段解码排错：

```bash
# 提取 Clang AST 摘要（函数/结构体/枚举 IR）
./build/mutforge extract targets/demo_proto/demo_proto.c --symbol demo_proto_parse

# 按 C 结构体生成可编辑 FrameSpec 草稿
./build/mutforge draft targets/demo_proto/demo_proto.c --struct DemoFrameHeader -o my.spec.json

# 生成合法样本，执行严格校验并逐字段解码查看偏移/值/校验和
./build/mutforge seed targets/demo_proto/demo_proto.spec.json -o /tmp/demo_seeds --count 1
./build/mutforge validate targets/demo_proto/demo_proto.spec.json --sample /tmp/demo_seeds/seed_00000.bin
./build/mutforge inspect targets/demo_proto/demo_proto.spec.json /tmp/demo_seeds/seed_00000.bin
```

### LibFuzzer 集成

通过 `find_package(mutforge)` 链接 `mutforge::fuzzer_rt`，无需修改 `LLVMFuzzerTestOneInput`：

```cmake
find_package(mutforge REQUIRED)
target_link_libraries(my_fuzzer PRIVATE mutforge::fuzzer_rt)
```

```bash
MUTFORGE_SPEC=examples/png.spec.json ./my_fuzzer corpus/
```

默认变异配置会主动注入少量异常帧以覆盖解析器错误处理路径：`MUTFORGE_BAD_LENGTH_PCT=3`、`MUTFORGE_BAD_CHECKSUM_PCT=3`、`MUTFORGE_RAW_FALLBACK_PCT=5`。若需严格只生成完全修复的合法帧，可将上述环境变量设为 `0`。

### AFL++（C ABI 原型）

```bash
AFL_CUSTOM_MUTATOR_LIBRARY=./build/libmutforge_afl.so \
MUTFORGE_SPEC=examples/png.spec.json \
afl-fuzz -i in/ -o out/ -- ./my_target @@
```

### CLI 基本流程（`demo_proto`）

所有子命令支持 `mutforge <command> --help`。`fuzz` 与 `bench` 在 `./mutforge_runs/` 下创建独立运行目录并记录 SHA-256 `run.json` 溯源清单；续跑已有实验可直接执行 `mutforge fuzz --resume --out <run_dir> --time 60`（自动从 `run.json` 恢复配置并校验一致性）。外部工具路径可通过 `MUTFORGE_CLANG`、`MUTFORGE_CLANGXX`、`MUTFORGE_LLVM_PROFDATA`、`MUTFORGE_LLVM_COV` 覆写。

```bash
./build/mutforge bench \
  --plain ./build/demo_fuzzer_plain \
  --mutforge ./build/demo_fuzzer_mutforge \
  --spec targets/demo_proto/demo_proto.spec.json \
  --filter demo_proto.c --time 15 --out ./bench_demo

./build/mutforge frontier \
  --binary ./build/demo_fuzzer_plain \
  --profdata ./bench_demo/plain/campaign.profdata \
  --filter demo_proto.c --top 5

CRASH=$(find ./bench_demo/mutforge/artifacts -type f | head -n 1)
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

提供工具：`mutforge_extract_ir`、`mutforge_draft_spec`、`mutforge_validate_spec`、`mutforge_inspect_sample`、`mutforge_run_fuzz`、`mutforge_stuck_branches`、`mutforge_prove_crash`、`mutforge_verify_patch`。

## 实测数据

环境：Linux x86_64（WSL2），Clang 14（`-fsanitize=fuzzer,address,undefined -fprofile-instr-generate -fcoverage-mapping`）。对比双方均从 **0 个初始种子**（完全空目录）出发，时间预算相同。多轮基准原始数据随 GitHub Release 附件归档，不直接提交进代码仓。

### `stephane/libmodbus` v3.1.11（`modbus.c`，3 轮 × 5 分钟配对实验，同种子）

协议描述：[examples/modbus_rtu.spec.json](examples/modbus_rtu.spec.json)。复现：`python3 benchmarks/libmodbus/run_evidence.py ./build /tmp/modbus-evidence --duration 300 --runs 3` 或 `./benchmarks/libmodbus/run_bench.sh ./build 60`。

| 引擎 | 中位分支覆盖率 | 胜场（3 组） | 覆盖范围 |
| :--- | ---: | ---: | :--- |
| Plain LibFuzzer | 21.5% | 0/3 | `campaign`（完整） |
| **MutForge** | **28.2%** (+6.7 pp) | **3/3** | `campaign`（完整） |

### `randy408/libspng` v0.7.4（`spng.c`，`SPNG_CRC_ERROR`，30s）

协议描述：[examples/png.spec.json](examples/png.spec.json)。复现：`./benchmarks/libspng/run_bench.sh ./build 30`。

| 引擎 | 耗时 (s) | 停止原因 | 执行次数 | 分支覆盖率 | 行覆盖率 |
| :--- | ---: | :--- | ---: | ---: | ---: |
| Plain LibFuzzer | 31.0 | `time_budget` | 8,472,041 | 656/3,164 (20.7%) | 1,048/4,392 (23.9%) |
| **MutForge** | 31.0 | `time_budget` | 1,724,600 | **913/3,164 (28.9%)** | **1,364/4,392 (31.1%)** |

### `targets/demo_proto` — 崩溃发现（魔数 + 长度 + CRC32 + 有状态 TLV，15s 预算）

LibFuzzer 触发首个崩溃后会提前终止且 ASan 退出前未刷新 `.profraw`，因此不完整侧在对比表中标记为 `N/A (corpus_only)`，避免与跑满预算的 Plain 做不等价对比。

| 引擎 | 耗时 (s) | 停止原因 | 覆盖范围 | 执行次数 | 分支覆盖率 | 行覆盖率 | 唯一崩溃 |
| :--- | ---: | :--- | :--- | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 16.0 | `time_budget` | `campaign` | 11,959,481 | 27/74 (36.5%) | 40/103 (38.8%) | 0 |
| **MutForge** | **0.9** | `crash_found` | `corpus_only` | 77,266 | N/A (`corpus_only`) | N/A (`corpus_only`) | **1** |

### `obgm/libcoap` v4.3.5（`coap_pdu.c`，UDP，无校验和，20s）

协议描述：[examples/coap.spec.json](examples/coap.spec.json)。复现：`./benchmarks/libcoap/run_bench.sh ./build 20`。

| 引擎 | 耗时 (s) | 停止原因 | 执行次数 | 分支覆盖率 | 行覆盖率 |
| :--- | ---: | :--- | ---: | ---: | ---: |
| Plain LibFuzzer | 21.0 | `time_budget` | 1,289,831 | 291/742 (39.2%) | 482/1,191 (40.5%) |
| MutForge | 21.1 | `time_budget` | 1,239,868 | 276/742 (37.2%) | 475/1,191 (39.9%) |

对于 CoAP UDP 这类无校验和的薄协议头，字节级 LibFuzzer 本身就容易穿透，两者覆盖率接近；结构感知变异的收益主要体现在含校验和、长度绑定与多块帧头的协议解析器上。

## 示例协议

- [examples/png.spec.json](examples/png.spec.json) — PNG（`IHDR` + 逐块 CRC32 的 `chunk_list` + `IEND`）
- [examples/modbus_rtu.spec.json](examples/modbus_rtu.spec.json) — Modbus RTU（功能码 `switch` + 小端 `crc16_modbus`）
- [examples/uds.spec.json](examples/uds.spec.json) — ISO 14229 UDS（车联网诊断服务 `switch`）
- [examples/icmp.spec.json](examples/icmp.spec.json) — ICMPv4（自覆盖 `inet_csum16` + 类型 `switch`）
- [examples/coap.spec.json](examples/coap.spec.json) — RFC 7252 CoAP UDP（`bitfield` 与 `tkl` 长度绑定）
- [examples/someip.spec.json](examples/someip.spec.json) — AUTOSAR SOME/IP 报文头骨架
- [examples/doip.spec.json](examples/doip.spec.json) — ISO 13400 DoIP 帧
- [examples/dns.spec.json](examples/dns.spec.json) — RFC 1035 DNS **协议头骨架**（12 字节头与 16-bit `bitfield` 标志位；域名与 RR section 保留为不透明 `bytes`）
- [examples/zlib.spec.json](examples/zlib.spec.json) — RFC 1950 zlib **封装骨架**（头部与 `adler32`；deflate 比特流保留为不透明 `bytes`）

## 协议

Apache-2.0。详见 [LICENSE](LICENSE)。
