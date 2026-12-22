# MutForge

[![CI](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml/badge.svg)](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml)

[English](README.md) | 简体中文

零第三方依赖的 C++20 结构感知变异器、覆盖率卡点分支分析器与崩溃验真工具，面向 LibFuzzer 与 AFL++（附带 stdio MCP 服务）。

## 简介

MutForge 通过声明式 JSON（[FrameSpec 参考文档](docs/framespec.md)）描述二进制协议帧或多帧流结构（`const_bytes`、`uint`、`varint`、`bitfield`、`bytes`（支持可选 `charset`）、`cstring`、`length_of`、`count_of`、`checksum`、`tlv_list`、`chunk_list`、`switch`、`repeat`、`struct`、`$defs`/`ref`），在原生 C++20 变异热路径中自动维护长度（定长/变长）、条目计数、位域与校验和（`crc32_ieee`、`crc16_modbus`、`adler32`、`sum16`、`inet_csum16`、`xor8`）。

核心组件：
- `mutforge::fuzzer_rt` — 静态库，导出 `LLVMFuzzerCustomMutator` 与 `LLVMFuzzerCustomCrossOver`（`MUTFORGE_SPEC` 无效时进程启动即 fail-closed 退出，并写入按 PID 隔离的原子 SHA-256 握手标记供 `fuzz --spec` / `bench` 校验）
- `mutforge::core` / `mutforge::engine` — 可复用的 C++20 SDK，涵盖 FrameSpec 解析、线格式编解码、递归结构变异/交叉、字典注入、覆盖率卡点分析（含阻塞类型提示与字面量提取）与 ASan/UBSan/MSan/TSan/LSan/信号崩溃验真
- `libmutforge_afl.so` — AFL++ 自定义变异 C ABI 共享库（导出 `afl_custom_init`、`afl_custom_fuzz`、`afl_custom_havoc_mutation_probability`、`afl_custom_havoc_mutation`、`afl_custom_post_process`、`afl_custom_deinit`），支持原子 SHA-256 握手与快速 `repair()`，并集成于 `mutforge fuzz --engine aflpp`
- `mutforge` CLI — `init`、`extract`、`draft`、`dict`、`validate`、`inspect`、`seed`、`fuzz`、`frontier`、`prove`、`verify-patch`、`bench`
- `mcp/mutforge_mcp.py` — 仅依赖 Python 标准库的 stdio MCP 服务（封装 10 个 CLI 工具，支持 `notifications/progress` 流式进度与无竞态 `notifications/cancelled` 取消）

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

一键初始化双模靶标工程，提取字典，批量校验真实抓包并逐字段解码/修复报文：

```bash
# 初始化包含 spec、双模 LibFuzzer/AFL++ harness 与 CMakeLists 的工程
./build/mutforge init --name my_proto -o /tmp/my_proto_fuzz --source targets/demo_proto/demo_proto.c --struct DemoFrameHeader

# 提取 Clang AST 摘要与 .dict 字典
./build/mutforge extract targets/demo_proto/demo_proto.c --symbol demo_proto_parse
./build/mutforge dict targets/demo_proto/demo_proto.c -o /tmp/my_proto.dict

# 生成样本、按目录批量严格校验（含失败聚类）并解码/修复单帧
./build/mutforge seed targets/demo_proto/demo_proto.spec.json -o /tmp/demo_seeds --count 4
./build/mutforge validate targets/demo_proto/demo_proto.spec.json --sample-dir /tmp/demo_seeds
./build/mutforge inspect targets/demo_proto/demo_proto.spec.json /tmp/demo_seeds/seed_00000.bin
```

### LibFuzzer 集成

通过 `find_package(mutforge)` 链接 `mutforge::fuzzer_rt`，无需修改 `LLVMFuzzerTestOneInput`：

```cmake
find_package(mutforge 0.6 REQUIRED)
target_link_libraries(my_fuzzer PRIVATE mutforge::fuzzer_rt)
```

```bash
MUTFORGE_SPEC=examples/png.spec.json ./my_fuzzer corpus/
```

默认变异配置会主动注入少量异常帧以覆盖解析器错误处理路径：`MUTFORGE_BAD_LENGTH_PCT=3`、`MUTFORGE_BAD_CHECKSUM_PCT=3`、`MUTFORGE_RAW_FALLBACK_PCT=5`。若需严格只生成完全修复的合法帧，可将上述环境变量设为 `0`。可选 `MUTFORGE_DICT=/path/to/proto.dict` 可向 `bytes`/`cstring`/TLV 字段注入字典 token。

### AFL++ 集成

推荐直接通过统一 CLI 启动（自动管理 `AFL_CUSTOM_MUTATOR_LIBRARY`、自动生成初始种子、校验 SHA-256 握手、解析 `fuzzer_stats` 与崩溃去重）：

```bash
AFL_USE_ASAN=1 AFL_USE_UBSAN=1 afl-clang-fast++ -DMUTFORGE_AFL_STANDALONE \
  -std=c++20 targets/demo_proto/fuzz_demo.cpp targets/demo_proto/demo_proto.c -o demo_afl
./build/mutforge fuzz ./demo_afl --engine aflpp \
  --spec targets/demo_proto/demo_proto.spec.json --time 30
```

也可手动加载 `libmutforge_afl.so`：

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

提供工具：`mutforge_extract_ir`、`mutforge_draft_spec`、`mutforge_extract_dict`、`mutforge_validate_spec`、`mutforge_inspect_sample`、`mutforge_repair_sample`、`mutforge_run_fuzz`、`mutforge_stuck_branches`、`mutforge_prove_crash`、`mutforge_verify_patch`。

## 实战发现

- **`COVESA/vsomeip` v3.8.1**（`ac38f68`）— `deserializer::look_ahead()` 全部 3 个重载存在 off-by-one 1B 堆越界读与 `size_t` 溢出（独立 SOME/IP-SD harness 0.10s 命中）；修复已提交 [PR #1084](https://github.com/COVESA/vsomeip/pull/1084)（关联 `#1083`）。
- **`nanomq/NanoNNG`**（`87c4034`）— 3 处属性校验器对空 MQTT v5 `RESPONSE_TOPIC` 向 `memchr()` 传入 `NULL`（4.05s 命中）；修复已提交 [PR #1748](https://github.com/nanomq/NanoNNG/pull/1748)。
- 另有发现正处于协调披露流程中。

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

### `c-ares/c-ares` v1.34.9（`ares_dns_*.c`，无校验和，3 轮 × 60s 配对实验，同种子）

协议描述：[benchmarks/c-ares/cares_dns.spec.json](benchmarks/c-ares/cares_dns.spec.json)。复现：`setarch x86_64 -R python3 benchmarks/c-ares/run_evidence.py ./build /var/tmp/mf_cares_evidence --duration 60 --runs 3 --seed-base 2000 --overwrite`。

| 引擎 | 中位分支覆盖率 | 中位行覆盖率 | 中位 exec/s | 胜场（3 组） | 覆盖范围 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| Plain LibFuzzer | **56.69%** | **61.19%** | 69,340 | 3/3 | `campaign`（完整） |
| MutForge | 55.88% (-0.81 pp) | 60.24% (-0.94 pp) | 35,973 | 0/3 | `campaign`（完整） |

`c-ares` DNS 报文没有校验和或多字节魔数门禁，且 `cares_dns.spec.json` 未建模压缩指针。将标签从逐字符 `repeat` 替换为原生 `bytes` + `charset`（`alnum`/`printable`）后，MutForge 吞吐从 **29,261 提升至 35,973 exec/s（+22.9%，由 Plain 的 0.37× 升至 0.52×）**，中位分支覆盖率从 **55.67% 升至 55.88%**（与 Plain 的差距从最初 -1.05 pp 收窄至 -0.85 pp → **-0.81 pp**）。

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
- [examples/modbus_tcp.spec.json](examples/modbus_tcp.spec.json) — Modbus TCP 多帧 MBAP + PDU 流（`repeat` + `length_of` + `switch`）
- [examples/mqtt.spec.json](examples/mqtt.spec.json) — MQTT v3.1.1 多包会话流（`repeat` + `length_of` `encoding: "mqtt"` + `switch`）
- [examples/dns.spec.json](examples/dns.spec.json) — RFC 1035 DNS（`$defs` + `count_of` + `repeat` 问答记录与 RDATA 长度绑定；暂未建模压缩指针）
- [examples/uds.spec.json](examples/uds.spec.json) — ISO 14229 UDS（车联网诊断服务 `switch`）
- [examples/icmp.spec.json](examples/icmp.spec.json) — ICMPv4（自覆盖 `inet_csum16` + 类型 `switch`）
- [examples/coap.spec.json](examples/coap.spec.json) — RFC 7252 CoAP UDP（`bitfield` 与 `tkl` 长度绑定）
- [examples/someip.spec.json](examples/someip.spec.json) — AUTOSAR SOME/IP 报文头骨架
- [examples/doip.spec.json](examples/doip.spec.json) — ISO 13400 DoIP 帧
- [examples/zlib.spec.json](examples/zlib.spec.json) — RFC 1950 zlib **封装骨架**（头部与 `adler32`；deflate 比特流保留为不透明 `bytes`）

## 协议

Apache-2.0。详见 [LICENSE](LICENSE)。
