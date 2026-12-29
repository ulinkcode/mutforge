# MutForge

[![CI](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml/badge.svg)](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml)

[English](README.md) | 简体中文

零依赖 C++20 声明式二进制结构变异器（支持 LibFuzzer 与 AFL++），内置 Sanitizer 崩溃验真与最小化工具。

只需编写（或推断）一份 JSON [FrameSpec](docs/framespec.md)，MutForge 即可在模糊测试热路径中自动维护长度（含 `scale_mul`/`scale_div`）、计数、位域与校验和（`crc32_ieee`、`crc32c`、`crc16_modbus`、`adler32`、`sum16`、`inet_csum16`、`xor8`、`sha256`），无需手写 C++ 自定义变异器或 Protobuf 胶水代码：

```json
{
  "name": "packet",
  "fields": [
    { "name": "magic",   "type": "const_bytes", "ascii": "MFP1" },
    { "name": "cmd",     "type": "u8", "enum": [1, 2, 3] },
    { "name": "len",     "type": "length_of", "width": 2, "endian": "be", "target": "payload" },
    { "name": "payload", "type": "bytes", "length_field": "len", "min_len": 0, "max_len": 256 },
    { "name": "crc",     "type": "checksum", "algo": "crc32_ieee", "endian": "be", "from": "magic", "to": "payload" }
  ]
}
```

## 实战漏洞战绩

- **`COVESA/vsomeip`（`ac38f68`，[Issue #1083](https://github.com/COVESA/vsomeip/issues/1083) / [PR #1084](https://github.com/COVESA/vsomeip/pull/1084)）**：`deserializer::look_ahead()` 堆缓冲区越界读。可通过 `bash benchmarks/real_crashes/vsomeip/run_repro.sh ./build 10` 一键双对照复现（0 种子）：**MutForge 在 `1,495` 次执行（`0.09s`）命中崩溃**；由于该 30 字节漏洞无校验和门槛，**Plain LibFuzzer 也在 `3,267` 次执行（`<1s`）命中**（MutForge 执行次数少 `2.19×`）。
- **`nanomq/NanoNNG`（[PR #1748](https://github.com/nanomq/NanoNNG/pull/1748)，已合入）**：使用定制 MQTT v5 FrameSpec + MutForge 发现的 MQTT v5 堆越界漏洞。*（注：仓内 `specs/network/mqtt.spec.json` 面向 MQTT v3.1.1，仓库未内置 NanoNNG 独立复现脚手架。）*

![demo_proto 原生 PTY 终端实录](docs/assets/demo.svg)

## 核心基准数据（`v0.8.0`）

测试环境：WSL2 Ubuntu 22.04 x86_64，Clang 14.0.0 Release，`setarch x86_64 -R`。

| 目标库 | 实验设置 | Plain LibFuzzer | MutForge | 差值 |
| :--- | :--- | ---: | ---: | ---: |
| **`stephane/libmodbus v3.1.11`**（`modbus.c`） | **6×30s，1 个共享合法种子**，无词典 | 14.17% 分支（417,794 exec/s） | **28.04% 分支**（72,896 exec/s） | **+13.87 pp**（配对中位 +13.80 pp，`6/6` 胜，精确 `p=0.0390`） |
| `randy408/libspng v0.7.4`（`spng.c`） | 30s，0 种子（单次配对） | 7.2% 分支 / 8.8% 行 | **36.9% 分支 / 45.3% 行** | **+29.7 pp 分支 / +36.5 pp 行** |

完整逐次数据、负对照实验（**`c-ares v1.34.9`**，5×30s 1 种子 + 64 词典：**`-0.61 pp`**，精确 `p=0.1190`，`1W/0T/4L`；**`libcoap v4.3.5`**，20s 0 种子：**`-0.8 pp`**，吞吐 `1.03×`）以及 3 模式 `mutator_microbench` 消融表见 **[docs/benchmarks.md](docs/benchmarks.md)**。

## 选型建议：什么时候该用 MutForge

| 工具 | 最擅长场景 | 取舍与局限 |
| :--- | :--- | :--- |
| **MutForge** | 带校验和、缩放/嵌套长度计数、位域或 `switch` PDU 的二进制协议（无需手写 C++ mutator） | 需要一份 FrameSpec；在无校验和的薄文本/头部解析器上吞吐低于裸字节变异（见 [docs/benchmarks.md](docs/benchmarks.md) 中 `c-ares`） |
| **AFL++ CMPLOG / RedQueen** | 无校验和的魔数比较、薄头部、字符串解析 | 零语法成本，但难以持续维护 CRC 或多层长度链 |
| **`libprotobuf-mutator`** | 已使用 Protobuf 或需要复杂自定义 C++ AST 的项目 | 构建与依赖更重，仍需自行编写 Protobuf 到线格式的转换代码 |
| **Radamsa** | 零配置的黑盒 CLI / 文件模糊测试 | 字节级启发式修改会立刻破坏校验和与长度字段 |

## 快速上手

### 方式 A — 免编译 CLI（预编译发布包）

```bash
curl -fsSL https://raw.githubusercontent.com/ulinkcode/mutforge/main/scripts/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"

mutforge spec seed icmp -o ./icmp_seeds --count 5
mutforge mutate ./icmp_seeds --out ./icmp_mutated -n 20 --save-spec ./inferred.spec.json
```

*（样本推断仅还原扁平 `header + payload + checksum` 结构，不会自动推断 `switch` PDU；复杂标签联合体请编辑生成的 spec 或基于 `specs/` 修改。）*

### 方式 B — 源码构建

依赖：CMake 3.20+、Ninja、Clang 14+（或 GCC 11+，不构建 Demo Fuzzer）。Ubuntu/Debian 需同时安装 `llvm` 以获取 `llvm-cov` 与 `llvm-profdata`（`sudo apt-get install -y clang llvm ninja-build cmake`）。

```bash
# Clang 环境下显式开启 -DMUTFORGE_BUILD_DEMO_FUZZERS=ON 构建 demo_fuzzer_*（默认 OFF 以兼容 AppleClang）
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DMUTFORGE_BUILD_DEMO_FUZZERS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure

# 端到端演示（WSL2 下若 ASLR 与 ASan 冲突请加 `setarch x86_64 -R`）
./build/mutforge bench --plain ./build/demo_fuzzer_plain --mutforge ./build/demo_fuzzer_mutforge \
  --spec targets/demo_proto/demo_proto.spec.json --time 15 --out ./demo_run
./build/mutforge prove ./build/demo_fuzzer_mutforge ./demo_run/mutforge/artifacts/crash-* \
  --spec targets/demo_proto/demo_proto.spec.json --bundle ./demo_evidence
./build/mutforge verify ./build/demo_fuzzer_mutforge ./build/demo_fuzzer_patched ./demo_evidence/min_poc.bin
```

> **macOS 说明：** AppleClang 不自带 `-fsanitize=fuzzer`。默认配置（`-DMUTFORGE_BUILD_DEMO_FUZZERS=OFF`）可直接编译通过；如需构建 LibFuzzer 靶标，请安装 Homebrew LLVM（`brew install llvm`）并指定 `CC`/`CXX`。

### 方式 C — Docker 一键体验（`libmodbus`，15s，1 个共享合法种子）

```bash
docker build -f benchmarks/libmodbus/Dockerfile -t mutforge-libmodbus .
docker run --rm mutforge-libmodbus
```

## 引擎集成

### LibFuzzer（`mutforge::fuzzer_rt`）

```cmake
find_package(mutforge 0.8 REQUIRED)
target_link_libraries(my_fuzzer PRIVATE mutforge::fuzzer_rt)
```

- **环境变量模式**：`MUTFORGE_SPEC=modbus_rtu ./my_fuzzer corpus/`（支持文件路径或内置短名，依次搜索 `MUTFORGE_SPECS_DIR`、`<exe>/../share/mutforge/specs`、`/usr/local/share/mutforge/specs`、`~/.local/share/mutforge/specs`）。
- **零环境变量嵌入模式（如 OSS-Fuzz）**：在 `LLVMFuzzerInitialize` 中调用 `mutforge::register_embedded_spec(spec_json)`（定义在 `mutforge::engine`）。
- **多核统计隔离**：`-jobs=N` 下设置 `MUTFORGE_STATS_OUT=/path/stats.json` 与 `MUTFORGE_STATS_PER_PID=1`。

### AFL++（`mutforge::afl` / `libmutforge_afl.so`）

无需重编译目标。对于带校验和的协议，请加 `AFL_CUSTOM_MUTATOR_ONLY=1`，避免 AFL++ 原生 havoc 砸坏 CRC 与长度字段：

```bash
AFL_CUSTOM_MUTATOR_ONLY=1 \
AFL_CUSTOM_MUTATOR_LIBRARY="$HOME/.local/lib/libmutforge_afl.so" \
MUTFORGE_SPEC=modbus_rtu \
afl-fuzz -i seeds -o out -- ./my_afl_target @@
```

`libmutforge_afl.so` 导出 `afl_custom_splice_optout`，内置 Arm 2 回调以激活 `MUTFORGE_RAW_FALLBACK_PCT`，在 `afl_custom_queue_new_entry` 中通过 FNV-1a 校验归因，并将 `afl_custom_post_process` 设为按需开启（`MUTFORGE_AFL_POST_PROCESS=1`）。

## CLI 命令

核心命令：`mutate`、`fuzz`（别名 `run`）、`prove`、`verify`（别名 `verify-patch`）、`spec`（`list`、`check-all`、`validate`、`inspect`、`repair`、`seed`、`infer`、`scan`、`draft`、`dict`）、`setup`（`build`、`init`、`doctor`）。旧版顶层别名收口在 `mutforge --help` 的 `Compat Aliases` 分区。

## 内置协议规范（13 份）

| 分类 | 规范 | 已知能力边界 |
| :--- | :--- | :--- |
| `network` | `modbus_rtu`、`modbus_tcp`、`mqtt`、`dns`、`coap`、`icmp` | `modbus_rtu` 已通过 `scale_div: 2` 联动 FC16 `quantity` 与 `reg_bytes`。`mqtt` 面向 v3.1.1。`dns` 为单标签查询（暂不支持 `0xC0` 压缩指针）。`coap` 选项链当前为不透明 `bytes`。 |
| `automotive` | `someip`、`someip_sd`、`doip`、`uds` | `someip_sd` 建模单帧 SD 头与长度封装，`entries`/`options` 为原始 `bytes` 切片。 |
| `files` | `png`、`zlib` | `zlib` 生成 RFC 1951 未压缩 stored block（`BTYPE=00`）；种子中的真实 Huffman/LZ77 流保持透传，不会二次封装。`png` 的 `IDAT` 负载未套用 zlib 变换。 |
| `ai_infra` | `safetensors` | 静态生成种子通过 `json.loads` 与 `data_offsets` 越界检查；无约束 `json_block` 变异仍可能破坏跨字段 `data_offsets` 一致性。 |

实验性 `mode: "session"` 仅在 `StructureMutator` 内部做无状态多帧拼接（单帧 API `parse_frame` / `serialize_frame` / `inspect_frame` 会显式拒绝）。

可选的 Agent 集成（零依赖 4 工具 MCP 与 Skill 文档）已迁至 [`contrib/agent/`](contrib/agent/)，默认不随核心 CMake 安装。

## 路线图

- 参数化 CRC 多项式（`width`/`poly`/`init`/`refin`/`refout`/`xorout`）与自定义变换钩子。
- 递归 `$defs` 与 DNS `0xC0` 域名压缩指针。
- CoAP delta 选项链与 MQTT v5 属性建模。
- `pcap_reader` 多段 TCP 流重组。
- 原生 AFL++ `afl_custom_init_trim` / `trim` / `post_trim` 结构化裁剪。

## 文档与许可证

- [FrameSpec 参考](docs/framespec.md) · [基准测试](docs/benchmarks.md) · [架构设计](docs/architecture.md) · [贡献指南](CONTRIBUTING.md) · [安全策略](SECURITY.md) · [更新日志](CHANGELOG.md)
- 基于 [Apache-2.0](LICENSE) 开源（见 [NOTICE](NOTICE)）。
