# MutForge

[![CI](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml/badge.svg)](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml)

[English](README.md) | 简体中文

零第三方依赖的 C++20 声明式结构感知变异器（接入 LibFuzzer / AFL++），附带 Sanitizer 崩溃验真与最小化工具。

只需编写（或推断）一份 JSON [FrameSpec](docs/framespec.md)，MutForge 就能在 LibFuzzer / AFL++ 热路径中以数百万 ops/s 维护长度、计数、位域与校验和（`crc32_ieee`、`crc16_modbus`、`adler32`、`sum16`、`inet_csum16`、`xor8`），通过 ASan/UBSan/MSan/TSan/LSan 导出本地路径脱敏的证据包，并对补丁做回归语料验证。

![demo_proto 原生 PTY 终端输出](docs/assets/demo.svg)

## 适用边界与选型对比

| 工具 | 最适合的场景 | 取舍 |
| :--- | :--- | :--- |
| **MutForge** | 含校验和、嵌套长度/计数链、位域或 `switch` PDU 的二进制协议（不想手写 C++ 自定义变异器） | 需要 FrameSpec；无校验和薄协议头会引入单次变异开销 |
| **AFL++ CMPLOG / RedQueen** | 无校验和的薄协议头、魔数比较、字符串解析器 | 无需写协议描述，但无法稳定穿透 CRC 或跨字段长度链 |
| **`libprotobuf-mutator`** | 已使用 Protobuf 或愿意编写 C++ AST 转换胶水的项目 | 构建与依赖更重，仍需维护 wire 序列化代码 |
| **Radamsa** | 零配置的黑盒 CLI / 文件变异 | 字节级启发式会直接破坏校验和与长度约束 |

## 构建与安装

**依赖**：CMake 3.20+、Ninja、Clang 14+（或 GCC 11+ 并加 `-DMUTFORGE_BUILD_DEMO_FUZZERS=OFF`）。Ubuntu/Debian 上请同时安装 `llvm` 以获取 `llvm-cov` 与 `llvm-profdata`（`sudo apt-get install -y clang llvm ninja-build cmake`）。

```bash
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DMUTFORGE_BUILD_DEMO_FUZZERS=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

安装 CLI、C++20 SDK（`mutforge::engine`、`mutforge::core`、`mutforge::fuzzer_rt`）、`libmutforge_afl.so`、头文件与内置 `specs/`：

```bash
cmake --install build --prefix /usr/local
```

**预编译安装脚本**（Linux x86_64/arm64、macOS arm64；SHA-256 强制 fail-closed 校验，默认安装至 `~/.local`）：

```bash
curl -fsSL https://raw.githubusercontent.com/ulinkcode/mutforge/main/scripts/install.sh | sh
```

**Docker 快速体验**（已固定 `ubuntu:22.04` digest，直接对未修改的 `stephane/libmodbus v3.1.11` 跑 A/B 对比）：

```bash
docker build -f benchmarks/libmodbus/Dockerfile -t mutforge-libmodbus .
docker run --rm mutforge-libmodbus
```

> **平台说明**：支持 Linux x86_64/arm64 与 WSL2（ASan 与 ASLR 冲突时加 `setarch x86_64 -R`）。macOS arm64 上 AppleClang 可编译核心 CLI 与单测，但不含 `-fsanitize=fuzzer`；如需 LibFuzzer 请安装 Homebrew LLVM（`brew install llvm`）并设置 `MUTFORGE_CLANGXX=/opt/homebrew/opt/llvm/bin/clang++`。不支持原生 Windows MSVC/MinGW（依赖 POSIX `fork`/进程组/`dlopen`）。

## 快速上手（`demo_proto`，构建后可直接复制运行）

```bash
# 1. 在 targets/demo_proto 上对比 Plain LibFuzzer 与 MutForge（10s，0 初始种子）
./build/mutforge bench \
  --plain ./build/demo_fuzzer_plain \
  --mutforge ./build/demo_fuzzer_mutforge \
  --spec targets/demo_proto/demo_proto.spec.json \
  --filter demo_proto.c --time 10 --seed 2000 --out ./bench_demo --overwrite

# 2. 崩溃验真、最小化并导出路径脱敏证据包（min_poc.bin / repro.c / advisory.md）
CRASH=$(find ./bench_demo/mutforge/artifacts -type f | head -n 1)
./build/mutforge prove ./build/demo_fuzzer_mutforge "$CRASH" \
  --spec targets/demo_proto/demo_proto.spec.json \
  --target-fn demo_proto_parse --bundle ./bundle --runs 5

# 3. 验证补丁是否干净修复 PoC
./build/mutforge verify ./build/demo_fuzzer_plain ./build/demo_fuzzer_patched ./bundle/min_poc.bin
```

零配置从样本或 `.pcap`/`.pcapng` 推断并变异：

```bash
./build/mutforge spec seed modbus_rtu -o /tmp/seeds --count 5
./build/mutforge mutate /tmp/seeds -n 50 -o /tmp/mut_out --save-spec /tmp/inferred.spec.json
```

注意：`mutate` 只推断扁平 `header+payload+checksum` 结构（不会恢复协议 `switch` PDU），详见 `--json` 输出中的 `inferred_topology` 与 `infer_limitation`。

全部 CLI 子命令均已接受 `--json`（由 `tests/test_cli_contracts.py` 的 22 条扫测验证）。核心 6 个动词：`mutate`、`fuzz`/`run`、`prove`、`verify`/`verify-patch`、`spec`（`list|infer|validate|inspect|repair|seed|scan|check-all`）、`setup`（`build|init|doctor`）。原有子命令保留兼容：`frontier`、`bench`、`init`、`extract`、`draft`、`dict`、`validate`、`inspect`、`seed`、`verify-patch`。

## SDK 集成（LibFuzzer 与 AFL++）

**LibFuzzer**（无需修改 `LLVMFuzzerTestOneInput`）：

```cmake
find_package(mutforge 0.7 REQUIRED)
target_link_libraries(my_fuzzer PRIVATE mutforge::fuzzer_rt)
```

`MUTFORGE_SPEC` 支持文件路径或内置短名（依次查找 `MUTFORGE_SPECS_DIR`、可执行文件相对路径 `../share/mutforge/specs`、`/usr/local/share/mutforge/specs`、`~/.local/share/mutforge/specs`）：

```bash
MUTFORGE_SPEC=png ./my_fuzzer corpus/
```

如需零环境变量集成（如 OSS-Fuzz），可调用 `mutforge::register_embedded_spec(spec_json)`（实现位于 `mutforge::engine`，链接 `mutforge::core` 或 `mutforge::fuzzer_rt` 均可使用）。

**AFL++**（直接加载 `libmutforge_afl.so`）：

```bash
AFL_CUSTOM_MUTATOR_LIBRARY=/usr/local/lib/libmutforge_afl.so \
MUTFORGE_SPEC=mqtt afl-fuzz -i in/ -o out/ -- ./my_target @@
```

`afl_custom_post_process()` 默认直通以保留 `SpanTape` 性能与主动注入的错校验和；如需开启修复请设 `MUTFORGE_AFL_POST_PROCESS=1`。常用环境变量：`MUTFORGE_BAD_LENGTH_PCT=3`、`MUTFORGE_BAD_CHECKSUM_PCT=3`、`MUTFORGE_RAW_FALLBACK_PCT=5`、`MUTFORGE_DICT`、`MUTFORGE_SCHEDULER=adaptive|fixed`、`MUTFORGE_INPLACE=1|0`、`MUTFORGE_OVERLAY`、`MUTFORGE_STATS_OUT`。

## 内置协议库（13 份，全部通过 `mutforge spec check-all`）

| 领域 | 协议规范（`specs/<领域>/<名称>.spec.json`） |
| :--- | :--- |
| `ai_infra` | `safetensors`（`json_block` 头部通过 Python `json.loads` 与 `data_offsets` 越界检查） |
| `automotive` | `doip`、`someip`、`someip_sd`（单帧 AUTOSAR `entries_len`/`options_len`）、`uds` |
| `files` | `png`、`zlib`（`transform: "zlib"` stored blocks，通过 Python `zlib.decompress` 校验） |
| `network` | `coap`、`dns`、`icmp`、`modbus_rtu`、`modbus_tcp`、`mqtt` |

详见 [docs/framespec.md](docs/framespec.md)、[docs/framespec.schema.json](docs/framespec.schema.json) 与 [docs/architecture.md](docs/architecture.md)。

## 实战发现

- **`COVESA/vsomeip` v3.8.1**（`ac38f68`）— `deserializer::look_ahead()` 全部 3 个重载存在 1B 堆越界读与 `size_t` 溢出；修复已提交 [PR #1084](https://github.com/COVESA/vsomeip/pull/1084)（关联 `#1083`）。**仓内独立复现器**：[`benchmarks/real_crashes/vsomeip/`](benchmarks/real_crashes/vsomeip/)（**0.12s / 2,347 次执行**命中 `crash_found`）。
- **`nanomq/NanoNNG`**（`87c4034`）— 3 处属性校验器对空 MQTT v5 `RESPONSE_TOPIC` 向 `memchr()` 传入 `NULL`（4.05s 命中）；修复已于 `2026-12-28` **合入** [PR #1748](https://github.com/nanomq/NanoNNG/pull/1748)。
- 另有发现正处于协调披露流程中。

## 实测基准（全部在 v0.7.0 实跑刷新）

环境：Linux x86_64（WSL2），Clang 14 Release（`mutforge::engine` 启用 `-O3`）。多轮原始数据不提交进代码仓。

### `mutator_microbench` — v0.7.0（200k 次迭代，`raw_fallback_percent=5`）

| 协议 | Base 全树 | 仅 `SpanTape` | 生产态 (`adaptive=true`) | 三臂占比 (in / st / raw) | 抽样合法率 (200) |
| :--- | ---: | ---: | ---: | :--- | ---: |
| `modbus_rtu` | 182.64 ns/op (76.0%) | **144.11 ns/op** (81.0%) | 179.89 ns/op (5.56M ops/s) | 47.9% / 47.9% / 5.0% | 75.5% |
| `png` | 310.90 ns/op (44.0%) | **206.30 ns/op** (53.5%) | 287.17 ns/op (3.48M ops/s) | 48.2% / 48.2% / 5.1% | 46.5% |
| `demo_proto` | 264.50 ns/op (42.5%) | **181.75 ns/op** (51.0%) | 239.23 ns/op (4.18M ops/s) | 48.0% / 48.0% / 5.0% | 41.5% |
| `dns` | 644.86 ns/op (15.0%) | **452.92 ns/op** (24.5%) | 528.95 ns/op (1.89M ops/s) | 48.1% / 48.1% / 5.1% | 21.5% |
| `mqtt` | 625.87 ns/op (28.0%) | **397.23 ns/op** (25.0%) | 494.58 ns/op (2.02M ops/s) | 48.6% / 48.6% / 5.1% | 29.5% |

生产态 `adaptive=true` 现已在零收益平台期将 Arm 2（`RawHavoc`）严格限制在 `raw_fallback_percent`（`5.0%–5.1%`）。开启 OH-CRA + D-UCB 相比仅 `SpanTape` 会带来约 17–39% 的调度开销，但 5 个协议全部仍快于全树重建（抽样合法率包含默认连续注入的 `3%` 错长度 + `3%` 错校验和 + `5%` 裸翻转）。

### `stephane/libmodbus` v3.1.11 — v0.7.0 公平配对（同 1 个合法种子，无 dict，3×30s，seeds 1000–1002）

| 引擎 | 中位分支覆盖率 | 中位行覆盖率 | 中位 exec/s | 配对分支差 (胜/平/负) | 精确双侧 p 值 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 14.09% | 19.16% | 421,925 | — | — |
| **MutForge v0.7.0** | **28.19%** | **34.69%** | 58,854 (0.14×) | **+14.09 pp** (3/0/0) | `0.2000` |

吞吐结论：**未达标**（`58,854` vs 脚本目标 `120,000 exec/s`），但合法 `crc16_modbus` 帧在 30s 内直接将分支覆盖率翻倍（`n=3` 时精确双侧最小可达 `p=0.10`）。复现命令：

```bash
setarch x86_64 -R python3 benchmarks/libmodbus/run_evidence.py \
  ./build ./out_modbus --duration 30 --runs 3 --seed-base 1000 --initial-seeds 1 --overwrite --allow-performance-miss
```

### `c-ares` v1.34.9 — v0.7.0 公平配对（同 1 个合法种子 + 同 64-token 字典，5×30s，seeds 2000–2004）

| 引擎 | 中位分支覆盖率 | 中位行覆盖率 | 中位 exec/s | 配对分支差 (胜/平/负) | 精确双侧 p 值 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Plain LibFuzzer** | **55.51%** | 59.75% | **75,600** | — | — |
| MutForge v0.7.0 | 55.11% | **59.77%** | 36,797 (0.49×) | -0.45 pp (0/0/5) | `0.0476` |

`c-ares` DNS 无校验和；在相同合法种子 + 64-token 字典下，Plain LibFuzzer 吞吐快 **2.05×** 且中位分支高 **+0.41 pp**（`p = 0.0476`，行覆盖 `-0.02 pp`）。对于无校验和薄头协议，请优先使用 AFL++ CMPLOG 或带种子+字典的 LibFuzzer。复现命令：

```bash
setarch x86_64 -R python3 benchmarks/c-ares/run_evidence.py \
  ./build ./out_cares --duration 30 --runs 5 --seed-base 2000 --initial-seeds 1 --shared-dict --max-dict-tokens 64 --overwrite
```

### `targets/demo_proto` — v0.7.0 端到端崩溃发现（10s，0 种子，seed 2000）

| 引擎 | 耗时 (s) | 停止原因 | 覆盖范围 | 执行次数 | 分支覆盖率 | 唯一崩溃 |
| :--- | ---: | :--- | :--- | ---: | ---: | ---: |
| Plain LibFuzzer | 11.0 | `time_budget` | `campaign` | 11,149,399 | 27/74 (36.5%) | 0 |
| **MutForge v0.7.0** | **0.3** | `crash_found` | `corpus_only` | 42,686 | N/A (`corpus_only`) | **1** |

`prove --bundle` 将崩溃最小化至 **62 B**（`heap-buffer-overflow`，`stack_hash=301352e0f382176a`），`verify` 在 `demo_fuzzer_patched` 上输出 `[FIXED] before=sanitizer_crash after=clean_exit`。

## 可选集成（`contrib/agent/`，默认不随核心安装）

- **MCP 服务**（纯标准库，4 个高层工具：`mutforge_forge_spec`、`mutforge_run_fuzz`、`mutforge_analyze_frontier`、`mutforge_prove_and_verify`）：设置 `MUTFORGE_BIN=/path/to/mutforge` 运行 `python3 contrib/agent/mcp/mutforge_mcp.py`。
- **Agent Skill**：[contrib/agent/skills/mutforge-fuzz/SKILL.md](contrib/agent/skills/mutforge-fuzz/SKILL.md)。
- **消融脚本**：[benchmarks/run_ablation.py](benchmarks/run_ablation.py)（默认 `--runs 10`，小样本精确双侧置换检验）。

## 贡献与协议

请见 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [SECURITY.md](SECURITY.md)。基于 [Apache-2.0](LICENSE) 开源（版权声明见 [NOTICE](NOTICE)）。
