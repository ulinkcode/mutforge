# MutForge

[![CI](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml/badge.svg)](https://github.com/ulinkcode/mutforge/actions/workflows/ci.yml)

[English](README.md) | 简体中文

面向 LibFuzzer 的 C++20 结构感知变异器、覆盖率卡点分支分析器与崩溃验真工具（附带 AFL++ C ABI 共享库原型与 stdio MCP 封装）。

## 简介

MutForge 通过声明式 JSON（[FrameSpec 参考文档](docs/framespec.md)）描述二进制协议帧结构（`const_bytes`、`uint`、`bitfield`、`bytes`、`length_of`、`checksum`、`tlv_list`、`chunk_list`、`switch`），在 C++20 变异热路径中自动维护长度、位域与校验和（`crc32_ieee`、`crc16_modbus`、`adler32`、`sum16`、`inet_csum16`、`xor8`）。

## 10 分钟快速路径：libmodbus

只需 Docker，固定 Ubuntu、Clang/LLVM 与 `libmodbus v3.1.11` 提交，构建带 ASan、coverage 和 MutForge runtime 的靶标并完成一次 60 秒对比：

```bash
docker build -f benchmarks/libmodbus/Dockerfile -t mutforge-libmodbus .
docker run --rm mutforge-libmodbus quickstart
```

正式证据使用 3 组相同随机种子、每组 5 分钟的配对实验：双方三轮覆盖均完整，MutForge 中位分支覆盖从 Plain 的 22.55% 提升到 28.19%（+5.64 个百分点），并以 3/3 胜出；完整原始结果和复算命令见 [`benchmarks/evidence/libmodbus-v3.1.11/`](benchmarks/evidence/libmodbus-v3.1.11/README.md)。

v0.4 包含热路径优化：在 release 微基准、每档 100 万次、5 轮交替运行的中位数下，`modbus_rtu` / `png` / `demo_proto` 的 ns/op 下降约 50.1% / 53.2% / 54.6%（2.01×–2.20×），完整 100 万步 mutation 轨迹哈希一致；峰值 RSS 中位数 4,408 → 4,448 KiB（+0.9%，低于 1.25× 门限），原始五轮与环境信息见 [`benchmarks/evidence/mutator-v0.4/`](benchmarks/evidence/mutator-v0.4/README.md)。

v0.4 的 libmodbus 三轮结果同样覆盖完整：MutForge 中位分支覆盖 28.19%，Plain 21.51%（+6.68 个百分点，3/3 胜出）；MutForge 中位吞吐为 70,659 exec/s，较 v0.3 的 59,332 提升约 19%，但未达到 120,000 exec/s 门槛，因此未进入 60 分钟长跑。完整负面结果见 [`benchmarks/evidence/libmodbus-v3.1.11-v0.4/`](benchmarks/evidence/libmodbus-v3.1.11-v0.4/README.md)。

包含组件：
- `mutforge_fuzzer_rt` — 静态库，导出 `LLVMFuzzerCustomMutator` 与 `LLVMFuzzerCustomCrossOver`（`MUTFORGE_SPEC` 加载失败时进程启动即 fail-closed 退出，并写入供 `fuzz --spec` / `bench` 校验的运行时握手标记）
- `libmutforge_afl.so` — AFL++ 自定义变异 C ABI 原型（`afl_custom_init` / `afl_custom_fuzz` / `afl_custom_post_process` / `afl_custom_deinit`；当前通过 `tests/test_afl_bridge.cpp` 做 `dlopen` ABI 单测，CI 未运行端到端 `afl-fuzz`）
- `mutforge` CLI — `extract`（Clang AST 摘要 IR）、`draft`（按 C/C++ 结构体生成 FrameSpec 草稿并提示对齐填充/位域/指针风险）、`validate`（严格 schema + 最小帧长 + 自回环 + `--sample` 约束/长度/校验和逐字节验真）、`seed`（逐帧严格校验后再落盘）、`fuzz`（fail-closed、运行时握手校验、独立时间戳目录）、`frontier`（`llvm-cov`）、`prove`（仅认可 ASan/UBSan 或致命信号崩溃，无栈信号崩溃不强行合并去重、`-minimize_crash=1`、导出 C 复现 harness）、`verify-patch`、`bench`（同初始语料、同时间预算、强制要求覆盖率采集成功）
- `mcp/mutforge_mcp.py` — 仅依赖 Python 标准库的 stdio MCP 服务（封装 7 个 CLI 工具，支持 `notifications/progress` 流式进度与 `notifications/cancelled` 取消）

无第三方 C++/Python 依赖。协议语法与架构见 [docs/framespec.md](docs/framespec.md)、[docs/framespec.schema.json](docs/framespec.schema.json) 和 [docs/architecture.md](docs/architecture.md)。

## 平台支持

| 平台 | 支持状态 | 说明 |
| :--- | :--- | :--- |
| Linux x86_64 | 支持 | Clang 14+ 支持 LibFuzzer / `extract` / `draft`；GCC 11+ 支持核心 CLI 与单测 |
| Windows WSL2 (Linux) | 支持 | 若内核 ASLR 与 ASan 冲突，运行命令前加 `setarch x86_64 -R` |
| 原生 Windows (MSVC/MinGW) | 不支持 | 进程管理与 AFL 桥接依赖 POSIX `fork`、进程组与 `dlopen` |

## 构建

需要 CMake 3.20+、Ninja 与 Clang（用于 LibFuzzer 示例靶标、`extract` 及 `draft`）。核心 CLI、单元测试与 `libmutforge_afl.so` 也支持 GCC 11+（`-DMUTFORGE_BUILD_DEMO_FUZZERS=OFF`）。

```bash
CC=clang CXX=clang++ cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DMUTFORGE_BUILD_DEMO_FUZZERS=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

安装可执行文件、C++ SDK（`mutforge::core`、`mutforge::fuzzer_rt`）、`libmutforge_afl.so`、头文件、MCP 脚本、JSON Schema 与示例协议：

```bash
cmake --install build --prefix /usr/local
```

## 使用

### 编写 FrameSpec

可先从 C/C++ 源码提取 AST 摘要或生成结构体草稿，再补充魔数、长度绑定与校验和（详见 [docs/framespec.md](docs/framespec.md)）：

```bash
# 提取 Clang AST 摘要（仅输出函数/结构体/枚举 IR）
./build/mutforge extract targets/demo_proto/demo_proto.c --symbol demo_proto_parse

# 按 C 结构体生成可编辑 FrameSpec 草稿
./build/mutforge draft targets/demo_proto/demo_proto.c --struct DemoFrameHeader -o my.spec.json

# 生成一份合法样本并执行严格校验（也可替换为真实抓包文件）
./build/mutforge seed targets/demo_proto/demo_proto.spec.json -o /tmp/demo_seeds --count 1
./build/mutforge validate targets/demo_proto/demo_proto.spec.json --sample /tmp/demo_seeds/seed_00000.bin
```

### LibFuzzer

通过 `find_package(mutforge)` 或 `add_subdirectory` 链接 `mutforge::fuzzer_rt`，无需修改 `LLVMFuzzerTestOneInput`：

```cmake
find_package(mutforge REQUIRED)
target_link_libraries(my_fuzzer PRIVATE mutforge::fuzzer_rt)
```

```bash
MUTFORGE_SPEC=examples/png.spec.json ./my_fuzzer corpus/
```

默认变异配置会主动注入少量异常帧以探索解析器的错误处理分支：`MUTFORGE_BAD_LENGTH_PCT=3`（3% 错误长度）、`MUTFORGE_BAD_CHECKSUM_PCT=3`（3% 错误校验和）、`MUTFORGE_RAW_FALLBACK_PCT=5`（5% 原始字节变异回退）。若需严格只生成完全修复后的合法帧，可将上述环境变量设为 `0`。

### AFL++（C ABI 原型）

```bash
AFL_CUSTOM_MUTATOR_LIBRARY=./build/libmutforge_afl.so \
MUTFORGE_SPEC=examples/png.spec.json \
afl-fuzz -i in/ -o out/ -- ./my_target @@
```

### CLI 基本流程（`demo_proto`）

所有子命令均支持 `mutforge <command> --help`。`fuzz` 与 `bench` 默认在 `./mutforge_runs/` 下创建带时间戳的独立运行目录并写入 `run.json` 溯源清单；`--resume` 会核对目标二进制、spec、字典、初始 corpus、fuzzer 参数、jobs/workers、auto-seed、目标 cwd 与变异环境变量，并把每次执行追加到 `runs[]`。未显式设置 `--workers` 时 manifest 记录 `workers: 0, workers_mode: "auto"`；多 job 日志归档在本次运行目录的 `job_logs/` 中，执行次数取所有 job 日志之和。默认情况下单 job 继承调用者 cwd、multi-job 使用 `job_logs/`，`--target-cwd <dir>` 可为预检和正式运行指定同一个目标 cwd。`fuzz` 支持 `--dict`、`--jobs`、`--workers`、`--rss-limit-mb`、`--timeout-per-input` 及可重复的 `--fuzzer-arg` 透传；`bench --json` 输出带配置、双引擎原始指标、覆盖完整性和比较值的机器可读结果。外部工具路径可通过 `MUTFORGE_CLANG`、`MUTFORGE_CLANGXX`、`MUTFORGE_LLVM_PROFDATA`、`MUTFORGE_LLVM_COV` 覆写。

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
# 导出 C 复现 harness 草稿（需与目标解析器实现一起编译链接）
./build/mutforge prove --binary ./build/demo_fuzzer_mutforge --crash "$CRASH" \
  --minimize min_poc.bin --emit-repro repro.c --target-fn demo_proto_parse

# 要求 --before 触发 sanitizer/信号崩溃，且 --after 退出码为 0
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

提供工具：`mutforge_extract_ir`、`mutforge_draft_spec`、`mutforge_validate_spec`、`mutforge_run_fuzz`、`mutforge_stuck_branches`、`mutforge_prove_crash`、`mutforge_verify_patch`。

## 实测数据

环境：Linux x86_64（WSL2），Clang 14（`-fsanitize=fuzzer,address,undefined -fprofile-instr-generate -fcoverage-mapping`）。对比双方均从 **0 个初始种子**（完全空目录）出发，时间预算相同。

### `randy408/libspng` v0.7.4（`spng.c`，`SPNG_CRC_ERROR`，30s）

协议描述：[examples/png.spec.json](examples/png.spec.json)，复现：`./benchmarks/libspng/run_bench.sh ./build 30`。

| 引擎 | 耗时 (s) | 停止原因 | 执行次数 | 分支覆盖率 | 行覆盖率 |
| :--- | ---: | :--- | ---: | ---: | ---: |
| Plain LibFuzzer | 31.0 | `time_budget` | 8,472,041 | 656/3,164 (20.7%) | 1,048/4,392 (23.9%) |
| MutForge | 31.0 | `time_budget` | 1,724,600 | 913/3,164 (28.9%) | 1,364/4,392 (31.1%) |

### `stephane/libmodbus` v3.1.11（`modbus.c`，RTU `check_integrity` + `modbus_reply`，20s）

协议描述：[examples/modbus_rtu.spec.json](examples/modbus_rtu.spec.json)（`switch` 按功能码分发 + `crc16_modbus`），复现：`./benchmarks/libmodbus/run_bench.sh ./build 20`。

| 引擎 | 耗时 (s) | 停止原因 | 执行次数 | 分支覆盖率 | 行覆盖率 |
| :--- | ---: | :--- | ---: | ---: | ---: |
| Plain LibFuzzer | 21.0 | `time_budget` | 8,589,711 | 91/674 (13.5%) | 271/1,545 (17.5%) |
| MutForge | 18.9 | `time_budget` | 1,094,180 | 188/674 (27.9%) | 526/1,545 (34.0%) |

### `targets/demo_proto` — 崩溃发现（魔数 + 长度 + CRC32 + 有状态 TLV，15s 预算）

注：LibFuzzer 触发首个崩溃后会提前终止，且 ASan 退出前未刷新 `.profraw`，因此 MutForge 在 `0.9s` 停止时 `coverage_scope` 为 `corpus_only`（不含崩溃样本本身）。为避免不等价对比，表格中不完整侧标记为 `N/A (corpus_only)`（其仅语料重放覆盖 69/74 分支、95/103 行），Plain 侧跑满 15s 未触发崩溃。

| 引擎 | 耗时 (s) | 停止原因 | 覆盖范围 | 执行次数 | 分支覆盖率 | 行覆盖率 | 唯一崩溃 |
| :--- | ---: | :--- | :--- | ---: | ---: | ---: | ---: |
| Plain LibFuzzer | 16.0 | `time_budget` | `campaign` | 11,959,481 | 27/74 (36.5%) | 40/103 (38.8%) | 0 |
| MutForge | 0.9 | `crash_found` | `corpus_only` | 77,266 | N/A (`corpus_only`) | N/A (`corpus_only`) | 1 |

### `obgm/libcoap` v4.3.5（`coap_pdu.c`，UDP，无校验和，20s）

协议描述：[examples/coap.spec.json](examples/coap.spec.json)，复现：`./benchmarks/libcoap/run_bench.sh ./build 20`。

| 引擎 | 耗时 (s) | 停止原因 | 执行次数 | 分支覆盖率 | 行覆盖率 |
| :--- | ---: | :--- | ---: | ---: | ---: |
| Plain LibFuzzer | 21.0 | `time_budget` | 1,289,831 | 291/742 (39.2%) | 482/1,191 (40.5%) |
| MutForge | 21.1 | `time_budget` | 1,239,868 | 276/742 (37.2%) | 475/1,191 (39.9%) |

对于 CoAP UDP 这类无校验和、仅 2-bit 版本判断的协议头，字节级 LibFuzzer 本身就容易穿透，两者覆盖率接近；结构感知变异的收益主要体现在含校验和、长度绑定与多块帧头的协议解析器上。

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
