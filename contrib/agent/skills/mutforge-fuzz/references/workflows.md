# MutForge Detailed Workflows

## Discovering Built-In Specs
```sh
mutforge spec list
mutforge spec check-all
```

Built-in categories (13 specs):
- `ai_infra`: `safetensors`
- `automotive`: `someip`, `someip_sd`, `doip`, `uds`
- `network`: `modbus_rtu`, `modbus_tcp`, `mqtt`, `dns`, `coap`, `icmp`
- `files`: `png`, `zlib`

## Inferring & Refining a Spec from Traffic
```sh
mutforge spec infer capture.pcapng --port 502 -o proto.spec.json --out-seeds ./seeds
mutforge validate proto.spec.json --sample-dir ./seeds
mutforge inspect proto.spec.json ./seeds/cap_00000.bin
```

## AFL++ Mode (No Target Recompilation Required)
```sh
AFL_CUSTOM_MUTATOR_ONLY=1 mutforge fuzz ./afl_target --engine aflpp --spec modbus_rtu --time 60 --out ./afl_run --json
```

## Environment Controls
- `MUTFORGE_SCHEDULER=adaptive|fixed` (default `adaptive` in `fuzzer_rt` / AFL++ plugin)
- `MUTFORGE_OVERLAY=/path/to/overlay.json` (dynamic dict/enum/weight boost from `frontier`)
- `MUTFORGE_STATS_OUT=/path/to/stats.json` (dump OH-CRA + arm telemetry on exit; set `MUTFORGE_STATS_PER_PID=1` for `-jobs=N`)
- `MUTFORGE_BAD_LENGTH_PCT=3`, `MUTFORGE_BAD_CHECKSUM_PCT=3`, `MUTFORGE_RAW_FALLBACK_PCT=5`
- `MUTFORGE_AFL_POST_PROCESS=1` (opt-in full-frame repair in AFL++ `post_process`)

## WSL2 ASan Note
Wrap standalone ASan-instrumented binaries with `setarch x86_64 -R` if kernel high-entropy ASLR conflicts with shadow memory.
