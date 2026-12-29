#include "cli_common.hpp"

#include <mutforge/crash_prover.hpp>
#include <mutforge/json.hpp>
#include <mutforge/mutator.hpp>
#include <mutforge/sample_infer.hpp>

#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <optional>
#include <vector>

namespace mutforge::cli {

namespace {

void print_mutate_help() {
    std::cout << "Usage: mutforge mutate <samples_dir|capture.pcap|sample.bin> [options] [-- <exec_args with @@>]\n\n"
              << "Infers flat header+payload+checksum framing (magic, length_of, trailing checksum) from\n"
              << "samples or .pcap/.pcapng captures (or uses --spec), then writes mutated frames or executes\n"
              << "a target binary under sanitizer/signal checks.\n\n"
              << "Options:\n"
              << "  --spec <name|spec.json>   Use an explicit/built-in FrameSpec instead of auto-infer\n"
              << "  --save-spec <out.json>    Save the auto-inferred FrameSpec JSON\n"
              << "  --port <N>                Filter .pcap/.pcapng packets by TCP/UDP port\n"
              << "  --proto <udp|tcp>         Filter .pcap/.pcapng packets by transport protocol\n"
              << "  -n, --count <N>           Number of mutated outputs to produce (default: 100)\n"
              << "  --seed <S>                Deterministic PRNG seed (default: 1)\n"
              << "  -o, --out <dir>           Write mutated outputs to directory\n"
              << "  --exec <bin>              Execute target binary on each mutated output\n"
              << "  --stdin                   Feed mutated bytes on target stdin (with --exec)\n"
              << "  --stop-on-crash           Stop immediately when --exec hits a sanitizer/signal crash\n"
              << "  --crash-out <dir>         Directory to save crashing inputs (default: ./mutforge_crashes)\n"
              << "  --strict                  Disable malformed length/checksum/raw error injection (0/0/0)\n"
              << "  --bad-length-pct <N>      Bad length/count injection percent (default: 3)\n"
              << "  --bad-checksum-pct <N>    Bad checksum injection percent (default: 3)\n"
              << "  --raw-fallback-pct <N>    Raw fallback percent (default: 5)\n"
              << "  --json                    Force machine-readable JSON summary\n"
              << "  -h, --help                Show this help\n";
}

} // namespace

int cmd_mutate(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_mutate_help();
        return 0;
    }

    std::string input_path;
    std::string spec_arg;
    std::string save_spec;
    std::string out_dir;
    std::string exec_bin;
    std::string crash_dir = "mutforge_crashes";
    std::string proto_filter;
    std::vector<std::string> exec_args;
    uint16_t port_filter = 0;
    size_t count = 100;
    uint64_t seed = 1;
    bool use_stdin = false;
    bool stop_on_crash = false;
    bool force_json = false;
    bool strict_mode = false;
    uint32_t bad_len_pct = 3;
    uint32_t bad_csum_pct = 3;
    uint32_t raw_fb_pct = 5;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--") {
            for (size_t j = i + 1; j < args.size(); ++j) {
                exec_args.push_back(args[j]);
            }
            break;
        }
        if (args[i] == "--spec") {
            spec_arg = require_value(args, i, "--spec");
        } else if (args[i] == "--save-spec") {
            save_spec = require_value(args, i, "--save-spec");
        } else if (args[i] == "--port") {
            port_filter = static_cast<uint16_t>(parse_int_strict(require_value(args, i, "--port"), "--port", 1, 65535));
        } else if (args[i] == "--proto") {
            proto_filter = to_lower_copy(require_value(args, i, "--proto"));
            if (proto_filter != "udp" && proto_filter != "tcp") {
                throw CliUsageError("--proto must be 'udp' or 'tcp'");
            }
        } else if (args[i] == "-n" || args[i] == "--count") {
            count = static_cast<size_t>(parse_int_strict(require_value(args, i, args[i]), args[i], 1, kMaxSeedCount));
        } else if (args[i] == "--seed") {
            seed = static_cast<uint64_t>(parse_int_strict(require_value(args, i, "--seed"), "--seed", 1, 2000000000));
        } else if (args[i] == "-o" || args[i] == "--out") {
            out_dir = require_value(args, i, args[i]);
        } else if (args[i] == "--exec") {
            exec_bin = require_value(args, i, "--exec");
        } else if (args[i] == "--stdin") {
            use_stdin = true;
        } else if (args[i] == "--stop-on-crash") {
            stop_on_crash = true;
        } else if (args[i] == "--crash-out") {
            crash_dir = require_value(args, i, "--crash-out");
        } else if (args[i] == "--strict") {
            strict_mode = true;
        } else if (args[i] == "--bad-length-pct") {
            bad_len_pct = static_cast<uint32_t>(
                parse_int_strict(require_value(args, i, "--bad-length-pct"), "--bad-length-pct", 0, 100));
        } else if (args[i] == "--bad-checksum-pct") {
            bad_csum_pct = static_cast<uint32_t>(
                parse_int_strict(require_value(args, i, "--bad-checksum-pct"), "--bad-checksum-pct", 0, 100));
        } else if (args[i] == "--raw-fallback-pct") {
            raw_fb_pct = static_cast<uint32_t>(
                parse_int_strict(require_value(args, i, "--raw-fallback-pct"), "--raw-fallback-pct", 0, 100));
        } else if (args[i] == "--json") {
            force_json = true;
        } else if (!args[i].empty() && args[i][0] == '-') {
            throw CliUsageError("unknown option for mutate: " + args[i]);
        } else if (input_path.empty()) {
            input_path = args[i];
        } else {
            throw CliUsageError("unexpected positional argument for mutate: " + args[i]);
        }
    }

    if (input_path.empty()) {
        throw CliUsageError("mutate requires <samples_dir|capture.pcap|sample.bin> (see `mutforge mutate --help`)");
    }

    auto samples = load_samples_from_path(input_path, port_filter, proto_filter, 256);
    if (samples.empty()) {
        throw std::runtime_error("no non-empty samples loaded from: " + input_path);
    }

    std::optional<FrameSpec> spec;
    double infer_pass_rate = 0.0;
    std::vector<std::string> infer_notes;
    bool inferred = false;
    if (!spec_arg.empty()) {
        spec = FrameSpec::load_file(resolve_spec_path(spec_arg));
    } else {
        InferOptions iopts;
        iopts.spec_name = fs::path(input_path).stem().string();
        if (iopts.spec_name.empty()) {
            iopts.spec_name = "inferred_frame";
        }
        auto inf = infer_frame_spec(samples, iopts);
        spec = std::move(inf.spec);
        infer_pass_rate = inf.pass_rate;
        infer_notes = std::move(inf.notes);
        inferred = true;
        if (!save_spec.empty()) {
            write_text_file(save_spec, inf.spec_json.dump(2) + "\n");
        }
    }

    MutatorConfig mcfg;
    if (strict_mode) {
        mcfg.bad_length_percent = 0;
        mcfg.bad_checksum_percent = 0;
        mcfg.raw_fallback_percent = 0;
    } else {
        mcfg.bad_length_percent = bad_len_pct;
        mcfg.bad_checksum_percent = bad_csum_pct;
        mcfg.raw_fallback_percent = raw_fb_pct;
    }
    StructureMutator mut(*spec, mcfg);

    if (!out_dir.empty()) {
        fs::create_directories(out_dir);
    }

    size_t produced = 0;
    size_t crashes = 0;
    std::string first_crash;
    const size_t max_buf = std::max<size_t>(spec->max_frame_size, 4096);
    std::vector<uint8_t> work(max_buf);

    for (size_t i = 0; i < count; ++i) {
        const auto& base = samples[i % samples.size()];
        const size_t copy_len = std::min(base.size(), max_buf);
        if (copy_len > 0) {
            std::memcpy(work.data(), base.data(), copy_len);
        }
        const size_t mlen = mut.mutate(work.data(), copy_len, max_buf, static_cast<uint32_t>(seed + i * 2654435761ULL));
        std::vector<uint8_t> out_bytes(work.begin(), work.begin() + static_cast<std::ptrdiff_t>(mlen));
        ++produced;

        if (!out_dir.empty()) {
            char fname[48];
            std::snprintf(fname, sizeof(fname), "mut_%05zu.bin", i);
            write_bytes_file(fs::path(out_dir) / fname, out_bytes);
        }
        if (!exec_bin.empty()) {
            const std::string tmpl = (fs::temp_directory_path() / "mutforge_mut_XXXXXX").string();
            std::vector<char> tbuf(tmpl.begin(), tmpl.end());
            tbuf.push_back('\0');
            const int tmp_fd = ::mkstemp(tbuf.data());
            if (tmp_fd < 0) {
                throw std::runtime_error("mkstemp failed for mutate --exec");
            }
            ::close(tmp_fd);
            const fs::path tmp_in(tbuf.data());
            write_bytes_file(tmp_in, out_bytes);
            TargetInvocation target;
            target.binary_path = exec_bin;
            target.argv_template = exec_args;
            target.use_stdin = use_stdin;
            const CrashReport cr = prove_crash(target, tmp_in.string(), 5);
            if (cr.crashed) {
                ++crashes;
                fs::create_directories(crash_dir);
                char cname[64];
                std::snprintf(cname, sizeof(cname), "crash_%05zu_%s.bin", i,
                              cr.stack_hash.empty() ? "signal" : cr.stack_hash.c_str());
                const fs::path saved = fs::path(crash_dir) / cname;
                write_bytes_file(saved, out_bytes);
                if (first_crash.empty()) {
                    first_crash = saved.string();
                }
                std::error_code ec;
                fs::remove(tmp_in, ec);
                if (stop_on_crash) {
                    break;
                }
            } else {
                std::error_code ec;
                fs::remove(tmp_in, ec);
            }
        }
    }

    constexpr const char* kTopo = "flat_header_payload_checksum";
    constexpr const char* kLimit =
        "statistical inference detects fixed magic, length_of, and trailing checksum; complex PDU switches require an "
        "explicit FrameSpec";

    Json rep = Json::object();
    rep["input"] = input_path;
    rep["samples_loaded"] = static_cast<uint64_t>(samples.size());
    rep["spec_name"] = spec->name;
    rep["inferred"] = inferred;
    if (inferred) {
        rep["infer_pass_rate"] = infer_pass_rate;
        rep["inferred_topology"] = kTopo;
        rep["infer_limitation"] = kLimit;
        Json narr = Json::array();
        for (const auto& n : infer_notes) {
            narr.as_array().push_back(n);
        }
        rep["infer_notes"] = std::move(narr);
    }
    if (!save_spec.empty()) {
        rep["saved_spec"] = save_spec;
    }
    rep["produced"] = static_cast<uint64_t>(produced);
    if (!out_dir.empty()) {
        rep["out_dir"] = out_dir;
    }
    if (!exec_bin.empty()) {
        rep["crashes"] = static_cast<uint64_t>(crashes);
        rep["first_crash"] = first_crash;
    }

    if (!force_json && is_stdout_tty()) {
        std::cout << "[mutforge mutate] spec=" << spec->name
                  << (inferred ? " (auto-inferred flat header+payload+checksum)" : "")
                  << " | samples=" << samples.size() << " | produced=" << produced;
        if (inferred) {
            std::cout << " | fit=" << static_cast<int>(infer_pass_rate * 100.0) << "%";
        }
        if (!exec_bin.empty()) {
            std::cout << " | crashes=" << crashes;
        }
        std::cout << "\n";
        if (inferred) {
            std::cout << "  note: " << kLimit << "\n";
        }
        for (const auto& n : infer_notes) {
            std::cout << "  - " << n << "\n";
        }
        if (!first_crash.empty()) {
            std::cout << "  first_crash: " << first_crash << "\n";
        }
    } else {
        std::cout << rep.dump(2) << "\n";
    }
    return 0;
}

} // namespace mutforge::cli
