#include "cli_common.hpp"

#include <mutforge/frame_spec.hpp>
#include <mutforge/json.hpp>
#include <mutforge/mutator.hpp>
#include <mutforge/sample_infer.hpp>

#include <algorithm>
#include <iostream>
#include <sstream>

namespace mutforge::cli {

namespace {

void print_spec_help() {
    std::cout << "Usage: mutforge spec <subcommand> [args...]\n\n"
              << "Manage, infer, validate, and inspect FrameSpec protocol definitions.\n\n"
              << "Subcommands:\n"
              << "  list                List built-in FrameSpec formats (use short name via --spec <name>)\n"
              << "  infer <input>       Auto-infer FrameSpec from a .pcap/.pcapng, sample dir, or file\n"
              << "  validate <spec>     Strictly validate schema, self-roundtrip, and real samples\n"
              << "  inspect <spec> <s>  Decode a binary sample field-by-field\n"
              << "  repair <spec> <s>   Auto-repair lengths/counts/checksums in a sample\n"
              << "  seed <spec> -o <d>  Generate strictly validated structured seed inputs\n"
              << "  scan <source.c>     Extract Clang AST IR, draft skeleton, or dictionary\n"
              << "  check-all           Validate every built-in FrameSpec in the registry\n";
}

int cmd_spec_list(const std::vector<std::string>& args) {
    bool force_json = false;
    for (const auto& a : args) {
        if (a == "-h" || a == "--help") {
            std::cout << "Usage: mutforge spec list [--json]\n";
            return 0;
        }
        if (a == "--json") {
            force_json = true;
        } else {
            throw CliUsageError("unknown option for spec list: " + a);
        }
    }
    const auto entries = list_builtin_specs();
    if (force_json || !is_stdout_tty()) {
        Json arr = Json::array();
        for (const auto& e : entries) {
            Json o = Json::object();
            o["name"] = e.short_name;
            o["category"] = e.category;
            o["path"] = e.path.string();
            arr.as_array().push_back(std::move(o));
        }
        Json root = Json::object();
        root["count"] = static_cast<uint64_t>(entries.size());
        root["specs"] = std::move(arr);
        std::cout << root.dump(2) << "\n";
        return 0;
    }
    if (entries.empty()) {
        std::cout << "No built-in specs found.\n";
        return 0;
    }
    std::string cur_cat;
    for (const auto& e : entries) {
        if (e.category != cur_cat) {
            cur_cat = e.category;
            std::cout << "\n[" << cur_cat << "]\n";
        }
        std::cout << "  " << e.short_name << "  (" << e.path.filename().string() << ")\n";
    }
    return 0;
}

int cmd_spec_infer(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        std::cout << "Usage: mutforge spec infer <samples_dir|capture.pcap|sample.bin> [options]\n\n"
                  << "Options:\n"
                  << "  -o, --out <spec.json>   Write inferred FrameSpec to file (default: stdout)\n"
                  << "  --name <name>           Spec name identifier\n"
                  << "  --port <N>              Filter .pcap/.pcapng packets by TCP/UDP port\n"
                  << "  --proto <udp|tcp>       Filter .pcap/.pcapng packets by transport protocol\n"
                  << "  --out-seeds <dir>       Export extracted payloads as seed files\n"
                  << "  -h, --help              Show this help\n";
        return 0;
    }
    std::string input_path;
    std::string out_path;
    std::string name;
    std::string proto;
    std::string out_seeds;
    uint16_t port = 0;
    bool json_output = false;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "-o" || args[i] == "--out") {
            out_path = require_value(args, i, args[i]);
        } else if (args[i] == "--name") {
            name = require_value(args, i, "--name");
        } else if (args[i] == "--port") {
            port = static_cast<uint16_t>(parse_int_strict(require_value(args, i, "--port"), "--port", 1, 65535));
        } else if (args[i] == "--proto") {
            proto = to_lower_copy(require_value(args, i, "--proto"));
        } else if (args[i] == "--out-seeds") {
            out_seeds = require_value(args, i, "--out-seeds");
        } else if (args[i] == "--json") {
            json_output = true;
        } else if (!args[i].empty() && args[i][0] == '-') {
            throw CliUsageError("unknown option for spec infer: " + args[i]);
        } else if (input_path.empty()) {
            input_path = args[i];
        } else {
            throw CliUsageError("unexpected extra argument for spec infer: " + args[i]);
        }
    }
    if (input_path.empty()) {
        throw CliUsageError("spec infer requires <samples_dir|capture.pcap|sample.bin>");
    }

    auto samples = load_samples_from_path(input_path, port, proto, 256);
    if (samples.empty()) {
        throw std::runtime_error("no non-empty samples found in: " + input_path);
    }
    if (!out_seeds.empty()) {
        fs::create_directories(out_seeds);
        for (size_t i = 0; i < samples.size(); ++i) {
            char fname[48];
            std::snprintf(fname, sizeof(fname), "cap_%05zu.bin", i);
            write_bytes_file(fs::path(out_seeds) / fname, samples[i]);
        }
    }

    InferOptions opts;
    opts.spec_name = name.empty() ? fs::path(input_path).stem().string() : name;
    if (opts.spec_name.empty()) {
        opts.spec_name = "inferred_frame";
    }
    const auto res = infer_frame_spec(samples, opts);
    const std::string dump = res.spec_json.dump(2) + "\n";
    if (!out_path.empty()) {
        write_text_file(out_path, dump);
        if (json_output) {
            Json j = Json::object();
            j["ok"] = true;
            j["out_path"] = out_path;
            j["sample_count"] = static_cast<uint64_t>(res.sample_count);
            j["pass_rate"] = res.pass_rate;
            Json notes_arr = Json::array();
            for (const auto& n : res.notes) {
                notes_arr.as_array().push_back(n);
            }
            j["notes"] = std::move(notes_arr);
            std::cout << j.dump(2) << "\n";
        } else {
            std::cerr << "[mutforge spec infer] wrote " << out_path << " (samples=" << res.sample_count
                      << ", fit=" << static_cast<int>(res.pass_rate * 100.0) << "%)\n";
            for (const auto& n : res.notes) {
                std::cerr << "  - " << n << "\n";
            }
        }
    } else {
        std::cout << dump;
    }
    return 0;
}

int cmd_spec_repair(const std::vector<std::string>& args) {
    if (has_help_flag(args) || args.size() < 2) {
        if (has_help_flag(args)) {
            std::cout << "Usage: mutforge spec repair <spec> <sample.bin> -o <out.bin> [--json]\n";
            return 0;
        }
        throw CliUsageError("spec repair requires <spec> <sample.bin> -o <out.bin>");
    }
    std::string spec_arg = args[0];
    std::string sample_path = args[1];
    std::string out_path;
    bool json_output = false;
    for (size_t i = 2; i < args.size(); ++i) {
        if (args[i] == "-o" || args[i] == "--out") {
            out_path = require_value(args, i, args[i]);
        } else if (args[i] == "--json") {
            json_output = true;
        } else {
            throw CliUsageError("unknown option for spec repair: " + args[i]);
        }
    }
    if (out_path.empty()) {
        throw CliUsageError("spec repair requires -o <out.bin>");
    }
    std::vector<std::string> fwd = {resolve_spec_path(spec_arg), sample_path, "--repair", out_path};
    if (json_output) {
        fwd.push_back("--json");
    }
    return cmd_inspect(fwd);
}

int cmd_spec_scan(const std::vector<std::string>& args) {
    if (has_help_flag(args) || args.empty()) {
        if (has_help_flag(args)) {
            std::cout << "Usage:\n"
                      << "  mutforge spec scan <source.c> --struct <Name> -o <spec.json>  (draft skeleton)\n"
                      << "  mutforge spec scan <source.c> --dict -o <proto.dict>          (extract dict)\n"
                      << "  mutforge spec scan <source.c> [--symbol <fn>]                 (extract Clang AST IR)\n";
            return 0;
        }
        throw CliUsageError("spec scan requires <source.c>");
    }
    bool want_dict = false;
    bool want_draft = false;
    std::vector<std::string> fwd;
    for (const auto& a : args) {
        if (a == "--dict") {
            want_dict = true;
            continue;
        }
        if (a == "--struct" || a == "--endian" || a == "--no-payload") {
            want_draft = true;
        }
        fwd.push_back(a);
    }
    if (want_dict) {
        return cmd_dict(fwd);
    }
    if (want_draft) {
        return cmd_draft(fwd);
    }
    return cmd_extract(fwd);
}

int cmd_spec_check_all(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        std::cout << "Usage: mutforge spec check-all [--json]\n";
        return 0;
    }
    for (const auto& a : args) {
        if (a != "--json") {
            throw CliUsageError("unknown option for spec check-all: " + a);
        }
    }
    const auto entries = list_builtin_specs();
    if (entries.empty()) {
        std::cerr << "mutforge spec check-all: no built-in specs found\n";
        return 1;
    }
    size_t passed = 0;
    size_t failed = 0;
    Json results = Json::array();
    for (const auto& e : entries) {
        Json item = Json::object();
        item["name"] = e.short_name;
        item["category"] = e.category;
        item["path"] = e.path.string();
        try {
            auto spec = FrameSpec::load_file(e.path.string());
            StructureMutator mut(spec);
            bool ok = true;
            std::string err;
            for (uint64_t s = 1; s <= 16; ++s) {
                auto bytes = mut.generate_bytes(s, spec.max_frame_size);
                std::string reason;
                if (!validate_sample_strict(spec, bytes, &reason)) {
                    ok = false;
                    err = reason;
                    break;
                }
            }
            item["ok"] = ok;
            if (!ok) {
                item["error"] = err;
                ++failed;
            } else {
                ++passed;
            }
        } catch (const std::exception& ex) {
            item["ok"] = false;
            item["error"] = ex.what();
            ++failed;
        }
        results.as_array().push_back(std::move(item));
    }
    Json root = Json::object();
    root["ok"] = (failed == 0);
    root["total"] = static_cast<uint64_t>(entries.size());
    root["passed"] = static_cast<uint64_t>(passed);
    root["failed"] = static_cast<uint64_t>(failed);
    root["specs"] = std::move(results);
    std::cout << root.dump(2) << "\n";
    return failed == 0 ? 0 : 1;
}

} // namespace

int cmd_spec(const std::vector<std::string>& args) {
    if (args.empty() || has_help_flag({args[0]})) {
        print_spec_help();
        return args.empty() ? 2 : 0;
    }
    const std::string sub = args[0];
    std::vector<std::string> rest(args.begin() + 1, args.end());
    if (sub == "list") {
        return cmd_spec_list(rest);
    }
    if (sub == "infer") {
        return cmd_spec_infer(rest);
    }
    if (sub == "validate") {
        return cmd_validate(rest);
    }
    if (sub == "inspect") {
        return cmd_inspect(rest);
    }
    if (sub == "repair") {
        return cmd_spec_repair(rest);
    }
    if (sub == "seed") {
        return cmd_seed(rest);
    }
    if (sub == "scan") {
        return cmd_spec_scan(rest);
    }
    if (sub == "check-all") {
        return cmd_spec_check_all(rest);
    }
    throw CliUsageError("unknown spec subcommand: " + sub + " (see `mutforge spec --help`)");
}

} // namespace mutforge::cli
