#include "cli_common.hpp"

#include <mutforge/frame_spec.hpp>
#include <mutforge/json.hpp>
#include <mutforge/mutator.hpp>
#include <mutforge/proto_extract.hpp>

#include <algorithm>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <unordered_map>

namespace mutforge::cli {

namespace {

void print_extract_help() {
    std::cout << "Usage: mutforge extract <source.c> [options]\n\n"
              << "Extract Clang AST IR (functions, structs, enums) from a C/C++ source file.\n"
              << "Note: `extract` outputs AST IR only; use `mutforge draft` to scaffold a FrameSpec.\n\n"
              << "Options:\n"
              << "  --symbol <fn>             Filter functions to matching symbol name\n"
              << "  --compile-db <file>       Load include/define flags from compile_commands.json\n"
              << "  --arg <clang_flag>        Pass extra compiler flag to clang (repeatable)\n"
              << "  -o, --out <ir.json>       Write JSON IR to file instead of stdout\n"
              << "  -h, --help                Show this help\n";
}

void print_validate_help() {
    std::cout << "Usage: mutforge validate <spec.json> [--sample <file>]... [--sample-dir <dir>]...\n\n"
              << "Strictly validate FrameSpec schema (rejects unknown keys and out-of-range values),\n"
              << "verify 16 self-generated round-trip seeds, and optionally validate real capture files.\n\n"
              << "Options:\n"
              << "  --sample <file>           Strictly validate a real binary sample (repeatable)\n"
              << "  --sample-dir <dir>        Strictly validate all files in a directory with failure clustering\n"
              << "  -h, --help                Show this help\n";
}

void print_inspect_help() {
    std::cout << "Usage: mutforge inspect <spec.json> <sample.bin> [--repair <out.bin>] [--json]\n\n"
              << "Decode a binary capture field-by-field against a FrameSpec, showing byte offsets,\n"
              << "parsed values, and mismatches against auto-repaired length_of, count_of, or checksum fields.\n\n"
              << "Options:\n"
              << "  --repair <out.bin>        Auto-repair lengths/counts/checksums and write repaired frame\n"
              << "  --json                    Emit machine-readable JSON instead of a formatted table\n"
              << "  -h, --help                Show this help\n";
}

void print_seed_help() {
    std::cout << "Usage: mutforge seed <spec.json> -o <corpus_dir> [--count <N>]\n\n"
              << "Generate valid structured seed inputs from a FrameSpec.\n\n"
              << "Options:\n"
              << "  -o, --out <dir>           Output corpus directory (required)\n"
              << "  --count <N>               Number of seeds to generate (1..100000, default: 16)\n"
              << "  -h, --help                Show this help\n";
}

void print_inspected_fields_text(const std::vector<InspectedField>& fields, int indent) {
    for (const auto& f : fields) {
        std::string pad(static_cast<size_t>(indent) * 2, ' ');
        std::cout << pad << "[" << std::setw(4) << f.offset << " +" << std::setw(3) << f.size << "] " << f.name << " ("
                  << f.kind << "): " << f.summary << "  hex=" << f.raw_hex;
        if (!f.matches_repaired) {
            std::cout << "  [MISMATCH -> expected hex=" << f.repaired_hex << "]";
        }
        std::cout << "\n";
        if (!f.children.empty()) {
            print_inspected_fields_text(f.children, indent + 1);
        }
    }
}

} // namespace

int cmd_extract(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_extract_help();
        return 0;
    }
    if (args.empty() || (!args[0].empty() && args[0][0] == '-')) {
        throw CliUsageError("extract requires <source.c> (see `mutforge extract --help`)");
    }
    const std::string src = args[0];
    std::string symbol;
    std::string compile_db;
    std::string out_path;
    std::vector<std::string> clang_args;

    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "--symbol") {
            symbol = require_value(args, i, "--symbol");
        } else if (args[i] == "--compile-db") {
            compile_db = require_value(args, i, "--compile-db");
        } else if (args[i] == "-o" || args[i] == "--out") {
            out_path = require_value(args, i, args[i]);
        } else if (args[i] == "--arg") {
            clang_args.push_back(require_value(args, i, "--arg"));
        } else if (args[i] == "--json") {
            // `extract` always emits JSON.
        } else {
            throw CliUsageError("unknown option for extract: " + args[i]);
        }
    }

    auto ir = extract_protocol_ir(src, symbol, clang_args, compile_db);
    std::string txt = ir.to_json().dump(2) + "\n";
    if (!out_path.empty()) {
        write_text_file(out_path, txt);
        std::cerr << "Wrote Protocol IR to " << out_path << " (" << ir.functions.size() << " functions, "
                  << ir.structs.size() << " structs, " << ir.enums.size() << " enums)\n";
    } else {
        std::cout << txt;
    }
    return 0;
}

int cmd_validate(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_validate_help();
        return 0;
    }
    if (args.empty() || (!args[0].empty() && args[0][0] == '-')) {
        throw CliUsageError("validate requires <spec.json> (see `mutforge validate --help`)");
    }
    const std::string spec_path = resolve_spec_path(args[0]);
    std::vector<std::string> sample_paths;
    std::vector<std::string> sample_dirs;
    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "--sample") {
            sample_paths.push_back(require_value(args, i, "--sample"));
        } else if (args[i] == "--sample-dir") {
            sample_dirs.push_back(require_value(args, i, "--sample-dir"));
        } else if (args[i] == "--json") {
            // `validate` always emits JSON.
        } else {
            throw CliUsageError("unknown option for validate: " + args[i]);
        }
    }

    for (const auto& d : sample_dirs) {
        if (!fs::exists(d) || !fs::is_directory(d)) {
            throw CliUsageError("--sample-dir is not a directory: " + d);
        }
        std::vector<std::string> found;
        for (const auto& ent : fs::recursive_directory_iterator(d)) {
            if (ent.is_regular_file()) {
                found.push_back(ent.path().string());
            }
        }
        std::sort(found.begin(), found.end());
        sample_paths.insert(sample_paths.end(), found.begin(), found.end());
    }

    auto spec = FrameSpec::load_file(spec_path);
    StructureMutator mut(spec);

    bool self_roundtrip_ok = true;
    std::string self_err;
    for (uint64_t s = 1; s <= 16; ++s) {
        auto bytes = mut.generate_bytes(s, spec.max_frame_size);
        std::string reason;
        if (!validate_sample_strict(spec, bytes, &reason)) {
            self_roundtrip_ok = false;
            self_err = "FAILED strict self-roundtrip on generated seed #" + std::to_string(s) + ": " + reason;
            break;
        }
    }

    size_t samples_passed = 0;
    size_t samples_failed = 0;
    Json sample_arr = Json::array();
    struct Cluster {
        std::string error;
        size_t count = 0;
        std::string example_path;
    };
    std::unordered_map<std::string, size_t> cluster_idx;
    std::vector<Cluster> clusters;

    for (const auto& sp : sample_paths) {
        auto raw = read_bytes_file(sp);
        std::string reason;
        const bool pass = validate_sample_strict(spec, raw, &reason);
        if (pass) {
            ++samples_passed;
        } else {
            ++samples_failed;
            const std::string key = reason.empty() ? "unknown failure" : reason;
            auto it = cluster_idx.find(key);
            if (it == cluster_idx.end()) {
                cluster_idx.emplace(key, clusters.size());
                clusters.push_back({key, 1, sp});
            } else {
                ++clusters[it->second].count;
            }
        }
        if (sample_arr.as_array().size() < 200) {
            Json sr = Json::object();
            sr["path"] = sp;
            sr["bytes"] = raw.size();
            sr["strict_valid"] = pass;
            sr["ok"] = pass;
            if (!pass && !reason.empty()) {
                sr["error"] = reason;
            }
            sample_arr.as_array().push_back(std::move(sr));
        }
    }

    std::sort(clusters.begin(), clusters.end(), [](const Cluster& a, const Cluster& b) {
        if (a.count != b.count) {
            return a.count > b.count;
        }
        return a.error < b.error;
    });

    const bool all_ok = self_roundtrip_ok && samples_failed == 0;
    Json out = Json::object();
    out["schema_valid"] = true;
    out["self_roundtrip_ok"] = self_roundtrip_ok;
    out["valid"] = all_ok;
    out["name"] = spec.name;
    out["field_count"] = spec.fields.size();
    out["max_frame_size"] = spec.max_frame_size;
    out["roundtrip_seeds_verified"] = self_roundtrip_ok ? 16 : 0;
    out["samples_checked"] = sample_paths.size();
    out["samples_passed"] = samples_passed;
    out["samples_failed"] = samples_failed;
    if (!sample_paths.empty()) {
        out["pass_rate"] = static_cast<double>(samples_passed) / static_cast<double>(sample_paths.size());
        out["samples"] = std::move(sample_arr);
    }
    if (!clusters.empty()) {
        Json carr = Json::array();
        for (const auto& c : clusters) {
            Json co = Json::object();
            co["error"] = c.error;
            co["count"] = c.count;
            co["example_path"] = c.example_path;
            carr.as_array().push_back(std::move(co));
        }
        out["failure_clusters"] = std::move(carr);
    }
    if (!self_err.empty()) {
        out["error"] = self_err;
    }
    std::cout << out.dump(2) << "\n";
    return all_ok ? 0 : 1;
}

int cmd_inspect(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_inspect_help();
        return 0;
    }
    std::vector<std::string> positional;
    bool json_output = false;
    std::string repair_out;
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--json") {
            json_output = true;
        } else if (args[i] == "--repair") {
            repair_out = require_value(args, i, "--repair");
        } else if (!args[i].empty() && args[i][0] == '-') {
            throw CliUsageError("unknown option for inspect: " + args[i]);
        } else {
            positional.push_back(args[i]);
        }
    }
    if (positional.size() != 2) {
        throw CliUsageError("inspect requires <spec.json> <sample.bin> (see `mutforge inspect --help`)");
    }
    auto spec = FrameSpec::load_file(resolve_spec_path(positional[0]));
    auto raw = read_bytes_file(positional[1]);
    auto rep = inspect_frame(spec, raw);

    bool repaired_ok = false;
    if (!repair_out.empty() && rep.parsed) {
        StructureMutator mut(spec);
        std::vector<uint8_t> fixed;
        if (mut.repair(raw, fixed)) {
            write_bytes_file(repair_out, fixed);
            repaired_ok = true;
        }
    }

    if (json_output) {
        Json j = rep.to_json();
        if (!repair_out.empty()) {
            j["repaired"] = repaired_ok;
            if (repaired_ok) {
                j["repaired_out"] = repair_out;
            }
        }
        std::cout << j.dump(2) << "\n";
    } else {
        std::cout << "Spec: " << rep.spec_name << " | Input: " << rep.input_bytes
                  << " bytes | Parsed: " << (rep.parsed ? "yes" : "no")
                  << " | Strict Valid: " << (rep.strict_valid ? "yes" : "no") << "\n";
        if (!rep.fields.empty()) {
            print_inspected_fields_text(rep.fields, 0);
        }
        if (!rep.error.empty()) {
            std::cout << "Status: " << rep.error << "\n";
        }
        if (!repair_out.empty()) {
            if (repaired_ok) {
                std::cout << "Repaired frame written to: " << repair_out << "\n";
            } else {
                std::cout << "Repair failed: input could not be parsed under spec\n";
            }
        }
    }
    if (!repair_out.empty()) {
        return repaired_ok ? 0 : 1;
    }
    return rep.strict_valid ? 0 : 1;
}

int cmd_seed(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_seed_help();
        return 0;
    }
    if (args.empty() || (!args[0].empty() && args[0][0] == '-')) {
        throw CliUsageError("seed requires <spec.json> -o <corpus_dir> (see `mutforge seed --help`)");
    }
    const std::string spec_path = resolve_spec_path(args[0]);
    std::string out_dir;
    size_t count = 16;
    bool json_output = false;

    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "-o" || args[i] == "--out") {
            out_dir = require_value(args, i, args[i]);
        } else if (args[i] == "--count") {
            count =
                static_cast<size_t>(parse_int_strict(require_value(args, i, "--count"), "--count", 1, kMaxSeedCount));
        } else if (args[i] == "--json") {
            json_output = true;
        } else {
            throw CliUsageError("unknown option for seed: " + args[i]);
        }
    }
    if (out_dir.empty()) {
        throw CliUsageError("seed requires -o <corpus_dir>");
    }

    auto spec = FrameSpec::load_file(spec_path);
    StructureMutator mut(spec);
    std::vector<std::vector<uint8_t>> generated;
    generated.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        auto bytes = mut.generate_bytes(0x1000ULL + i, spec.max_frame_size);
        std::string reason;
        if (!validate_sample_strict(spec, bytes, &reason)) {
            throw std::runtime_error("generated seed #" + std::to_string(i) + " failed strict validation: " + reason);
        }
        generated.push_back(std::move(bytes));
    }
    fs::create_directories(out_dir);
    for (size_t i = 0; i < generated.size(); ++i) {
        char fname[64];
        std::snprintf(fname, sizeof(fname), "seed_%05zu.bin", i);
        write_bytes_file(fs::path(out_dir) / fname, generated[i]);
    }
    if (json_output) {
        Json j = Json::object();
        j["ok"] = true;
        j["spec"] = spec.name;
        j["out_dir"] = out_dir;
        j["count"] = static_cast<uint64_t>(count);
        std::cout << j.dump(2) << "\n";
    } else {
        std::cout << "Generated " << count << " strictly validated structured seeds in " << out_dir << "\n";
    }
    return 0;
}

} // namespace mutforge::cli
