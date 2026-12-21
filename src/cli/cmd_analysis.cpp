#include "cli_common.hpp"

#include <mutforge/cov_frontier.hpp>
#include <mutforge/crash_prover.hpp>
#include <mutforge/json.hpp>

#include <iostream>

namespace mutforge::cli {

namespace {

void print_frontier_help() {
    std::cout << "Usage: mutforge frontier --binary <bin> --profdata <file.profdata> [options]\n\n"
              << "Find top stuck frontier branches (high hits on one side, 0 on the other).\n\n"
              << "Options:\n"
              << "  --binary <bin>            Coverage-instrumented binary (required)\n"
              << "  --profdata <file>         Merged .profdata file (required)\n"
              << "  --min-hits <N>            Minimum taken-side hits (default: 5)\n"
              << "  --top <K>                 Maximum branches to return (default: 10)\n"
              << "  --filter <substr>         Filename substring filter\n"
              << "  -o, --out <out.json>      Write JSON report to file instead of stdout\n"
              << "  -h, --help                Show this help\n";
}

void print_prove_help() {
    std::cout << "Usage: mutforge prove --binary <bin> --crash <input> [options]\n\n"
              << "Reproduce a crash under ASan/UBSan or fatal signal, compute normalized stack hash\n"
              << "(including file:line), optionally minimize the PoC, and emit a C reproducer harness.\n"
              << "Ordinary non-zero exits, timeouts, and launch errors are NOT classified as crashes.\n\n"
              << "Options:\n"
              << "  --binary <bin>            Sanitizer-instrumented target binary (required)\n"
              << "  --crash <input>           Crashing input file (required)\n"
              << "  --minimize <out_poc>      Minimize crash input (LibFuzzer -minimize_crash=1 with delta-debugging "
                 "fallback)\n"
              << "  --emit-repro <out.c>      Emit C reproducer harness embedding PoC bytes\n"
              << "  --target-fn <fn>          Entry function name for C harness (default: LLVMFuzzerTestOneInput)\n"
              << "  --target-cwd <dir>        Working directory when running the target binary\n"
              << "  -h, --help                Show this help\n";
}

void print_verify_patch_help() {
    std::cout << "Usage: mutforge verify-patch --before <bin_old> --after <bin_new> --poc <input> [options]\n\n"
              << "Verify that a PoC triggers a real crash (sanitizer or fatal signal) on --before\n"
              << "and exits cleanly (code 0, no signal, no timeout) on --after.\n\n"
              << "Options:\n"
              << "  --before <bin_old>        Vulnerable target binary (required)\n"
              << "  --after <bin_new>         Patched target binary (required)\n"
              << "  --poc <input>             PoC input file (required)\n"
              << "  --target-cwd <dir>        Working directory when running target binaries\n"
              << "  -h, --help                Show this help\n";
}

} // namespace

int cmd_frontier(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_frontier_help();
        return 0;
    }
    std::string bin_path;
    std::string profdata_path;
    std::string out_path;
    FrontierOptions opts;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--binary") {
            bin_path = require_value(args, i, "--binary");
        } else if (args[i] == "--profdata") {
            profdata_path = require_value(args, i, "--profdata");
        } else if (args[i] == "--min-hits") {
            opts.min_hits = static_cast<uint64_t>(
                parse_int_strict(require_value(args, i, "--min-hits"), "--min-hits", 0, 1000000000));
        } else if (args[i] == "--top") {
            opts.top_k = static_cast<size_t>(parse_int_strict(require_value(args, i, "--top"), "--top", 1, 10000));
        } else if (args[i] == "--filter") {
            opts.path_filter = require_value(args, i, "--filter");
        } else if (args[i] == "-o" || args[i] == "--out") {
            out_path = require_value(args, i, args[i]);
        } else {
            throw CliUsageError("unknown option for frontier: " + args[i]);
        }
    }
    if (bin_path.empty() || profdata_path.empty()) {
        throw CliUsageError("frontier requires --binary and --profdata");
    }
    ensure_executable_file(bin_path, "binary");
    ensure_regular_file(profdata_path, "profdata file");

    auto rep = analyze_profdata(bin_path, profdata_path, opts);
    std::string txt = rep.to_json().dump(2) + "\n";
    if (!out_path.empty()) {
        write_text_file(out_path, txt);
    } else {
        std::cout << txt;
    }
    return 0;
}

int cmd_prove(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_prove_help();
        return 0;
    }
    std::string bin_path;
    std::string crash_path;
    std::string min_out;
    std::string repro_c;
    std::string target_fn = "LLVMFuzzerTestOneInput";
    std::string target_cwd;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--binary") {
            bin_path = require_value(args, i, "--binary");
        } else if (args[i] == "--crash") {
            crash_path = require_value(args, i, "--crash");
        } else if (args[i] == "--minimize") {
            min_out = require_value(args, i, "--minimize");
        } else if (args[i] == "--emit-repro") {
            repro_c = require_value(args, i, "--emit-repro");
        } else if (args[i] == "--target-fn") {
            target_fn = require_value(args, i, "--target-fn");
        } else if (args[i] == "--target-cwd") {
            target_cwd = require_value(args, i, "--target-cwd");
        } else {
            throw CliUsageError("unknown option for prove: " + args[i]);
        }
    }
    if (bin_path.empty() || crash_path.empty()) {
        throw CliUsageError("prove requires --binary and --crash");
    }
    ensure_regular_file(crash_path, "crash input");

    auto rep = prove_crash(bin_path, crash_path, 15, target_cwd);
    std::string effective_poc = crash_path;
    bool minimized = false;
    std::string minimize_note;
    if (rep.crashed && !min_out.empty()) {
        if (minimize_crash_input(bin_path, crash_path, min_out, 30, target_cwd)) {
            auto min_rep = prove_crash(bin_path, min_out, 15, target_cwd);
            const bool same_crash = min_rep.crashed && (!rep.deduplicated ||
                                                        (min_rep.deduplicated && min_rep.stack_hash == rep.stack_hash));
            if (same_crash) {
                minimized = true;
                effective_poc = min_out;
                rep = std::move(min_rep);
            } else {
                std::error_code ec;
                fs::remove(min_out, ec);
                minimize_note = "minimized input drifted to a different crash (expected stack_hash " + rep.stack_hash +
                                ", got " + min_rep.stack_hash + "); keeping original PoC";
                std::cerr << "[mutforge] warning: " << minimize_note << "\n";
            }
        }
    }
    if (rep.crashed && !repro_c.empty()) {
        emit_c_reproducer(effective_poc, repro_c, target_fn);
    }

    Json out = rep.to_json();
    out["poc_path"] = effective_poc;
    out["poc_bytes"] = fs::exists(effective_poc) ? static_cast<uint64_t>(fs::file_size(effective_poc)) : uint64_t{0};
    out["minimized"] = minimized;
    if (!minimize_note.empty()) {
        out["minimize_note"] = minimize_note;
    }
    if (!repro_c.empty() && rep.crashed) {
        out["reproducer_c"] = repro_c;
    }
    std::cout << out.dump(2) << "\n";
    return rep.crashed ? 0 : 1;
}

int cmd_verify_patch(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_verify_patch_help();
        return 0;
    }
    std::string before_bin;
    std::string after_bin;
    std::string poc_path;
    std::string target_cwd;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--before") {
            before_bin = require_value(args, i, "--before");
        } else if (args[i] == "--after") {
            after_bin = require_value(args, i, "--after");
        } else if (args[i] == "--poc") {
            poc_path = require_value(args, i, "--poc");
        } else if (args[i] == "--target-cwd") {
            target_cwd = require_value(args, i, "--target-cwd");
        } else {
            throw CliUsageError("unknown option for verify-patch: " + args[i]);
        }
    }
    if (before_bin.empty() || after_bin.empty() || poc_path.empty()) {
        throw CliUsageError("verify-patch requires --before, --after, and --poc");
    }
    ensure_regular_file(poc_path, "PoC input");

    auto res = verify_patch(before_bin, after_bin, poc_path, 15, target_cwd);
    std::cout << res.to_json().dump(2) << "\n";
    return res.status == PatchStatus::Fixed ? 0 : 1;
}

} // namespace mutforge::cli
