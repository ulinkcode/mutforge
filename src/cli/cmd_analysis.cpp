#include "cli_common.hpp"

#include <mutforge/cov_frontier.hpp>
#include <mutforge/crash_prover.hpp>
#include <mutforge/frame_spec.hpp>
#include <mutforge/json.hpp>

#include <iostream>
#include <optional>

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
    std::cout << "Usage:\n"
              << "  mutforge prove <binary> <crash_input> [options] [-- <target_args with @@>]\n"
              << "  mutforge prove --binary <bin> --crash <input> [options]\n\n"
              << "Reproduce a crash under ASan/UBSan/MSan/TSan or fatal signal, minimize it\n"
              << "(with optional FrameSpec structure-aware shrinking before ddmin), and emit\n"
              << "a standalone reproducer or privacy-safe evidence bundle.\n\n"
              << "Options:\n"
              << "  --binary <bin>            Sanitizer-instrumented target binary\n"
              << "  --crash <input>           Crashing input file\n"
              << "  --spec <name|spec.json>   Optional FrameSpec for structure-aware minimization\n"
              << "  --stdin                   Feed input on target stdin instead of argv[1]\n"
              << "  --minimize <out_poc>      Minimize crash input to file\n"
              << "  --emit-repro <out.c>      Emit C reproducer harness embedding PoC bytes\n"
              << "  --bundle <dir>            Emit evidence bundle (min_poc, repro, evidence.json, advisory.md)\n"
              << "  --runs <N>                Determinism check runs for --bundle (default: 5)\n"
              << "  --target-fn <fn>          Entry function name for C harness (default: LLVMFuzzerTestOneInput)\n"
              << "  --target-cwd <dir>        Working directory when running the target binary\n"
              << "  --json                    Force machine-readable JSON output\n"
              << "  -h, --help                Show this help\n";
}

void print_verify_patch_help() {
    std::cout << "Usage:\n"
              << "  mutforge verify <before_bin> <after_bin> <poc> [options] [-- <target_args with @@>]\n"
              << "  mutforge verify-patch --before <bin_old> --after <bin_new> --poc <input> [options]\n\n"
              << "Verify that a PoC triggers a real crash on --before, exits cleanly on --after,\n"
              << "and optionally passes every input in --corpus with zero regressions.\n\n"
              << "Options:\n"
              << "  --before <bin_old>        Vulnerable target binary\n"
              << "  --after <bin_new>         Patched target binary\n"
              << "  --poc <input>             PoC input file\n"
              << "  --corpus <dir>            Regression corpus directory (all inputs must exit 0 on --after)\n"
              << "  --stdin                   Feed input on target stdin instead of argv[1]\n"
              << "  --target-cwd <dir>        Working directory when running target binaries\n"
              << "  --json                    Force machine-readable JSON output\n"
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
        } else if (args[i] == "--json") {
            // `frontier` always emits JSON.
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
    std::string spec_arg;
    std::string min_out;
    std::string repro_c;
    std::string bundle_dir;
    std::string target_fn = "LLVMFuzzerTestOneInput";
    std::string target_cwd;
    std::vector<std::string> target_args;
    std::vector<std::string> positional;
    bool use_stdin = false;
    bool force_json = false;
    int repro_runs = 5;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--") {
            for (size_t j = i + 1; j < args.size(); ++j) {
                target_args.push_back(args[j]);
            }
            break;
        }
        if (args[i] == "--binary") {
            bin_path = require_value(args, i, "--binary");
        } else if (args[i] == "--crash") {
            crash_path = require_value(args, i, "--crash");
        } else if (args[i] == "--spec") {
            spec_arg = require_value(args, i, "--spec");
        } else if (args[i] == "--stdin") {
            use_stdin = true;
        } else if (args[i] == "--minimize") {
            min_out = require_value(args, i, "--minimize");
        } else if (args[i] == "--emit-repro") {
            repro_c = require_value(args, i, "--emit-repro");
        } else if (args[i] == "--bundle") {
            bundle_dir = require_value(args, i, "--bundle");
        } else if (args[i] == "--runs") {
            repro_runs = static_cast<int>(parse_int_strict(require_value(args, i, "--runs"), "--runs", 1, 50));
        } else if (args[i] == "--target-fn") {
            target_fn = require_value(args, i, "--target-fn");
        } else if (args[i] == "--target-cwd") {
            target_cwd = require_value(args, i, "--target-cwd");
        } else if (args[i] == "--json") {
            force_json = true;
        } else if (!args[i].empty() && args[i][0] == '-') {
            throw CliUsageError("unknown option for prove: " + args[i]);
        } else {
            positional.push_back(args[i]);
        }
    }
    if (bin_path.empty() && positional.size() >= 1) {
        bin_path = positional[0];
    }
    if (crash_path.empty() && positional.size() >= 2) {
        crash_path = positional[1];
    }
    if (positional.size() > 2) {
        throw CliUsageError("unexpected extra positional argument for prove: " + positional[2]);
    }
    if (bin_path.empty() || crash_path.empty()) {
        throw CliUsageError("prove requires <binary> <crash_input> (or --binary and --crash)");
    }
    ensure_regular_file(crash_path, "crash input");

    std::optional<FrameSpec> loaded_spec;
    if (!spec_arg.empty()) {
        loaded_spec = FrameSpec::load_file(resolve_spec_path(spec_arg));
    }

    TargetInvocation target;
    target.binary_path = bin_path;
    target.argv_template = target_args;
    target.use_stdin = use_stdin;
    target.working_directory = target_cwd;

    auto rep = prove_crash(target, crash_path, 15);
    std::string effective_poc = crash_path;
    bool minimized = false;
    std::string minimize_note;
    const std::string effective_min_out =
        (!min_out.empty() ? min_out : (!bundle_dir.empty() ? (fs::path(bundle_dir) / "min_poc.bin").string() : ""));
    if (rep.crashed && !effective_min_out.empty()) {
        if (!bundle_dir.empty()) {
            fs::create_directories(bundle_dir);
        }
        if (minimize_crash_input(target, crash_path, effective_min_out, 30, loaded_spec ? &(*loaded_spec) : nullptr)) {
            auto min_rep = prove_crash(target, effective_min_out, 15);
            const bool same_crash = min_rep.crashed && (!rep.deduplicated ||
                                                        (min_rep.deduplicated && min_rep.stack_hash == rep.stack_hash));
            if (same_crash) {
                minimized = true;
                effective_poc = effective_min_out;
                rep = std::move(min_rep);
            } else {
                std::error_code ec;
                fs::remove(effective_min_out, ec);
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
    if (rep.crashed && !bundle_dir.empty()) {
        const auto bundle =
            emit_evidence_bundle(target, effective_poc, bundle_dir, rep, target_fn, repro_runs, 15, minimized);
        Json bj = Json::object();
        bj["dir"] = bundle.bundle_dir;
        bj["poc_path"] = bundle.poc_path;
        bj["repro_path"] = bundle.repro_path;
        bj["evidence_json"] = bundle.evidence_json_path;
        bj["verify_script"] = bundle.verify_script_path;
        bj["advisory_md"] = bundle.advisory_md_path;
        bj["repro_hits"] = bundle.repro_hits;
        bj["repro_runs"] = bundle.repro_runs;
        out["bundle"] = std::move(bj);
    }

    if (!force_json && is_stdout_tty()) {
        std::cout << (rep.crashed ? "\033[1;32m[CRASH VERIFIED]\033[0m " : "\033[1;33m[NO CRASH]\033[0m ")
                  << crash_outcome_name(rep.outcome);
        if (!rep.sanitizer.empty()) {
            std::cout << " · " << rep.sanitizer;
        }
        if (!rep.error_kind.empty()) {
            std::cout << " · " << rep.error_kind;
        }
        std::cout << "\n";
        if (!rep.stack_hash.empty()) {
            std::cout << "  stack_hash : " << rep.stack_hash << "\n";
        }
        std::cout << "  poc        : " << effective_poc << " (" << out["poc_bytes"].as_uint() << " B"
                  << (minimized ? ", minimized" : "") << ")\n";
        if (!bundle_dir.empty() && rep.crashed) {
            std::cout << "  bundle     : " << bundle_dir << " (advisory.md, evidence.json, verify.sh)\n";
        }
        if (!repro_c.empty() && rep.crashed) {
            std::cout << "  repro_c    : " << repro_c << "\n";
        }
    } else {
        std::cout << out.dump(2) << "\n";
    }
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
    std::string corpus_dir;
    std::string target_cwd;
    std::vector<std::string> target_args;
    std::vector<std::string> positional;
    bool use_stdin = false;
    bool force_json = false;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--") {
            for (size_t j = i + 1; j < args.size(); ++j) {
                target_args.push_back(args[j]);
            }
            break;
        }
        if (args[i] == "--before") {
            before_bin = require_value(args, i, "--before");
        } else if (args[i] == "--after") {
            after_bin = require_value(args, i, "--after");
        } else if (args[i] == "--poc") {
            poc_path = require_value(args, i, "--poc");
        } else if (args[i] == "--corpus") {
            corpus_dir = require_value(args, i, "--corpus");
        } else if (args[i] == "--stdin") {
            use_stdin = true;
        } else if (args[i] == "--target-cwd") {
            target_cwd = require_value(args, i, "--target-cwd");
        } else if (args[i] == "--json") {
            force_json = true;
        } else if (!args[i].empty() && args[i][0] == '-') {
            throw CliUsageError("unknown option for verify-patch: " + args[i]);
        } else {
            positional.push_back(args[i]);
        }
    }
    if (before_bin.empty() && positional.size() >= 1) {
        before_bin = positional[0];
    }
    if (after_bin.empty() && positional.size() >= 2) {
        after_bin = positional[1];
    }
    if (poc_path.empty() && positional.size() >= 3) {
        poc_path = positional[2];
    }
    if (positional.size() > 3) {
        throw CliUsageError("unexpected extra positional argument for verify: " + positional[3]);
    }
    if (before_bin.empty() || after_bin.empty() || poc_path.empty()) {
        throw CliUsageError("verify requires <before_bin> <after_bin> <poc> (or --before, --after, --poc)");
    }
    ensure_regular_file(poc_path, "PoC input");

    TargetInvocation before;
    before.binary_path = before_bin;
    before.argv_template = target_args;
    before.use_stdin = use_stdin;
    before.working_directory = target_cwd;

    TargetInvocation after;
    after.binary_path = after_bin;
    after.argv_template = target_args;
    after.use_stdin = use_stdin;
    after.working_directory = target_cwd;

    auto res = verify_patch(before, after, poc_path, 15, corpus_dir);
    if (!force_json && is_stdout_tty()) {
        const bool ok = res.status == PatchStatus::Fixed;
        std::cout << (ok ? "\033[1;32m[FIXED]\033[0m "
                         : "\033[1;31m[" + std::string(patch_status_name(res.status)) + "]\033[0m ")
                  << "before=" << crash_outcome_name(res.before.outcome)
                  << " after=" << crash_outcome_name(res.after.outcome);
        if (res.regression.total > 0) {
            std::cout << " regression=" << res.regression.passed << "/" << res.regression.total << " passed";
            if (!res.regression.first_failure.empty()) {
                std::cout << " (failed: " << res.regression.first_failure << ")";
            }
        }
        std::cout << "\n";
    } else {
        std::cout << res.to_json().dump(2) << "\n";
    }
    return res.status == PatchStatus::Fixed ? 0 : 1;
}

} // namespace mutforge::cli
