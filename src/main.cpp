#include <mutforge/cov_frontier.hpp>
#include <mutforge/crash_prover.hpp>
#include <mutforge/frame_spec.hpp>
#include <mutforge/json.hpp>
#include <mutforge/mutator.hpp>
#include <mutforge/process.hpp>
#include <mutforge/proto_extract.hpp>

#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

namespace fs = std::filesystem;
using namespace mutforge;

namespace {

void print_usage() {
    std::cout << "MutForge v0.3.0 - C++20 Structure-Aware Fuzzing & Crash-Proving Engine\n\n"
              << "Usage:\n"
              << "  mutforge --version\n"
              << "  mutforge extract <source.c> [--symbol <fn>] [--compile-db <compile_commands.json>] "
                 "[--arg <clang_flag>]... [-o <ir.json>]\n"
              << "  mutforge validate <spec.json>\n"
              << "  mutforge seed <spec.json> -o <corpus_dir> [--count <N>]\n"
              << "  mutforge fuzz <fuzzer_bin> [--spec <spec.json>] [--time <sec>] [--corpus <dir>] [--out <dir>] "
                 "[--filter <substr>]\n"
              << "  mutforge frontier --binary <bin> --profdata <file.profdata> [--min-hits <N>] [--top <K>] [--filter "
                 "<substr>] [-o <out.json>]\n"
              << "  mutforge prove --binary <bin> --crash <input> [--minimize <out_poc>] [--emit-repro <out.c>] "
                 "[--target-fn <fn>]\n"
              << "  mutforge verify-patch --before <bin_old> --after <bin_new> --poc <input>\n"
              << "  mutforge bench --plain <plain_bin> --mutforge <mf_bin> --spec <spec.json> [--time <sec>] [--filter "
                 "<substr>] [--out <dir>]\n";
}

void write_text_file(const std::string& path, const std::string& content) {
    std::ofstream ofs(path);
    if (!ofs)
        throw std::runtime_error("cannot write file: " + path);
    ofs << content;
}

void write_bytes_file(const fs::path& path, const std::vector<uint8_t>& bytes) {
    std::ofstream ofs(path, std::ios::binary);
    if (!ofs)
        throw std::runtime_error("cannot write file: " + path.string());
    ofs.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

int cmd_extract(const std::vector<std::string>& args) {
    if (args.empty()) {
        std::cerr << "error: extract requires <source.c>\n";
        return 2;
    }
    const std::string src = args[0];
    std::string symbol;
    std::string compile_db;
    std::string out_path;
    std::vector<std::string> clang_args;

    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "--symbol" && i + 1 < args.size())
            symbol = args[++i];
        else if (args[i] == "--compile-db" && i + 1 < args.size())
            compile_db = args[++i];
        else if ((args[i] == "-o" || args[i] == "--out") && i + 1 < args.size())
            out_path = args[++i];
        else if (args[i] == "--arg" && i + 1 < args.size())
            clang_args.push_back(args[++i]);
        else {
            std::cerr << "unknown option: " << args[i] << "\n";
            return 2;
        }
    }

    auto ir = extract_protocol_ir(src, symbol, clang_args, compile_db);
    std::string txt = ir.to_json().dump(2) + "\n";
    if (!out_path.empty()) {
        write_text_file(out_path, txt);
        std::cout << "Wrote Protocol IR to " << out_path << " (" << ir.functions.size() << " functions, "
                  << ir.structs.size() << " structs, " << ir.enums.size() << " enums)\n";
    } else {
        std::cout << txt;
    }
    return 0;
}

int cmd_validate(const std::vector<std::string>& args) {
    if (args.empty()) {
        std::cerr << "error: validate requires <spec.json>\n";
        return 2;
    }
    auto spec = FrameSpec::load_file(args[0]);
    StructureMutator mut(spec);

    for (uint64_t s = 1; s <= 16; ++s) {
        auto bytes = mut.generate_bytes(s, spec.max_frame_size);
        FrameInstance parsed;
        if (!parse_frame(spec, bytes, parsed)) {
            std::cerr << "FAILED round-trip parse on generated seed #" << s << "\n";
            return 1;
        }
        auto reser = serialize_frame(spec, parsed, true);
        if (reser.bytes != bytes) {
            std::cerr << "FAILED round-trip serialization invariants on seed #" << s << "\n";
            return 1;
        }
    }

    Json out = Json::object();
    out["valid"] = true;
    out["name"] = spec.name;
    out["field_count"] = spec.fields.size();
    out["max_frame_size"] = spec.max_frame_size;
    out["roundtrip_seeds_verified"] = 16;
    std::cout << out.dump(2) << "\n";
    return 0;
}

int cmd_seed(const std::vector<std::string>& args) {
    if (args.empty()) {
        std::cerr << "error: seed requires <spec.json> -o <corpus_dir>\n";
        return 2;
    }
    const std::string spec_path = args[0];
    std::string out_dir;
    size_t count = 16;

    for (size_t i = 1; i < args.size(); ++i) {
        if ((args[i] == "-o" || args[i] == "--out") && i + 1 < args.size())
            out_dir = args[++i];
        else if (args[i] == "--count" && i + 1 < args.size())
            count = static_cast<size_t>(std::stoul(args[++i]));
        else {
            std::cerr << "unknown option: " << args[i] << "\n";
            return 2;
        }
    }
    if (out_dir.empty()) {
        std::cerr << "error: seed requires -o <corpus_dir>\n";
        return 2;
    }

    auto spec = FrameSpec::load_file(spec_path);
    StructureMutator mut(spec);
    fs::create_directories(out_dir);
    for (size_t i = 0; i < count; ++i) {
        auto bytes = mut.generate_bytes(0x1000ULL + i, spec.max_frame_size);
        char fname[64];
        std::snprintf(fname, sizeof(fname), "seed_%04zu.bin", i);
        write_bytes_file(fs::path(out_dir) / fname, bytes);
    }
    std::cout << "Generated " << count << " structured seeds in " << out_dir << "\n";
    return 0;
}

struct CampaignStats {
    double elapsed_sec = 0.0;
    uint64_t total_runs = 0;
    uint64_t execs_per_sec = 0;
    size_t crash_files = 0;
    size_t unique_crashes = 0;
    std::string first_crash;
    FrontierReport frontier;
};

uint64_t parse_stat_value(std::string_view log, std::string_view key) {
    size_t pos = log.rfind(key);
    if (pos == std::string_view::npos)
        return 0;
    pos += key.size();
    while (pos < log.size() && (log[pos] == ' ' || log[pos] == ':'))
        ++pos;
    uint64_t v = 0;
    while (pos < log.size() && log[pos] >= '0' && log[pos] <= '9') {
        v = v * 10 + static_cast<uint64_t>(log[pos] - '0');
        ++pos;
    }
    return v;
}

CampaignStats run_campaign(const std::string& bin_path, const std::string& spec_path, int duration_sec,
                           const fs::path& work_dir, const std::string& path_filter,
                           const std::string& seed_corpus = "") {
    CampaignStats stats;
    fs::create_directories(work_dir);
    const fs::path corpus_dir = work_dir / "corpus";
    const fs::path artifact_dir = work_dir / "artifacts";
    fs::create_directories(corpus_dir);
    fs::create_directories(artifact_dir);

    if (!seed_corpus.empty() && fs::exists(seed_corpus) && fs::is_directory(seed_corpus)) {
        for (const auto& entry : fs::directory_iterator(seed_corpus)) {
            if (entry.is_regular_file()) {
                fs::copy_file(entry.path(), corpus_dir / entry.path().filename(), fs::copy_options::overwrite_existing);
            }
        }
    }

    if (!spec_path.empty()) {
        auto spec = FrameSpec::load_file(spec_path);
        StructureMutator mut(spec);
        for (size_t i = 0; i < 8; ++i) {
            char fname[32];
            std::snprintf(fname, sizeof(fname), "init_%02zu.bin", i);
            write_bytes_file(corpus_dir / fname, mut.generate_bytes(100 + i, spec.max_frame_size));
        }
    }

    const fs::path profraw = work_dir / "campaign.profraw";
    const fs::path profdata = work_dir / "campaign.profdata";

    std::vector<std::pair<std::string, std::string>> env = {
        {"LLVM_PROFILE_FILE", profraw.string()},
        {"ASAN_OPTIONS", "detect_leaks=0:symbolize=1:abort_on_error=0"},
        {"UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1"},
    };
    if (!spec_path.empty()) {
        env.emplace_back("MUTFORGE_SPEC", spec_path);
    }

    auto monotonic_sec = []() -> double {
        struct timespec ts {};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
    };
    const double t0 = monotonic_sec();
    constexpr size_t kMaxFuzzerLogBytes = 2ULL * 1024ULL * 1024ULL;
    std::string fuzzer_log;
    auto proc =
        run_process({bin_path, "-max_total_time=" + std::to_string(duration_sec),
                     "-artifact_prefix=" + artifact_dir.string() + "/", "-print_final_stats=1", corpus_dir.string()},
                    env, duration_sec + 15, true, true, [&](std::string_view chunk) {
                        if (chunk.size() >= kMaxFuzzerLogBytes) {
                            fuzzer_log.assign(chunk.substr(chunk.size() - kMaxFuzzerLogBytes));
                            return;
                        }
                        if (fuzzer_log.size() + chunk.size() > kMaxFuzzerLogBytes) {
                            const size_t drop = (fuzzer_log.size() + chunk.size()) - kMaxFuzzerLogBytes;
                            fuzzer_log.erase(0, drop);
                        }
                        fuzzer_log.append(chunk);
                    });
    (void)proc;
    const double t1 = monotonic_sec();

    stats.elapsed_sec = t1 - t0;
    stats.total_runs = parse_stat_value(fuzzer_log, "stat::number_of_executed_units:");
    stats.execs_per_sec = parse_stat_value(fuzzer_log, "stat::average_exec_per_sec:");
    write_text_file((work_dir / "fuzzer.log").string(), fuzzer_log);

    std::unordered_set<std::string> seen_hashes;
    for (const auto& entry : fs::directory_iterator(artifact_dir)) {
        if (!entry.is_regular_file())
            continue;
        ++stats.crash_files;
        if (stats.first_crash.empty()) {
            stats.first_crash = entry.path().string();
        }
        auto cr = prove_crash(bin_path, entry.path().string(), 10);
        if (cr.crashed && !cr.stack_hash.empty()) {
            seen_hashes.insert(cr.stack_hash);
        }
    }
    stats.unique_crashes = seen_hashes.size();

    // Collect source-based coverage from campaign profraw (or replay corpus if campaign aborted before flush).
    const fs::path replay_profraw = work_dir / "replay.profraw";
    std::vector<std::string> replay_argv = {bin_path, "-runs=0", corpus_dir.string()};
    if (fs::exists(profraw) && fs::file_size(profraw) > 0) {
        auto merge =
            run_process({"llvm-profdata", "merge", "-sparse", profraw.string(), "-o", profdata.string()}, {}, 30, true);
        if (merge.exit_code == 0 && fs::exists(profdata)) {
            FrontierOptions fopts;
            fopts.min_hits = 5;
            fopts.top_k = 10;
            fopts.path_filter = path_filter;
            stats.frontier = analyze_profdata(bin_path, profdata.string(), fopts);
        }
    } else {
        (void)run_process(replay_argv,
                          {{"LLVM_PROFILE_FILE", replay_profraw.string()}, {"ASAN_OPTIONS", "detect_leaks=0"}}, 30,
                          true, true);
        if (fs::exists(replay_profraw)) {
            auto merge = run_process(
                {"llvm-profdata", "merge", "-sparse", replay_profraw.string(), "-o", profdata.string()}, {}, 30, true);
            if (merge.exit_code == 0 && fs::exists(profdata)) {
                FrontierOptions fopts;
                fopts.min_hits = 1;
                fopts.top_k = 10;
                fopts.path_filter = path_filter;
                stats.frontier = analyze_profdata(bin_path, profdata.string(), fopts);
            }
        }
    }

    return stats;
}

int cmd_fuzz(const std::vector<std::string>& args) {
    if (args.empty()) {
        std::cerr << "error: fuzz requires <fuzzer_bin>\n";
        return 2;
    }
    const std::string bin = args[0];
    std::string spec_path;
    int duration = 15;
    std::string out_dir = "./mutforge_out";
    std::string path_filter;
    std::string seed_corpus;

    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "--spec" && i + 1 < args.size())
            spec_path = args[++i];
        else if (args[i] == "--time" && i + 1 < args.size())
            duration = std::stoi(args[++i]);
        else if ((args[i] == "--out" || args[i] == "-o") && i + 1 < args.size())
            out_dir = args[++i];
        else if (args[i] == "--filter" && i + 1 < args.size())
            path_filter = args[++i];
        else if (args[i] == "--corpus" && i + 1 < args.size())
            seed_corpus = args[++i];
        else {
            std::cerr << "unknown option: " << args[i] << "\n";
            return 2;
        }
    }

    if (duration < 1) {
        std::cerr << "error: --time must be >= 1\n";
        return 2;
    }

    auto st = run_campaign(bin, spec_path, duration, out_dir, path_filter, seed_corpus);

    Json report = Json::object();
    report["elapsed_sec"] = st.elapsed_sec;
    report["total_runs"] = st.total_runs;
    report["execs_per_sec"] = st.execs_per_sec;
    report["crash_files"] = st.crash_files;
    report["unique_crashes"] = st.unique_crashes;
    report["first_crash"] = st.first_crash;
    report["coverage"] = st.frontier.to_json();
    std::cout << report.dump(2) << "\n";
    return 0;
}

int cmd_frontier(const std::vector<std::string>& args) {
    std::string bin_path;
    std::string profdata_path;
    std::string out_path;
    FrontierOptions opts;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--binary" && i + 1 < args.size())
            bin_path = args[++i];
        else if (args[i] == "--profdata" && i + 1 < args.size())
            profdata_path = args[++i];
        else if (args[i] == "--min-hits" && i + 1 < args.size())
            opts.min_hits = std::stoull(args[++i]);
        else if (args[i] == "--top" && i + 1 < args.size())
            opts.top_k = static_cast<size_t>(std::stoul(args[++i]));
        else if (args[i] == "--filter" && i + 1 < args.size())
            opts.path_filter = args[++i];
        else if ((args[i] == "-o" || args[i] == "--out") && i + 1 < args.size())
            out_path = args[++i];
        else {
            std::cerr << "unknown option: " << args[i] << "\n";
            return 2;
        }
    }
    if (bin_path.empty() || profdata_path.empty()) {
        std::cerr << "error: frontier requires --binary and --profdata\n";
        return 2;
    }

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
    std::string bin_path;
    std::string crash_path;
    std::string min_out;
    std::string repro_c;
    std::string target_fn = "LLVMFuzzerTestOneInput";

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--binary" && i + 1 < args.size())
            bin_path = args[++i];
        else if (args[i] == "--crash" && i + 1 < args.size())
            crash_path = args[++i];
        else if (args[i] == "--minimize" && i + 1 < args.size())
            min_out = args[++i];
        else if (args[i] == "--emit-repro" && i + 1 < args.size())
            repro_c = args[++i];
        else if (args[i] == "--target-fn" && i + 1 < args.size())
            target_fn = args[++i];
        else {
            std::cerr << "unknown option: " << args[i] << "\n";
            return 2;
        }
    }
    if (bin_path.empty() || crash_path.empty()) {
        std::cerr << "error: prove requires --binary and --crash\n";
        return 2;
    }

    auto rep = prove_crash(bin_path, crash_path);
    std::string effective_poc = crash_path;
    bool minimized = false;
    if (rep.crashed && !min_out.empty()) {
        minimized = minimize_crash_input(bin_path, crash_path, min_out);
        if (minimized) {
            effective_poc = min_out;
            rep = prove_crash(bin_path, effective_poc);
        }
    }
    if (rep.crashed && !repro_c.empty()) {
        emit_c_reproducer(effective_poc, repro_c, target_fn);
    }

    Json out = rep.to_json();
    out["poc_path"] = effective_poc;
    out["poc_bytes"] = fs::exists(effective_poc) ? static_cast<uint64_t>(fs::file_size(effective_poc)) : uint64_t{0};
    out["minimized"] = minimized;
    if (!repro_c.empty() && rep.crashed) {
        out["reproducer_c"] = repro_c;
    }
    std::cout << out.dump(2) << "\n";
    return rep.crashed ? 0 : 1;
}

int cmd_verify_patch(const std::vector<std::string>& args) {
    std::string before_bin;
    std::string after_bin;
    std::string poc_path;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--before" && i + 1 < args.size())
            before_bin = args[++i];
        else if (args[i] == "--after" && i + 1 < args.size())
            after_bin = args[++i];
        else if (args[i] == "--poc" && i + 1 < args.size())
            poc_path = args[++i];
        else {
            std::cerr << "unknown option: " << args[i] << "\n";
            return 2;
        }
    }
    if (before_bin.empty() || after_bin.empty() || poc_path.empty()) {
        std::cerr << "error: verify-patch requires --before, --after, and --poc\n";
        return 2;
    }

    auto res = verify_patch(before_bin, after_bin, poc_path);
    std::cout << res.to_json().dump(2) << "\n";
    return res.status == PatchStatus::Fixed ? 0 : 1;
}

int cmd_bench(const std::vector<std::string>& args) {
    std::string plain_bin;
    std::string mf_bin;
    std::string spec_path;
    std::string path_filter;
    std::string out_dir = "./mutforge_bench";
    int duration = 15;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--plain" && i + 1 < args.size())
            plain_bin = args[++i];
        else if (args[i] == "--mutforge" && i + 1 < args.size())
            mf_bin = args[++i];
        else if (args[i] == "--spec" && i + 1 < args.size())
            spec_path = args[++i];
        else if (args[i] == "--time" && i + 1 < args.size())
            duration = std::stoi(args[++i]);
        else if (args[i] == "--filter" && i + 1 < args.size())
            path_filter = args[++i];
        else if (args[i] == "--out" && i + 1 < args.size())
            out_dir = args[++i];
        else {
            std::cerr << "unknown option: " << args[i] << "\n";
            return 2;
        }
    }
    if (plain_bin.empty() || mf_bin.empty() || spec_path.empty()) {
        std::cerr << "error: bench requires --plain, --mutforge, and --spec\n";
        return 2;
    }
    if (duration < 1) {
        std::cerr << "error: --time must be >= 1\n";
        return 2;
    }

    const fs::path plain_dir = fs::path(out_dir) / "plain";
    const fs::path mf_dir = fs::path(out_dir) / "mutforge";
    fs::remove_all(plain_dir);
    fs::remove_all(mf_dir);
    auto plain_st = run_campaign(plain_bin, "", duration, plain_dir, path_filter);
    auto mf_st = run_campaign(mf_bin, spec_path, duration, mf_dir, path_filter);

    auto pct = [](uint64_t cov, uint64_t tot) -> double {
        return tot == 0 ? 0.0 : (100.0 * static_cast<double>(cov) / static_cast<double>(tot));
    };

    std::cout << std::fixed << std::setprecision(1);
    std::cout << "\n| Engine | Elapsed (s) | Execs | Branch Coverage | Line Coverage | Unique Crashes |\n";
    std::cout << "| :--- | ---: | ---: | ---: | ---: | ---: |\n";
    std::cout << "| Plain LibFuzzer | " << plain_st.elapsed_sec << " | " << plain_st.total_runs << " | "
              << plain_st.frontier.summary.branches_covered << "/" << plain_st.frontier.summary.branches_total << " ("
              << pct(plain_st.frontier.summary.branches_covered, plain_st.frontier.summary.branches_total) << "%) | "
              << plain_st.frontier.summary.lines_covered << "/" << plain_st.frontier.summary.lines_total << " ("
              << pct(plain_st.frontier.summary.lines_covered, plain_st.frontier.summary.lines_total) << "%) | "
              << plain_st.unique_crashes << " |\n";
    std::cout << "| **MutForge** | " << mf_st.elapsed_sec << " | " << mf_st.total_runs << " | "
              << mf_st.frontier.summary.branches_covered << "/" << mf_st.frontier.summary.branches_total << " ("
              << pct(mf_st.frontier.summary.branches_covered, mf_st.frontier.summary.branches_total) << "%) | "
              << mf_st.frontier.summary.lines_covered << "/" << mf_st.frontier.summary.lines_total << " ("
              << pct(mf_st.frontier.summary.lines_covered, mf_st.frontier.summary.lines_total) << "%) | "
              << mf_st.unique_crashes << " |\n\n";
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc < 2) {
            print_usage();
            return 2;
        }
        const std::string cmd = argv[1];
        std::vector<std::string> args;
        for (int i = 2; i < argc; ++i)
            args.emplace_back(argv[i]);

        if (cmd == "-h" || cmd == "--help" || cmd == "help") {
            print_usage();
            return 0;
        }
        if (cmd == "-V" || cmd == "--version" || cmd == "version") {
            std::cout << "mutforge 0.3.0\n";
            return 0;
        }
        if (cmd == "extract")
            return cmd_extract(args);
        if (cmd == "validate")
            return cmd_validate(args);
        if (cmd == "seed")
            return cmd_seed(args);
        if (cmd == "fuzz")
            return cmd_fuzz(args);
        if (cmd == "frontier")
            return cmd_frontier(args);
        if (cmd == "prove")
            return cmd_prove(args);
        if (cmd == "verify-patch")
            return cmd_verify_patch(args);
        if (cmd == "bench")
            return cmd_bench(args);

        std::cerr << "unknown command: " << cmd << "\n";
        print_usage();
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "mutforge error: " << e.what() << "\n";
        return 1;
    }
}
