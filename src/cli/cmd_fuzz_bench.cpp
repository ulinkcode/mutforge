#include "../evolve.hpp"
#include "campaign.hpp"
#include "cli_common.hpp"

#include <mutforge/checksum.hpp>
#include <mutforge/json.hpp>
#include <mutforge/mutator.hpp>

#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>

namespace mutforge::cli {

namespace {

void print_fuzz_help() {
    std::cout
        << "Usage:\n"
        << "  mutforge fuzz <fuzzer_bin> [options]\n"
        << "  mutforge fuzz --resume --out <run_dir> [--time <sec>]\n\n"
        << "Run a fail-closed LibFuzzer or AFL++ campaign in an isolated run directory.\n\n"
        << "Options:\n"
        << "  --engine <name>           Fuzzing engine: libfuzzer (default) or aflpp\n"
        << "  --spec <spec.json>        FrameSpec for MutForge structure-aware mutator\n"
        << "  --time <sec>              Fuzzing time budget in seconds (1..86400, default: 15)\n"
        << "  --corpus <dir>            Copy initial seeds from an existing corpus directory\n"
        << "  --auto-seed <N>           Explicitly generate N initial seeds from --spec (0..100000, default: 0; "
           "aflpp+spec: 8)\n"
        << "  --dict <file>             Pass dictionary (-dict=<file> or AFL++ -x <file> / MUTFORGE_DICT)\n"
        << "  --jobs <N>                Pass LibFuzzer -jobs=<N>\n"
        << "  --workers <N>             Pass LibFuzzer -workers=<N>\n"
        << "  --rss-limit-mb <MB>       Pass LibFuzzer -rss_limit_mb=<MB>\n"
        << "  --timeout-per-input <sec> Pass LibFuzzer -timeout=<sec>\n"
        << "  --fuzzer-arg <flag>       Pass an extra raw LibFuzzer flag (repeatable)\n"
        << "  --afl-only                Set AFL_CUSTOM_MUTATOR_ONLY=1 when --engine aflpp\n"
        << "  --target-arg <arg>        Target argument for --engine aflpp (repeatable, default: @@)\n"
        << "  --target-cwd <dir>        Run the target with this cwd (default: caller cwd; multi-job: job_logs/)\n"
        << "  --evolve                  Enable closed-loop frontier -> MutatorOverlay evolution waves\n"
        << "  --waves <N>               Number of evolution waves (1..20, default: 4)\n"
        << "  --wave-time <sec>         Seconds per evolution wave (default: --time)\n"
        << "  --json                    Force machine-readable JSON output\n"
        << "  -o, --out <dir>           Output directory (default: ./mutforge_runs/fuzz_<timestamp>_<pid>)\n"
        << "  --resume                  Resume existing run in --out (restores & verifies run.json identity)\n"
        << "  --overwrite               Clear managed corpus/artifacts/logs in --out before starting\n"
        << "  --filter <substr>         Filename substring filter for coverage summary\n"
        << "  -h, --help                Show this help\n";
}

void print_bench_help() {
    std::cout
        << "Usage: mutforge bench --plain <plain_bin> --mutforge <mf_bin> --spec <spec.json> [options]\n\n"
        << "Fair A/B comparison between Plain LibFuzzer and MutForge using identical initial\n"
        << "corpus (empty by default, or identical --corpus) and identical time budget.\n\n"
        << "Options:\n"
        << "  --plain <bin>                   Plain LibFuzzer binary (required)\n"
        << "  --mutforge <bin>                MutForge-linked LibFuzzer binary (required)\n"
        << "  --spec <spec.json>              FrameSpec JSON for MutForge (required)\n"
        << "  --time <sec>                    Time budget per engine in seconds (1..86400, default: 15)\n"
        << "  --seed <N>                      Pass the same LibFuzzer random seed (1..4294967295) to both engines\n"
        << "  --corpus <dir>                  Shared initial corpus copied identically to both engines\n"
        << "  --dict <file>                   Shared LibFuzzer dictionary passed to both engines\n"
        << "  --jobs <N>                      Pass LibFuzzer -jobs=<N> to both engines\n"
        << "  --workers <N>                   Pass LibFuzzer -workers=<N> to both engines\n"
        << "  --fuzzer-arg <flag>             Pass an extra LibFuzzer flag to both engines (repeatable)\n"
        << "  --target-cwd <dir>              Target working directory for both engines\n"
        << "  --filter <substr>               Filename substring filter for coverage summary\n"
        << "  --require-complete-coverage     Fail non-zero if either side lacks complete campaign coverage\n"
        << "  --json                          Emit stable machine-readable benchmark JSON instead of Markdown\n"
        << "  -o, --out <dir>                 Output dir (default: ./mutforge_runs/bench_<timestamp>_<pid>)\n"
        << "  --overwrite                     Clear managed plain/ and mutforge/ subdirs inside --out\n"
        << "  -h, --help                      Show this help\n";
}

} // namespace

int cmd_fuzz(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_fuzz_help();
        return 0;
    }

    CampaignOptions opt;
    opt.engine.clear(); // empty lets --resume inherit recorded engine from run.json
    std::string out_dir;
    bool evolve = false;
    bool force_json = false;
    int waves = 4;
    int wave_time = 0;
    size_t start_idx = 0;
    if (!args.empty() && !args[0].empty() && args[0][0] != '-') {
        opt.bin_path = args[0];
        start_idx = 1;
    }

    for (size_t i = start_idx; i < args.size(); ++i) {
        if (args[i] == "--engine") {
            opt.engine = to_lower_copy(require_value(args, i, "--engine"));
            if (opt.engine != "libfuzzer" && opt.engine != "aflpp") {
                throw CliUsageError("--engine must be 'libfuzzer' or 'aflpp'");
            }
        } else if (args[i] == "--spec") {
            opt.spec_path = require_value(args, i, "--spec");
        } else if (args[i] == "--time") {
            opt.duration_sec = static_cast<int>(parse_int_strict(require_value(args, i, "--time"), "--time", 1, 86400));
        } else if (args[i] == "--out" || args[i] == "-o") {
            out_dir = require_value(args, i, args[i]);
        } else if (args[i] == "--filter") {
            opt.path_filter = require_value(args, i, "--filter");
        } else if (args[i] == "--corpus") {
            opt.seed_corpus = require_value(args, i, "--corpus");
        } else if (args[i] == "--auto-seed") {
            opt.auto_seed_count = static_cast<size_t>(
                parse_int_strict(require_value(args, i, "--auto-seed"), "--auto-seed", 0, kMaxSeedCount));
            opt.auto_seed_explicit = true;
        } else if (args[i] == "--dict") {
            opt.dict_path = require_value(args, i, "--dict");
        } else if (args[i] == "--jobs") {
            opt.jobs = static_cast<int>(parse_int_strict(require_value(args, i, "--jobs"), "--jobs", 1, 1024));
            opt.jobs_explicit = true;
        } else if (args[i] == "--workers") {
            opt.workers = static_cast<int>(parse_int_strict(require_value(args, i, "--workers"), "--workers", 1, 1024));
            opt.workers_explicit = true;
        } else if (args[i] == "--rss-limit-mb") {
            const auto mb = parse_int_strict(require_value(args, i, "--rss-limit-mb"), "--rss-limit-mb", 0, 1048576);
            opt.extra_fuzzer_args.push_back("-rss_limit_mb=" + std::to_string(mb));
        } else if (args[i] == "--timeout-per-input") {
            const auto to =
                parse_int_strict(require_value(args, i, "--timeout-per-input"), "--timeout-per-input", 1, 3600);
            opt.extra_fuzzer_args.push_back("-timeout=" + std::to_string(to));
        } else if (args[i] == "--fuzzer-arg") {
            opt.extra_fuzzer_args.push_back(require_value(args, i, "--fuzzer-arg"));
        } else if (args[i] == "--afl-only") {
            opt.afl_only = true;
            opt.afl_only_explicit = true;
        } else if (args[i] == "--target-arg") {
            opt.target_args.push_back(require_value(args, i, "--target-arg"));
        } else if (args[i] == "--target-cwd") {
            opt.target_cwd = require_value(args, i, "--target-cwd");
        } else if (args[i] == "--resume") {
            opt.resume = true;
        } else if (args[i] == "--overwrite") {
            opt.overwrite = true;
        } else if (args[i] == "--evolve") {
            evolve = true;
        } else if (args[i] == "--waves") {
            waves = static_cast<int>(parse_int_strict(require_value(args, i, "--waves"), "--waves", 1, 20));
        } else if (args[i] == "--wave-time") {
            wave_time =
                static_cast<int>(parse_int_strict(require_value(args, i, "--wave-time"), "--wave-time", 1, 86400));
        } else if (args[i] == "--json") {
            force_json = true;
        } else {
            throw CliUsageError("unknown option for fuzz: " + args[i]);
        }
    }

    if (opt.resume && opt.overwrite) {
        throw CliUsageError("--resume and --overwrite are mutually exclusive");
    }
    if (!opt.resume && opt.bin_path.empty()) {
        throw CliUsageError("fuzz requires <fuzzer_bin> (or --resume --out <run_dir>; see `mutforge fuzz --help`)");
    }
    if (opt.resume && out_dir.empty()) {
        throw CliUsageError("--resume requires --out <run_dir>");
    }
    opt.work_dir = out_dir.empty() ? make_default_run_dir("fuzz") : fs::path(out_dir);
    if (!opt.spec_path.empty()) {
        opt.stats_out_path = (opt.work_dir / "mutator_stats.json").string();
    }

    CampaignStats st;
    Json waves_arr = Json::array();
    if (evolve && !opt.spec_path.empty()) {
        if (opt.engine == "aflpp") {
            throw CliUsageError("--evolve currently supports --engine libfuzzer only (AFL++ coverage wave feedback is "
                                "not yet wired)");
        }
        const std::string resolved_spec = resolve_spec_path(opt.spec_path);
        const FrameSpec spec = FrameSpec::load_file(resolved_spec);
        const int per_wave_sec = (wave_time > 0) ? wave_time : opt.duration_sec;
        MutatorOverlay cur_ov;
        uint64_t best_branches = 0;
        int stagnant = 0;
        const fs::path evolve_dir = opt.work_dir / "evolve";
        fs::create_directories(evolve_dir);
        const std::string base_dict_path = opt.dict_path;

        for (int w = 1; w <= waves; ++w) {
            CampaignOptions wopt = opt;
            wopt.duration_sec = per_wave_sec;
            wopt.stats_out_path = (evolve_dir / ("wave_" + std::to_string(w) + "_stats.json")).string();
            if (w > 1) {
                wopt.resume = true;
                wopt.overwrite = false;
            }
            st = run_campaign(wopt);
            Json wrec = Json::object();
            wrec["wave"] = w;
            wrec["stop_reason"] = st.stop_reason;
            wrec["total_runs"] = st.total_runs;
            wrec["execs_per_sec"] = st.execs_per_sec;
            wrec["branches_covered"] = st.frontier.summary.branches_covered;
            wrec["branches_total"] = st.frontier.summary.branches_total;
            wrec["lines_covered"] = st.frontier.summary.lines_covered;
            wrec["unique_crashes"] = st.unique_crashes;
            if (st.frontier.summary.branches_covered > best_branches) {
                best_branches = st.frontier.summary.branches_covered;
                stagnant = 0;
            } else {
                ++stagnant;
            }
            if (w < waves && st.ok && st.stop_reason == "time_budget" && st.coverage_ok && stagnant < 2) {
                auto art = synthesize_overlay(spec, st.frontier, cur_ov, w + 1, evolve_dir.string());
                cur_ov = std::move(art.overlay);
                // Preserve any user-provided --dict entries alongside synthesized wave tokens.
                if (!base_dict_path.empty() && fs::exists(base_dict_path)) {
                    const auto base_raw = read_bytes_file(base_dict_path);
                    const auto wave_raw = read_bytes_file(art.dict_path);
                    std::string merged(base_raw.begin(), base_raw.end());
                    merged.push_back('\n');
                    merged.append(wave_raw.begin(), wave_raw.end());
                    write_text_file(art.dict_path, merged);
                }
                opt.overlay_path = art.overlay_json_path;
                opt.dict_path = art.dict_path;
                wrec["next_overlay"] = art.overlay_json_path;
                wrec["next_dict"] = art.dict_path;
                wrec["added_tokens"] = static_cast<uint64_t>(art.added_tokens);
                wrec["added_numbers"] = static_cast<uint64_t>(art.added_numbers);
                wrec["boosted_fields"] = static_cast<uint64_t>(art.boosted_fields);
            }
            waves_arr.as_array().push_back(std::move(wrec));
            if (!st.ok || st.stop_reason != "time_budget" || stagnant >= 2) {
                break;
            }
        }
    } else {
        st = run_campaign(opt);
    }

    Json report = Json::object();
    report["engine"] = st.engine;
    report["ok"] = st.ok;
    report["stop_reason"] = st.stop_reason;
    if (!opt.spec_path.empty() || st.runtime_verified) {
        report["runtime_verified"] = st.runtime_verified;
    }
    if (!st.error.empty()) {
        report["error"] = st.error;
    }
    report["run_dir"] = st.run_dir;
    if (!st.manifest_path.empty()) {
        report["manifest_path"] = st.manifest_path;
    }
    report["time_budget_sec"] = st.time_budget_sec;
    report["hard_timeout_sec"] = st.hard_timeout_sec;
    report["initial_seeds"] = st.initial_seeds;
    report["elapsed_sec"] = st.elapsed_sec;
    report["total_runs"] = st.total_runs;
    report["execs_per_sec"] = st.execs_per_sec;
    if (st.bitmap_cvg_percent >= 0.0) {
        report["bitmap_cvg_percent"] = st.bitmap_cvg_percent;
    }
    report["crash_files"] = st.crash_files;
    report["new_crash_files"] = st.new_crash_files;
    report["unique_crashes"] = st.unique_crashes;
    report["undeduplicated_crashes"] = st.undeduplicated_crashes;
    report["dedup_complete"] = st.dedup_complete;
    report["first_crash"] = st.first_crash;

    Json run_stats = Json::object();
    run_stats["elapsed_sec"] = st.elapsed_sec;
    run_stats["total_runs"] = st.total_runs;
    run_stats["execs_per_sec"] = st.execs_per_sec;
    run_stats["new_crash_files"] = st.new_crash_files;
    run_stats["corpus_seeds_at_start"] = st.initial_seeds;
    report["run_stats"] = std::move(run_stats);

    Json art_store = Json::object();
    art_store["total_crash_files"] = st.crash_files;
    art_store["unique_crashes"] = st.unique_crashes;
    art_store["undeduplicated_crashes"] = st.undeduplicated_crashes;
    art_store["dedup_complete"] = st.dedup_complete;
    art_store["first_crash"] = st.first_crash;
    report["artifact_store"] = std::move(art_store);

    report["coverage_ok"] = st.coverage_ok;
    report["coverage_complete"] = st.coverage_complete;
    report["coverage_scope"] = st.coverage_scope;
    if (!st.coverage_note.empty()) {
        report["coverage_note"] = st.coverage_note;
    }
    if (!st.coverage_error.empty()) {
        report["coverage_error"] = st.coverage_error;
    }
    report["coverage"] = st.frontier.to_json();
    if (!waves_arr.as_array().empty()) {
        report["evolve_waves"] = std::move(waves_arr);
    }
    if (!force_json && is_stdout_tty()) {
        const auto& s = st.frontier.summary;
        const double bpct =
            s.branches_total > 0
                ? (100.0 * static_cast<double>(s.branches_covered) / static_cast<double>(s.branches_total))
                : 0.0;
        std::cout << (st.ok ? "\033[1;32m[MUTFORGE]\033[0m " : "\033[1;31m[MUTFORGE ERROR]\033[0m ") << st.engine
                  << " · " << st.stop_reason << " · " << st.total_runs << " execs (" << st.execs_per_sec << "/s)\n"
                  << "  branches : " << s.branches_covered << "/" << s.branches_total << " (" << std::fixed
                  << std::setprecision(2) << bpct << "%)\n"
                  << "  crashes  : " << st.unique_crashes << " unique (" << st.crash_files << " files)\n"
                  << "  run_dir  : " << st.run_dir << "\n";
        if (!st.first_crash.empty()) {
            std::cout << "  next     : mutforge prove " << opt.bin_path << " " << st.first_crash
                      << " --bundle ./evidence\n";
        }
        if (!st.error.empty()) {
            std::cout << "  error    : " << st.error << "\n";
        }
    } else {
        std::cout << report.dump(2) << "\n";
    }
    return st.ok ? 0 : 1;
}

int cmd_bench(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_bench_help();
        return 0;
    }
    std::string plain_bin;
    std::string mf_bin;
    std::string spec_path;
    std::string dict_path;
    std::string path_filter;
    std::string seed_corpus;
    std::string target_cwd;
    std::string out_dir;
    std::vector<std::string> extra_fuzzer_args;
    bool overwrite = false;
    bool require_complete_cov = false;
    bool json_output = false;
    std::optional<int64_t> random_seed;
    int duration = 15;
    int jobs = 1;
    int workers = 0;
    bool jobs_explicit = false;
    bool workers_explicit = false;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--plain") {
            plain_bin = require_value(args, i, "--plain");
        } else if (args[i] == "--mutforge") {
            mf_bin = require_value(args, i, "--mutforge");
        } else if (args[i] == "--spec") {
            spec_path = require_value(args, i, "--spec");
        } else if (args[i] == "--time") {
            duration = static_cast<int>(parse_int_strict(require_value(args, i, "--time"), "--time", 1, 86400));
        } else if (args[i] == "--corpus") {
            seed_corpus = require_value(args, i, "--corpus");
        } else if (args[i] == "--dict") {
            dict_path = require_value(args, i, "--dict");
        } else if (args[i] == "--jobs") {
            jobs = static_cast<int>(parse_int_strict(require_value(args, i, "--jobs"), "--jobs", 1, 1024));
            jobs_explicit = true;
        } else if (args[i] == "--workers") {
            workers = static_cast<int>(parse_int_strict(require_value(args, i, "--workers"), "--workers", 1, 1024));
            workers_explicit = true;
        } else if (args[i] == "--fuzzer-arg") {
            extra_fuzzer_args.push_back(require_value(args, i, "--fuzzer-arg"));
        } else if (args[i] == "--target-cwd") {
            target_cwd = require_value(args, i, "--target-cwd");
        } else if (args[i] == "--filter") {
            path_filter = require_value(args, i, "--filter");
        } else if (args[i] == "--require-complete-coverage") {
            require_complete_cov = true;
        } else if (args[i] == "--json") {
            json_output = true;
        } else if (args[i] == "--seed") {
            random_seed = parse_int_strict(require_value(args, i, "--seed"), "--seed", 1,
                                           static_cast<int64_t>(std::numeric_limits<uint32_t>::max()));
        } else if (args[i] == "--out" || args[i] == "-o") {
            out_dir = require_value(args, i, args[i]);
        } else if (args[i] == "--overwrite") {
            overwrite = true;
        } else {
            throw CliUsageError("unknown option for bench: " + args[i]);
        }
    }
    if (plain_bin.empty() || mf_bin.empty() || spec_path.empty()) {
        throw CliUsageError("bench requires --plain, --mutforge, and --spec");
    }

    const fs::path base_dir = out_dir.empty() ? make_default_run_dir("bench") : fs::path(out_dir);

    auto make_common_opt = [&](const std::string& bin, const fs::path& subdir) {
        CampaignOptions o;
        o.bin_path = bin;
        o.dict_path = dict_path;
        o.duration_sec = duration;
        o.jobs = jobs;
        o.workers = workers;
        o.jobs_explicit = jobs_explicit;
        o.workers_explicit = workers_explicit;
        o.work_dir = subdir;
        o.target_cwd = target_cwd;
        o.path_filter = path_filter;
        o.seed_corpus = seed_corpus;
        o.auto_seed_count = 0; // Strictly identical initial conditions
        o.overwrite = overwrite;
        o.extra_fuzzer_args = extra_fuzzer_args;
        if (random_seed.has_value()) {
            o.extra_fuzzer_args.push_back("-seed=" + std::to_string(*random_seed));
        }
        return o;
    };

    CampaignOptions plain_opt = make_common_opt(plain_bin, base_dir / "plain");
    CampaignOptions mf_opt = make_common_opt(mf_bin, base_dir / "mutforge");
    spec_path = resolve_spec_path(spec_path);
    mf_opt.spec_path = spec_path;

    // Fast pre-flight validation BEFORE spending Plain's time budget.
    ensure_executable_file(plain_bin, "plain fuzzer binary");
    ensure_executable_file(mf_bin, "mutforge fuzzer binary");
    auto mf_spec = FrameSpec::load_file(spec_path);
    const std::string mf_spec_sha256 = sha256_file_hex(spec_path);
    fs::create_directories(base_dir);
    {
        const std::string preflight_cwd = target_cwd.empty() ? fs::current_path().lexically_normal().string()
                                                             : fs::absolute(target_cwd).lexically_normal().string();
        std::string pre_reason;
        std::string pre_err;
        if (!preflight_runtime_handshake(
                fs::absolute(mf_bin).lexically_normal().string(), fs::absolute(spec_path).lexically_normal().string(),
                mf_spec_sha256, mf_spec.name, fs::absolute(base_dir / ".mutforge_bench_preflight").lexically_normal(),
                preflight_cwd, pre_reason, pre_err,
                dict_path.empty() ? std::string() : fs::absolute(dict_path).lexically_normal().string())) {
            std::cerr << "bench preflight failed on mutforge engine (" << pre_reason << "): " << pre_err << "\n";
            return 1;
        }
    }

    auto plain_st = run_campaign(plain_opt);
    if (!plain_st.ok) {
        std::cerr << "bench failed on plain engine (" << plain_st.stop_reason << "): " << plain_st.error << "\n";
        return 1;
    }
    auto mf_st = run_campaign(mf_opt);
    if (!mf_st.ok) {
        std::cerr << "bench failed on mutforge engine (" << mf_st.stop_reason << "): " << mf_st.error << "\n";
        return 1;
    }
    if (!plain_st.coverage_ok || !mf_st.coverage_ok) {
        if (!plain_st.coverage_ok) {
            std::cerr << "bench coverage failed on plain engine: " << plain_st.coverage_error << "\n";
        }
        if (!mf_st.coverage_ok) {
            std::cerr << "bench coverage failed on mutforge engine: " << mf_st.coverage_error << "\n";
        }
        std::cerr << "bench aborted: source coverage is required for A/B comparison (ensure llvm-profdata/llvm-cov "
                     "are in PATH and targets were built with -fprofile-instr-generate -fcoverage-mapping)\n";
        return 1;
    }
    if (require_complete_cov && (!plain_st.coverage_complete || !mf_st.coverage_complete)) {
        std::cerr << "bench aborted (--require-complete-coverage): coverage is incomplete on one or both engines "
                     "(plain="
                  << plain_st.coverage_scope << ", mutforge=" << mf_st.coverage_scope << ")\n";
        return 1;
    }

    auto fmt_crashes = [](const CampaignStats& s) -> std::string {
        if (s.undeduplicated_crashes == 0) {
            return std::to_string(s.unique_crashes);
        }
        return std::to_string(s.unique_crashes) + " (+" + std::to_string(s.undeduplicated_crashes) + " undedup)";
    };

    auto pct = [](uint64_t cov, uint64_t tot) -> double {
        return tot == 0 ? 0.0 : (100.0 * static_cast<double>(cov) / static_cast<double>(tot));
    };

    auto fmt_cov_cell = [&](const CampaignStats& s, uint64_t cov, uint64_t tot) -> std::string {
        if (!s.coverage_complete) {
            if (tot > 0 && cov > 0) {
                std::ostringstream oss;
                oss << ">=" << cov << "/" << tot << " (" << std::fixed << std::setprecision(1) << pct(cov, tot)
                    << "%*)";
                return oss.str();
            }
            return "N/A (" + s.coverage_scope + ")";
        }
        std::ostringstream oss;
        oss << cov << "/" << tot << " (" << std::fixed << std::setprecision(1) << pct(cov, tot) << "%)";
        return oss.str();
    };

    if (json_output) {
        auto engine_json = [](const CampaignStats& s) {
            Json j = Json::object();
            j["ok"] = s.ok;
            j["stop_reason"] = s.stop_reason;
            j["elapsed_sec"] = s.elapsed_sec;
            j["time_budget_sec"] = s.time_budget_sec;
            j["hard_timeout_sec"] = s.hard_timeout_sec;
            j["total_runs"] = s.total_runs;
            j["execs_per_sec"] = s.execs_per_sec;
            j["coverage_ok"] = s.coverage_ok;
            j["coverage_complete"] = s.coverage_complete;
            j["coverage_scope"] = s.coverage_scope;
            j["coverage_note"] = s.coverage_note;
            j["crash_files"] = static_cast<uint64_t>(s.crash_files);
            j["new_crash_files"] = static_cast<uint64_t>(s.new_crash_files);
            j["unique_crashes"] = static_cast<uint64_t>(s.unique_crashes);
            j["undeduplicated_crashes"] = static_cast<uint64_t>(s.undeduplicated_crashes);
            j["dedup_complete"] = s.dedup_complete;
            j["coverage"] = s.frontier.to_json();
            return j;
        };

        Json report = Json::object();
        report["schema_version"] = 1;
        Json config = Json::object();
        config["run_dir"] = base_dir.string();
        config["time_budget_sec"] = duration;
        config["initial_seeds"] = static_cast<uint64_t>(plain_st.initial_seeds);
        config["initial_seeds_identical"] = plain_st.initial_seeds == mf_st.initial_seeds;
        config["spec_path"] = spec_path;
        config["spec_sha256"] = mf_spec_sha256;
        config["target_filter"] = path_filter;
        config["plain_binary_sha256"] = sha256_file_hex(plain_bin);
        config["mutforge_binary_sha256"] = sha256_file_hex(mf_bin);
        config["require_complete_coverage"] = require_complete_cov;
        report["configuration"] = std::move(config);

        const bool comparable =
            plain_st.coverage_ok && mf_st.coverage_ok && plain_st.coverage_complete && mf_st.coverage_complete;
        const double plain_branch =
            pct(plain_st.frontier.summary.branches_covered, plain_st.frontier.summary.branches_total);
        const double mf_branch = pct(mf_st.frontier.summary.branches_covered, mf_st.frontier.summary.branches_total);
        const double plain_line = pct(plain_st.frontier.summary.lines_covered, plain_st.frontier.summary.lines_total);
        const double mf_line = pct(mf_st.frontier.summary.lines_covered, mf_st.frontier.summary.lines_total);

        Json comparison = Json::object();
        comparison["coverage_comparable"] = comparable;
        if (comparable) {
            comparison["branch_delta_pp"] = mf_branch - plain_branch;
            comparison["line_delta_pp"] = mf_line - plain_line;
            comparison["branch_winner"] =
                mf_branch > plain_branch ? "mutforge" : (plain_branch > mf_branch ? "plain" : "tie");
            comparison["line_winner"] = mf_line > plain_line ? "mutforge" : (plain_line > mf_line ? "plain" : "tie");
        } else {
            comparison["branch_delta_pp"] = nullptr;
            comparison["line_delta_pp"] = nullptr;
            comparison["branch_winner"] = nullptr;
            comparison["line_winner"] = nullptr;
        }
        report["comparison"] = std::move(comparison);

        Json engines = Json::object();
        engines["plain_libfuzzer"] = engine_json(plain_st);
        engines["mutforge"] = engine_json(mf_st);
        report["engines"] = std::move(engines);
        std::cout << report.dump(2) << "\n";
        return 0;
    }

    std::cout << "Run directory: " << base_dir.string() << " | Budget: " << duration
              << "s | Initial seeds: " << plain_st.initial_seeds << " (identical for both engines)\n";
    if (!is_stdout_tty()) {
        if (!plain_st.coverage_complete) {
            std::cout << "Note (Plain): " << plain_st.coverage_note
                      << " (partial corpus_only: " << plain_st.frontier.summary.branches_covered << "/"
                      << plain_st.frontier.summary.branches_total << " branches, "
                      << plain_st.frontier.summary.lines_covered << "/" << plain_st.frontier.summary.lines_total
                      << " lines)\n";
        }
        if (!mf_st.coverage_complete) {
            std::cout << "Note (MutForge): " << mf_st.coverage_note
                      << " (partial corpus_only: " << mf_st.frontier.summary.branches_covered << "/"
                      << mf_st.frontier.summary.branches_total << " branches, " << mf_st.frontier.summary.lines_covered
                      << "/" << mf_st.frontier.summary.lines_total << " lines)\n";
        }
    }
    if (is_stdout_tty()) {
        auto pad_r = [](std::string s, size_t w) {
            if (s.size() < w) {
                s.append(w - s.size(), ' ');
            }
            return s;
        };
        auto fmt_num = [](double v) {
            std::ostringstream oss;
            oss << std::fixed << std::setprecision(1) << v;
            return oss.str();
        };
        const std::string p_br = fmt_cov_cell(plain_st, plain_st.frontier.summary.branches_covered,
                                              plain_st.frontier.summary.branches_total);
        const std::string p_ln =
            fmt_cov_cell(plain_st, plain_st.frontier.summary.lines_covered, plain_st.frontier.summary.lines_total);
        const std::string m_br =
            fmt_cov_cell(mf_st, mf_st.frontier.summary.branches_covered, mf_st.frontier.summary.branches_total);
        const std::string m_ln =
            fmt_cov_cell(mf_st, mf_st.frontier.summary.lines_covered, mf_st.frontier.summary.lines_total);
        std::cout << "\n  " << pad_r("Engine", 17) << pad_r("Time", 8) << pad_r("Stop", 13) << pad_r("Execs", 11)
                  << pad_r("Branches", 19) << pad_r("Lines", 19) << "Crashes\n";
        std::cout << "  " << std::string(94, '-') << "\n";
        std::cout << "  " << pad_r("Plain LibFuzzer", 17) << pad_r(fmt_num(plain_st.elapsed_sec) + "s", 8)
                  << pad_r(plain_st.stop_reason, 13) << pad_r(std::to_string(plain_st.total_runs), 11)
                  << pad_r(p_br, 19) << pad_r(p_ln, 19) << fmt_crashes(plain_st) << "\n";
        std::cout << "  " << pad_r("MutForge", 17) << pad_r(fmt_num(mf_st.elapsed_sec) + "s", 8)
                  << pad_r(mf_st.stop_reason, 13) << pad_r(std::to_string(mf_st.total_runs), 11) << pad_r(m_br, 19)
                  << pad_r(m_ln, 19) << fmt_crashes(mf_st) << "\n";
        if (!plain_st.coverage_complete || !mf_st.coverage_complete) {
            std::cout << "  * Lower bound from corpus replay (crashing process exited before profraw flush).\n";
        }
        std::cout << "\n";
        return 0;
    }

    std::cout << std::fixed << std::setprecision(1);
    std::cout << "\n| Engine | Elapsed (s) | Stop Reason | Coverage Scope | Execs | Branch Coverage | Line Coverage | "
                 "Unique Crashes |\n";
    std::cout << "| :--- | ---: | :--- | :--- | ---: | ---: | ---: | ---: |\n";
    std::cout << "| Plain LibFuzzer | " << plain_st.elapsed_sec << " | " << plain_st.stop_reason << " | "
              << plain_st.coverage_scope << " | " << plain_st.total_runs << " | "
              << fmt_cov_cell(plain_st, plain_st.frontier.summary.branches_covered,
                              plain_st.frontier.summary.branches_total)
              << " | "
              << fmt_cov_cell(plain_st, plain_st.frontier.summary.lines_covered, plain_st.frontier.summary.lines_total)
              << " | " << fmt_crashes(plain_st) << " |\n";
    std::cout << "| **MutForge** | " << mf_st.elapsed_sec << " | " << mf_st.stop_reason << " | " << mf_st.coverage_scope
              << " | " << mf_st.total_runs << " | "
              << fmt_cov_cell(mf_st, mf_st.frontier.summary.branches_covered, mf_st.frontier.summary.branches_total)
              << " | " << fmt_cov_cell(mf_st, mf_st.frontier.summary.lines_covered, mf_st.frontier.summary.lines_total)
              << " | " << fmt_crashes(mf_st) << " |\n\n";
    return 0;
}

} // namespace mutforge::cli
