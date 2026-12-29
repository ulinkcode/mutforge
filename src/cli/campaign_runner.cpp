#include "campaign.hpp"

#include "../process.hpp"
#include <mutforge/crash_prover.hpp>
#include <mutforge/mutator.hpp>

#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
#include <sstream>
#include <unordered_set>

namespace mutforge::cli {

namespace {

std::optional<uint64_t> parse_stat_value(std::string_view log, std::string_view key) {
    size_t pos = log.rfind(key);
    if (pos == std::string_view::npos) {
        return std::nullopt;
    }
    pos += key.size();
    while (pos < log.size() && (log[pos] == ' ' || log[pos] == ':')) {
        ++pos;
    }
    if (pos >= log.size() || log[pos] < '0' || log[pos] > '9') {
        return std::nullopt;
    }
    uint64_t v = 0;
    while (pos < log.size() && log[pos] >= '0' && log[pos] <= '9') {
        v = v * 10 + static_cast<uint64_t>(log[pos] - '0');
        ++pos;
    }
    return v;
}

void seed_fresh_corpus(const CampaignOptions& opt, const ResolvedCampaign& rc, const fs::path& corpus_dir) {
    if (opt.resume) {
        return; // Never clobber or re-inject initial seeds into an already-evolved resumed corpus.
    }
    if (!rc.abs_input_corpus.empty()) {
        for (const auto& entry : fs::directory_iterator(rc.abs_input_corpus)) {
            if (entry.is_regular_file()) {
                fs::copy_file(entry.path(), corpus_dir / entry.path().filename(), fs::copy_options::overwrite_existing);
            }
        }
    }
    if (rc.auto_seed_count > 0) {
        if (!rc.loaded_spec) {
            throw CliUsageError("--auto-seed requires --spec <spec.json>");
        }
        StructureMutator mut(*rc.loaded_spec);
        for (size_t i = 0; i < rc.auto_seed_count; ++i) {
            auto bytes = mut.generate_bytes(100 + i, rc.loaded_spec->max_frame_size);
            std::string reason;
            if (!validate_sample_strict(*rc.loaded_spec, bytes, &reason)) {
                throw std::runtime_error("auto-seed #" + std::to_string(i) + " failed strict validation: " + reason);
            }
            char fname[32];
            std::snprintf(fname, sizeof(fname), "init_%04zu.bin", i);
            write_bytes_file(corpus_dir / fname, bytes);
        }
    }
}

void triage_campaign_artifacts(const ResolvedCampaign& rc, const fs::path& artifact_dir,
                               const std::unordered_set<std::string>& prior_artifacts, CampaignStats& stats,
                               std::vector<fs::path>& out_artifact_paths) {
    std::unordered_set<std::string> seen_hashes;
    for (const auto& entry : fs::directory_iterator(artifact_dir)) {
        if (!entry.is_regular_file()) {
            continue;
        }
        ++stats.crash_files;
        if (prior_artifacts.find(entry.path().filename().string()) == prior_artifacts.end()) {
            ++stats.new_crash_files;
        }
        out_artifact_paths.push_back(entry.path());
        auto cr = prove_crash(rc.abs_binary, entry.path().string(), 10, rc.target_cwd_abs);
        if (cr.crashed) {
            if (stats.first_crash.empty()) {
                stats.first_crash = entry.path().string();
            }
            if (cr.deduplicated && !cr.stack_hash.empty()) {
                seen_hashes.insert(cr.stack_hash);
            } else {
                ++stats.undeduplicated_crashes;
            }
        }
    }
    stats.unique_crashes = seen_hashes.size();
    stats.dedup_complete = (stats.undeduplicated_crashes == 0);
}

std::vector<std::string> find_nonempty_campaign_profraws(const fs::path& work_dir) {
    std::vector<std::string> files;
    if (!fs::exists(work_dir) || !fs::is_directory(work_dir)) {
        return files;
    }
    for (const auto& entry : fs::directory_iterator(work_dir)) {
        if (!entry.is_regular_file()) {
            continue;
        }
        const std::string name = entry.path().filename().string();
        if (name.rfind("campaign", 0) == 0 && name.size() > 8 && name.compare(name.size() - 8, 8, ".profraw") == 0 &&
            fs::file_size(entry.path()) > 0) {
            files.push_back(entry.path().string());
        }
    }
    std::sort(files.begin(), files.end());
    return files;
}

bool merge_and_analyze_profraws(const fs::path& profdata, const std::vector<std::string>& profraw_inputs,
                                const std::string& abs_binary, uint64_t cov_min_hits, const std::string& path_filter,
                                CampaignStats& stats) {
    const std::string profdata_bin = read_env_or("MUTFORGE_LLVM_PROFDATA", "llvm-profdata");
    std::vector<std::string> merge_argv = {profdata_bin, "merge", "-sparse"};
    for (const auto& p : profraw_inputs) {
        merge_argv.push_back(p);
    }
    merge_argv.push_back("-o");
    merge_argv.push_back(profdata.string());
    auto merge = run_process(merge_argv, {}, 30, true);
    if (merge.launch_failed || merge.exit_code != 0 || !fs::exists(profdata)) {
        stats.coverage_ok = false;
        stats.coverage_complete = false;
        stats.coverage_error = profdata_bin + " merge failed (exit=" + std::to_string(merge.exit_code) +
                               "): " + extract_last_nonempty_line(merge.output);
        std::cerr << "[mutforge] warning: " << stats.coverage_error << "\n";
        return false;
    }

    try {
        FrontierOptions fopts;
        fopts.min_hits = cov_min_hits;
        fopts.top_k = 10;
        fopts.path_filter = path_filter;
        stats.frontier = analyze_profdata(abs_binary, profdata.string(), fopts);
        stats.coverage_ok = true;
        stats.coverage_error.clear();
        return true;
    } catch (const std::exception& e) {
        stats.coverage_ok = false;
        stats.coverage_complete = false;
        stats.coverage_error = std::string("llvm-cov export failed: ") + e.what();
        std::cerr << "[mutforge] warning: " << stats.coverage_error << "\n";
        return false;
    }
}

void collect_campaign_coverage(const CampaignOptions& opt, const ResolvedCampaign& rc, const fs::path& corpus_dir,
                               const std::vector<fs::path>& artifact_paths, CampaignStats& stats) {
    const fs::path abs_work_dir = fs::absolute(opt.work_dir).lexically_normal();
    const fs::path profdata = opt.work_dir / "campaign.profdata";
    std::vector<std::string> profraw_inputs = find_nonempty_campaign_profraws(opt.work_dir);
    uint64_t cov_min_hits = 5;

    if (!profraw_inputs.empty()) {
        const bool ok =
            merge_and_analyze_profraws(profdata, profraw_inputs, rc.abs_binary, cov_min_hits, opt.path_filter, stats);
        if (!ok) {
            return;
        }
        const auto& summary = stats.frontier.summary;
        const bool empty_campaign_cov =
            summary.lines_covered == 0 && summary.branches_covered == 0 && stats.total_runs > 0;
        if (!empty_campaign_cov) {
            stats.coverage_scope = "campaign";
            stats.coverage_complete = true;
            return;
        }
        // In multi-job crash_found runs, worker processes may die before flushing LLVM profiles
        // while the coordinator still writes a non-empty .profraw with zero executed counters.
        profraw_inputs.clear();
        stats.coverage_ok = false;
        stats.coverage_complete = false;
        stats.frontier = FrontierReport{};
    }

    const fs::path replay_profraw = abs_work_dir / "replay.profraw";
    const fs::path abs_corpus_dir = fs::absolute(corpus_dir).lexically_normal();
    auto replay = run_process({rc.abs_binary, "-runs=0", abs_corpus_dir.string()},
                              {{"LLVM_PROFILE_FILE", replay_profraw.string()}, {"ASAN_OPTIONS", "detect_leaks=0"}}, 30,
                              true, true, {}, rc.target_cwd_abs);
    if (!replay.launch_failed && fs::exists(replay_profraw) && fs::file_size(replay_profraw) > 0) {
        profraw_inputs.push_back(replay_profraw.string());
        cov_min_hits = 1;
    }
    size_t art_flushed = 0;
    for (size_t ai = 0; ai < artifact_paths.size(); ++ai) {
        const fs::path art_profraw = abs_work_dir / ("replay_art_" + std::to_string(ai) + ".profraw");
        (void)run_process(
            {rc.abs_binary, fs::absolute(artifact_paths[ai]).lexically_normal().string()},
            {{"LLVM_PROFILE_FILE", art_profraw.string()}, {"ASAN_OPTIONS", "detect_leaks=0:abort_on_error=0"}}, 10,
            true, true, {}, rc.target_cwd_abs);
        if (fs::exists(art_profraw) && fs::file_size(art_profraw) > 0) {
            profraw_inputs.push_back(art_profraw.string());
            ++art_flushed;
        }
    }
    if (artifact_paths.empty()) {
        stats.coverage_scope = profraw_inputs.empty() ? "none" : "corpus_only";
        stats.coverage_complete = !profraw_inputs.empty();
    } else if (art_flushed == artifact_paths.size()) {
        stats.coverage_scope = "corpus_and_artifacts";
        stats.coverage_complete = true;
    } else {
        stats.coverage_scope = profraw_inputs.empty() ? "none" : "corpus_only";
        stats.coverage_complete = false;
        stats.coverage_note = "crashing process exited before LLVM profile flush; coverage reflects corpus replay "
                              "only and excludes " +
                              std::to_string(artifact_paths.size() - art_flushed) + " crashing artifact(s)";
    }

    if (profraw_inputs.empty()) {
        std::error_code ec;
        fs::remove(profdata, ec);
        stats.coverage_ok = false;
        stats.coverage_complete = false;
        stats.coverage_scope = "none";
        stats.coverage_error = "no LLVM profile data produced (binary may lack -fcoverage-mapping)";
        return;
    }

    (void)merge_and_analyze_profraws(profdata, profraw_inputs, rc.abs_binary, cov_min_hits, opt.path_filter, stats);
}

} // namespace

bool verify_handshake_json(const fs::path& hs_path, const std::string& expected_nonce,
                           const std::string& expected_spec_sha256, const std::string& expected_spec_name) {
    if (!fs::exists(hs_path)) {
        return false;
    }
    std::ifstream ifs(hs_path);
    if (!ifs) {
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    try {
        Json j = Json::parse(oss.str());
        if (!j.is_object()) {
            return false;
        }
        const auto* ready = j.find("ready");
        const auto* nonce = j.find("nonce");
        const auto* sh = j.find("spec_sha256");
        const auto* sn = j.find("spec_name");
        return ready && ready->is_bool() && ready->as_bool() && nonce && nonce->is_string() &&
               nonce->as_string() == expected_nonce && sh && sh->is_string() &&
               sh->as_string() == expected_spec_sha256 && sn && sn->is_string() &&
               sn->as_string() == expected_spec_name;
    } catch (...) {
        return false;
    }
}

bool preflight_runtime_handshake(const std::string& bin_path, const std::string& spec_path,
                                 const std::string& spec_sha256, const std::string& spec_name,
                                 const fs::path& probe_hs_path, const std::string& target_cwd, std::string& out_reason,
                                 std::string& out_error, const std::string& dict_path) {
    std::error_code ec;
    fs::remove(probe_hs_path, ec);
    const std::string nonce = generate_nonce_hex();
    std::vector<std::pair<std::string, std::string>> probe_env = {
        {"MUTFORGE_SPEC", spec_path},
        {"MUTFORGE_HANDSHAKE_FILE", probe_hs_path.string()},
        {"MUTFORGE_HANDSHAKE_NONCE", nonce},
        {"ASAN_OPTIONS", "detect_leaks=0:abort_on_error=0"},
    };
    if (!dict_path.empty()) {
        probe_env.emplace_back("MUTFORGE_DICT", dict_path);
    }
    auto probe = run_process({bin_path, "-runs=0"}, probe_env, 10, true, true, {}, target_cwd);
    const bool ok = verify_handshake_json(probe_hs_path, nonce, spec_sha256, spec_name);
    fs::remove(probe_hs_path, ec);
    if (ok) {
        return true;
    }
    if (probe.launch_failed) {
        out_reason = "launch_error";
        out_error = probe.launch_error.empty() ? ("failed to execute fuzzer binary: " + bin_path) : probe.launch_error;
    } else if (probe.output.find("[mutforge_rt] fatal:") != std::string::npos) {
        out_reason = "runtime_error";
        out_error = "MutForge runtime aborted during startup probe: " + extract_last_nonempty_line(probe.output);
    } else {
        out_reason = "runtime_not_loaded";
        out_error = "fast startup probe failed: '" + bin_path +
                    "' did not load mutforge_fuzzer_rt for MUTFORGE_SPEC (did you pass a plain LibFuzzer binary or "
                    "forget to link mutforge::fuzzer_rt?)";
    }
    return false;
}

std::optional<std::string> locate_afl_mutator_lib() {
    if (const char* env_lib = std::getenv("MUTFORGE_AFL_LIB"); env_lib && *env_lib) {
        if (fs::exists(env_lib) && fs::is_regular_file(env_lib)) {
            return fs::absolute(env_lib).lexically_normal().string();
        }
        return std::nullopt;
    }
    char exe_buf[4096];
    bool have_exe = false;
#ifdef __APPLE__
    uint32_t exe_size = static_cast<uint32_t>(sizeof(exe_buf));
    have_exe = (_NSGetExecutablePath(exe_buf, &exe_size) == 0);
#else
    const ssize_t n = ::readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1);
    if (n > 0) {
        exe_buf[n] = '\0';
        have_exe = true;
    }
#endif
    if (have_exe) {
        const fs::path exe_dir = fs::path(exe_buf).parent_path();
        const fs::path candidates[] = {
            exe_dir / "libmutforge_afl.so",           exe_dir / "../lib/libmutforge_afl.so",
            exe_dir / "../lib64/libmutforge_afl.so",  exe_dir / "libmutforge_afl.dylib",
            exe_dir / "../lib/libmutforge_afl.dylib", exe_dir / "../lib64/libmutforge_afl.dylib",
        };
        for (const auto& c : candidates) {
            if (fs::exists(c) && fs::is_regular_file(c)) {
                return fs::absolute(c).lexically_normal().string();
            }
        }
    }
    return std::nullopt;
}

std::optional<uint64_t> parse_kv_uint(std::string_view text, std::string_view key) {
    size_t line_start = 0;
    while (line_start < text.size()) {
        size_t line_end = text.find('\n', line_start);
        if (line_end == std::string_view::npos) {
            line_end = text.size();
        }
        std::string_view line = text.substr(line_start, line_end - line_start);
        line_start = line_end + 1;
        const size_t colon = line.find(':');
        if (colon == std::string_view::npos) {
            continue;
        }
        if (trim_copy(line.substr(0, colon)) != key) {
            continue;
        }
        const std::string val = trim_copy(line.substr(colon + 1));
        uint64_t out = 0;
        size_t digits = 0;
        while (digits < val.size() && val[digits] >= '0' && val[digits] <= '9') {
            out = out * 10 + static_cast<uint64_t>(val[digits] - '0');
            ++digits;
        }
        if (digits > 0) {
            return out;
        }
        return std::nullopt;
    }
    return std::nullopt;
}

std::optional<double> parse_kv_double(std::string_view text, std::string_view key) {
    size_t line_start = 0;
    while (line_start < text.size()) {
        size_t line_end = text.find('\n', line_start);
        if (line_end == std::string_view::npos) {
            line_end = text.size();
        }
        std::string_view line = text.substr(line_start, line_end - line_start);
        line_start = line_end + 1;
        const size_t colon = line.find(':');
        if (colon == std::string_view::npos) {
            continue;
        }
        if (trim_copy(line.substr(0, colon)) != key) {
            continue;
        }
        const std::string val = trim_copy(line.substr(colon + 1));
        try {
            return std::stod(val);
        } catch (...) {
            return std::nullopt;
        }
    }
    return std::nullopt;
}

CampaignStats run_aflpp_campaign(const CampaignOptions& opt, ResolvedCampaign& rc) {
    CampaignStats stats;
    stats.engine = "aflpp";
    stats.run_dir = opt.work_dir.string();
    stats.time_budget_sec = opt.duration_sec;

    const fs::path abs_work_dir = fs::absolute(opt.work_dir).lexically_normal();
    const fs::path corpus_dir = opt.work_dir / "corpus";
    const fs::path artifact_dir = opt.work_dir / "artifacts";
    const fs::path afl_out_dir = opt.work_dir / "afl_out";
    const fs::path handshake_file = opt.work_dir / ".mutforge_rt_handshake";
    const fs::path manifest_path = opt.work_dir / "run.json";
    const fs::path abs_corpus_dir = abs_work_dir / "corpus";
    const fs::path abs_afl_out_dir = abs_work_dir / "afl_out";
    const fs::path abs_handshake_file = abs_work_dir / ".mutforge_rt_handshake";

    std::string afl_lib_path;
    if (!rc.abs_spec.empty() && rc.loaded_spec) {
        auto found = locate_afl_mutator_lib();
        if (!found) {
            stats.ok = false;
            stats.stop_reason = "runtime_not_loaded";
            stats.error = "could not locate libmutforge_afl.so for --engine aflpp --spec (set MUTFORGE_AFL_LIB)";
            return stats;
        }
        afl_lib_path = *found;
    }

    fs::create_directories(corpus_dir);
    fs::create_directories(artifact_dir);
    fs::create_directories(afl_out_dir);

    seed_fresh_corpus(opt, rc, corpus_dir);
    for (const auto& entry : fs::directory_iterator(corpus_dir)) {
        if (entry.is_regular_file()) {
            ++stats.initial_seeds;
        }
    }
    if (!opt.resume && stats.initial_seeds == 0) {
        stats.ok = false;
        stats.stop_reason = "empty_corpus";
        stats.error = "AFL++ requires a non-empty initial corpus; pass --corpus <dir> or --spec <spec.json>";
        return stats;
    }

    const std::string corpus_sha256_at_start = hash_directory_sha256(corpus_dir);
    std::unordered_set<std::string> prior_artifacts;
    for (const auto& entry : fs::directory_iterator(artifact_dir)) {
        if (entry.is_regular_file()) {
            prior_artifacts.insert(entry.path().filename().string());
        }
    }

    if (!opt.resume) {
        rc.manifest = build_run_manifest(opt, rc, corpus_sha256_at_start);
        write_text_file(manifest_path.string(), rc.manifest.dump(2) + "\n");
    }
    stats.manifest_path = manifest_path.string();

    {
        std::error_code ec;
        fs::remove(handshake_file, ec);
    }

    const std::string afl_bin = read_env_or("MUTFORGE_AFL_FUZZ", "afl-fuzz");
    const std::string campaign_nonce = generate_nonce_hex();

    std::vector<std::pair<std::string, std::string>> env = {
        {"AFL_SKIP_CPUFREQ", "1"},
        {"AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES", "1"},
        {"AFL_NO_UI", "1"},
        {"AFL_NO_AFFINITY", "1"},
        {"ASAN_OPTIONS", "detect_leaks=0:symbolize=0:abort_on_error=1:allocator_may_return_null=1"},
        {"UBSAN_OPTIONS", "halt_on_error=1:abort_on_error=1:symbolize=0"},
    };
    if (opt.resume) {
        env.emplace_back("AFL_AUTORESUME", "1");
    }
    if (!rc.abs_spec.empty()) {
        env.emplace_back("AFL_CUSTOM_MUTATOR_LIBRARY", afl_lib_path);
        env.emplace_back("MUTFORGE_SPEC", rc.abs_spec);
        env.emplace_back("MUTFORGE_HANDSHAKE_FILE", abs_handshake_file.string());
        env.emplace_back("MUTFORGE_HANDSHAKE_NONCE", campaign_nonce);
        if (!rc.abs_dict.empty()) {
            env.emplace_back("MUTFORGE_DICT", rc.abs_dict);
        }
        if (!opt.overlay_path.empty()) {
            env.emplace_back("MUTFORGE_OVERLAY", fs::absolute(opt.overlay_path).lexically_normal().string());
        }
        if (!opt.stats_out_path.empty()) {
            env.emplace_back("MUTFORGE_STATS_OUT", fs::absolute(opt.stats_out_path).lexically_normal().string());
        }
        if (rc.afl_only) {
            env.emplace_back("AFL_CUSTOM_MUTATOR_ONLY", "1");
        }
    }

    std::vector<std::string> argv = {
        afl_bin,
        "-V",
        std::to_string(opt.duration_sec),
        "-i",
        opt.resume ? std::string("-") : abs_corpus_dir.string(),
        "-o",
        abs_afl_out_dir.string(),
    };
    if (!rc.abs_dict.empty()) {
        argv.push_back("-x");
        argv.push_back(rc.abs_dict);
    }
    argv.push_back("--");
    argv.push_back(rc.abs_binary);
    if (rc.target_args.empty()) {
        argv.push_back("@@");
    } else {
        for (const auto& a : rc.target_args) {
            argv.push_back(a);
        }
    }

    const int hard_timeout_sec = opt.duration_sec + 30;
    stats.hard_timeout_sec = hard_timeout_sec;

    const std::string run_started_utc = current_utc_iso8601();
    std::cerr << "[mutforge] running AFL++ (" << afl_bin << ") on " << rc.abs_binary << " (budget=" << opt.duration_sec
              << "s, initial_seeds=" << stats.initial_seeds << ", out=" << opt.work_dir.string() << ")...\n";

    const double t0 = monotonic_sec();
    auto proc = run_process(argv, env, hard_timeout_sec, true, true, {}, rc.target_cwd_abs);
    const double t1 = monotonic_sec();

    stats.elapsed_sec = t1 - t0;
    stats.exit_code = proc.exit_code;
    stats.term_signal = proc.term_signal;
    write_text_file((opt.work_dir / "fuzzer.log").string(), proc.output);

    // Parse <afl_out>/default/fuzzer_stats if produced.
    const fs::path stats_path = afl_out_dir / "default" / "fuzzer_stats";
    bool has_afl_stats = false;
    if (fs::exists(stats_path)) {
        std::ifstream ifs(stats_path);
        std::ostringstream oss;
        oss << ifs.rdbuf();
        const std::string text = oss.str();
        if (auto execs = parse_kv_uint(text, "execs_done")) {
            stats.total_runs = *execs;
            has_afl_stats = true;
        }
        if (auto eps = parse_kv_double(text, "execs_per_sec")) {
            stats.execs_per_sec = static_cast<uint64_t>(*eps);
        }
        if (auto cvg = parse_kv_double(text, "bitmap_cvg")) {
            stats.bitmap_cvg_percent = *cvg;
        }
    }

    // Mirror AFL++ crash artifacts into managed artifacts/ directory for unified triage.
    const fs::path afl_crashes_dir = afl_out_dir / "default" / "crashes";
    if (fs::exists(afl_crashes_dir) && fs::is_directory(afl_crashes_dir)) {
        for (const auto& entry : fs::directory_iterator(afl_crashes_dir)) {
            if (!entry.is_regular_file()) {
                continue;
            }
            const std::string fname = entry.path().filename().string();
            if (fname == "README.txt") {
                continue;
            }
            std::error_code ec;
            fs::copy_file(entry.path(), artifact_dir / fname, fs::copy_options::overwrite_existing, ec);
        }
    }

    std::vector<fs::path> artifact_paths;
    triage_campaign_artifacts(rc, artifact_dir, prior_artifacts, stats, artifact_paths);

    if (!rc.abs_spec.empty() && rc.loaded_spec) {
        stats.runtime_verified =
            verify_handshake_json(handshake_file, campaign_nonce, rc.spec_sha256, rc.loaded_spec->name);
    }

    if (proc.launch_failed) {
        stats.ok = false;
        stats.stop_reason = "launch_error";
        stats.error = proc.launch_error.empty() ? ("failed to execute afl-fuzz: " + afl_bin) : proc.launch_error;
    } else if (!rc.abs_spec.empty() && !stats.runtime_verified) {
        stats.ok = false;
        stats.stop_reason = "runtime_not_loaded";
        stats.error = "MUTFORGE_SPEC was provided for --engine aflpp, but libmutforge_afl did not emit a valid "
                      "runtime handshake (nonce/spec_sha256 mismatch)";
    } else if (proc.timed_out) {
        stats.ok = false;
        stats.stop_reason = "hard_timeout";
        stats.error = "afl-fuzz exceeded hard timeout (" + std::to_string(hard_timeout_sec) + "s)";
    } else if (stats.unique_crashes > 0 || stats.undeduplicated_crashes > 0) {
        stats.ok = true;
        stats.stop_reason = "crash_found";
    } else if (has_afl_stats && proc.exit_code == 0 && proc.term_signal == 0) {
        stats.ok = true;
        stats.stop_reason = "time_budget";
    } else if (!has_afl_stats) {
        stats.ok = false;
        stats.stop_reason = "no_fuzzer_stats";
        stats.error = "afl-fuzz did not produce default/fuzzer_stats (exit=" + std::to_string(proc.exit_code) +
                      ", signal=" + std::to_string(proc.term_signal) + ")";
        const std::string tail = extract_last_nonempty_line(proc.output);
        if (!tail.empty()) {
            stats.error += "; last output: " + tail;
        }
    } else {
        stats.ok = false;
        stats.stop_reason = proc.term_signal != 0 ? "signal" : "nonzero_exit";
        stats.error = "afl-fuzz ended unexpectedly (exit=" + std::to_string(proc.exit_code) +
                      ", signal=" + std::to_string(proc.term_signal) + ")";
    }

    append_run_record(rc.manifest, manifest_path, opt, rc, stats, run_started_utc, corpus_sha256_at_start);
    std::cerr << "[mutforge] AFL++ finished in " << std::fixed << std::setprecision(2) << stats.elapsed_sec
              << "s (execs=" << stats.total_runs << ", stop_reason=" << stats.stop_reason
              << ", unique_crashes=" << stats.unique_crashes << ")\n";
    return stats;
}

CampaignStats run_campaign(const CampaignOptions& opt) {
    CampaignStats stats;
    stats.run_dir = opt.work_dir.string();
    stats.time_budget_sec = opt.duration_sec;

    ResolvedCampaign rc = resolve_and_validate_campaign(opt);
    stats.engine = rc.engine;
    if (rc.engine == "aflpp") {
        return run_aflpp_campaign(opt, rc);
    }

    const fs::path abs_work_dir = fs::absolute(opt.work_dir).lexically_normal();
    const fs::path corpus_dir = opt.work_dir / "corpus";
    const fs::path artifact_dir = opt.work_dir / "artifacts";
    const fs::path job_log_dir = opt.work_dir / "job_logs";
    const fs::path handshake_file = opt.work_dir / ".mutforge_rt_handshake";
    const fs::path manifest_path = opt.work_dir / "run.json";
    const fs::path abs_job_log_dir = abs_work_dir / "job_logs";
    const fs::path abs_corpus_dir = abs_work_dir / "corpus";
    const fs::path abs_artifact_dir = abs_work_dir / "artifacts";
    const fs::path abs_handshake_file = abs_work_dir / ".mutforge_rt_handshake";

    fs::create_directories(corpus_dir);
    fs::create_directories(artifact_dir);
    fs::create_directories(job_log_dir);

    // Stage 1: Fast pre-flight handshake probe (~15ms) BEFORE creating run.json or spending fuzzing budget.
    if (!rc.abs_spec.empty() && rc.loaded_spec) {
        std::string pre_reason;
        std::string pre_err;
        if (!preflight_runtime_handshake(rc.abs_binary, rc.abs_spec, rc.spec_sha256, rc.loaded_spec->name,
                                         abs_handshake_file, rc.target_cwd_abs, pre_reason, pre_err, rc.abs_dict)) {
            stats.ok = false;
            stats.runtime_verified = false;
            stats.stop_reason = pre_reason;
            stats.error = pre_err;
            return stats;
        }
    }

    // Prepare clean per-invocation job_logs and stale profraws after preflight passes.
    {
        std::error_code ec;
        fs::remove_all(job_log_dir, ec);
        fs::create_directories(job_log_dir);
        fs::remove(handshake_file, ec);
        clear_profraw_files(opt.work_dir);
    }

    seed_fresh_corpus(opt, rc, corpus_dir);

    for (const auto& entry : fs::directory_iterator(corpus_dir)) {
        if (entry.is_regular_file()) {
            ++stats.initial_seeds;
        }
    }
    const std::string corpus_sha256_at_start = hash_directory_sha256(corpus_dir);

    std::unordered_set<std::string> prior_artifacts;
    for (const auto& entry : fs::directory_iterator(artifact_dir)) {
        if (entry.is_regular_file()) {
            prior_artifacts.insert(entry.path().filename().string());
        }
    }

    if (!opt.resume) {
        rc.manifest = build_run_manifest(opt, rc, corpus_sha256_at_start);
        write_text_file(manifest_path.string(), rc.manifest.dump(2) + "\n");
    }
    stats.manifest_path = manifest_path.string();

    // Stage 2: Execute LibFuzzer campaign.
    // Use per-PID profile pattern for multi-job runs so parallel workers never corrupt each other's .profraw files.
    const std::string profraw_pattern = (rc.effective_jobs > 1) ? (abs_work_dir / "campaign_%p.profraw").string()
                                                                : (abs_work_dir / "campaign.profraw").string();
    const std::string campaign_nonce = generate_nonce_hex();

    std::vector<std::pair<std::string, std::string>> env = {
        {"LLVM_PROFILE_FILE", profraw_pattern},
        {"ASAN_OPTIONS", "detect_leaks=0:symbolize=1:abort_on_error=0"},
        {"UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1"},
    };
    if (!rc.abs_spec.empty()) {
        env.emplace_back("MUTFORGE_SPEC", rc.abs_spec);
        env.emplace_back("MUTFORGE_HANDSHAKE_FILE", abs_handshake_file.string());
        env.emplace_back("MUTFORGE_HANDSHAKE_NONCE", campaign_nonce);
        if (!rc.abs_dict.empty()) {
            env.emplace_back("MUTFORGE_DICT", rc.abs_dict);
        }
        if (!opt.overlay_path.empty()) {
            env.emplace_back("MUTFORGE_OVERLAY", fs::absolute(opt.overlay_path).lexically_normal().string());
        }
        if (!opt.stats_out_path.empty()) {
            env.emplace_back("MUTFORGE_STATS_OUT", fs::absolute(opt.stats_out_path).lexically_normal().string());
        }
    }

    std::vector<std::string> argv = {
        rc.abs_binary,
        "-max_total_time=" + std::to_string(opt.duration_sec),
        "-artifact_prefix=" + abs_artifact_dir.string() + "/",
        "-print_final_stats=1",
    };
    if (!rc.abs_dict.empty()) {
        argv.push_back("-dict=" + rc.abs_dict);
    }
    if (rc.effective_jobs > 1) {
        argv.push_back("-jobs=" + std::to_string(rc.effective_jobs));
    }
    if (rc.configured_workers > 0) {
        argv.push_back("-workers=" + std::to_string(rc.configured_workers));
    }
    for (const auto& extra : rc.canonical_extra_args) {
        argv.push_back(extra);
    }
    argv.push_back(abs_corpus_dir.string());

    const int timeout_workers = rc.configured_workers > 0 ? rc.configured_workers : 1;
    const int waves = (rc.effective_jobs + timeout_workers - 1) / timeout_workers;
    const int hard_timeout_sec = waves * opt.duration_sec + std::max(20, waves * 5 + 15);
    stats.hard_timeout_sec = hard_timeout_sec;

    const fs::path multi_job_log_source = fs::path(rc.target_cwd_abs);
    if (rc.effective_jobs > 1 && multi_job_log_source.lexically_normal() != abs_job_log_dir.lexically_normal()) {
        for (int j = 0; j < rc.effective_jobs; ++j) {
            const fs::path existing = multi_job_log_source / ("fuzz-" + std::to_string(j) + ".log");
            if (fs::exists(existing)) {
                throw std::runtime_error("target working directory already contains LibFuzzer job log '" +
                                         existing.string() + "'; move it before using --target-cwd with multi-job");
            }
        }
    }

    const std::string run_started_utc = current_utc_iso8601();
    std::cerr << "[mutforge] running " << rc.abs_binary << " (budget=" << opt.duration_sec
              << "s, jobs=" << rc.effective_jobs << ", workers="
              << (rc.configured_workers > 0 ? std::to_string(rc.configured_workers) : std::string("auto"))
              << ", initial_seeds=" << stats.initial_seeds << ", out=" << opt.work_dir.string() << ")...\n";

    const double t0 = monotonic_sec();
    double last_progress_t = t0;
    constexpr size_t kMaxFuzzerLogBytes = 2ULL * 1024ULL * 1024ULL;
    std::string fuzzer_log;
    std::string pending_line;

    auto proc = run_process(
        argv, env, hard_timeout_sec, true, true,
        [&](std::string_view chunk) {
            if (chunk.size() >= kMaxFuzzerLogBytes) {
                fuzzer_log.assign(chunk.substr(chunk.size() - kMaxFuzzerLogBytes));
            } else {
                if (fuzzer_log.size() + chunk.size() > kMaxFuzzerLogBytes) {
                    const size_t drop = (fuzzer_log.size() + chunk.size()) - kMaxFuzzerLogBytes;
                    fuzzer_log.erase(0, drop);
                }
                fuzzer_log.append(chunk);
            }

            pending_line.append(chunk);
            size_t nl = 0;
            while ((nl = pending_line.find('\n')) != std::string::npos) {
                std::string line = pending_line.substr(0, nl);
                pending_line.erase(0, nl + 1);
                if (!line.empty() && line[0] == '#') {
                    const double now = monotonic_sec();
                    if (now - last_progress_t >= 2.0) {
                        std::cerr << "[mutforge] " << line << "\n";
                        last_progress_t = now;
                    }
                }
            }
            if (pending_line.size() > 4096) {
                pending_line.erase(0, pending_line.size() - 1024);
            }
        },
        rc.target_cwd_abs);
    const double t1 = monotonic_sec();

    stats.elapsed_sec = t1 - t0;
    stats.exit_code = proc.exit_code;
    stats.term_signal = proc.term_signal;

    const auto parsed_runs = parse_stat_value(fuzzer_log, "stat::number_of_executed_units:");
    const auto parsed_eps = parse_stat_value(fuzzer_log, "stat::average_exec_per_sec:");
    stats.total_runs = parsed_runs.value_or(0);
    stats.execs_per_sec = parsed_eps.value_or(0);

    bool multi_job_stats_ok = false;
    std::string multi_job_stats_error;
    if (rc.effective_jobs > 1) {
        uint64_t summed_runs = 0;
        std::vector<std::string> missing_jobs;
        for (int j = 0; j < rc.effective_jobs; ++j) {
            const fs::path log_name = "fuzz-" + std::to_string(j) + ".log";
            const fs::path jlog = multi_job_log_source / log_name;
            if (!fs::exists(jlog)) {
                missing_jobs.push_back(std::to_string(j));
                continue;
            }
            std::ifstream jfs(jlog);
            std::ostringstream jss;
            jss << jfs.rdbuf();
            const std::string txt = jss.str();
            if (auto jr = parse_stat_value(txt, "stat::number_of_executed_units:")) {
                summed_runs += *jr;
            } else {
                missing_jobs.push_back(std::to_string(j) + "(no stats)");
            }
            move_file_cross_device(jlog, job_log_dir / log_name);
        }
        stats.total_runs = summed_runs;
        if (stats.elapsed_sec > 0.0) {
            stats.execs_per_sec = static_cast<uint64_t>(static_cast<double>(stats.total_runs) / stats.elapsed_sec);
        }
        if (missing_jobs.empty()) {
            multi_job_stats_ok = true;
        } else {
            multi_job_stats_error = "multi-job stats incomplete; missing/unparseable job logs: ";
            for (size_t k = 0; k < missing_jobs.size(); ++k) {
                if (k) {
                    multi_job_stats_error += ", ";
                }
                multi_job_stats_error += missing_jobs[k];
            }
        }
    }
    write_text_file((opt.work_dir / "fuzzer.log").string(), fuzzer_log);

    // Stage 3: Triage crash artifacts & classify outcome (fail-closed).
    std::vector<fs::path> artifact_paths;
    triage_campaign_artifacts(rc, artifact_dir, prior_artifacts, stats, artifact_paths);

    if (!rc.abs_spec.empty() && rc.loaded_spec) {
        stats.runtime_verified =
            verify_handshake_json(handshake_file, campaign_nonce, rc.spec_sha256, rc.loaded_spec->name);
    }

    const bool has_rt_fatal = fuzzer_log.find("[mutforge_rt] fatal:") != std::string::npos;
    const bool has_fuzzer_evidence = (rc.effective_jobs > 1) ? multi_job_stats_ok : parsed_runs.has_value();
    if (proc.launch_failed) {
        stats.ok = false;
        stats.stop_reason = "launch_error";
        stats.error =
            proc.launch_error.empty() ? ("failed to execute fuzzer binary: " + rc.abs_binary) : proc.launch_error;
    } else if (has_rt_fatal) {
        stats.ok = false;
        stats.stop_reason = "runtime_error";
        stats.error = "MutForge runtime aborted: " + extract_last_nonempty_line(fuzzer_log);
    } else if (!rc.abs_spec.empty() && !stats.runtime_verified) {
        stats.ok = false;
        stats.stop_reason = "runtime_not_loaded";
        stats.error = "MUTFORGE_SPEC was provided, but '" + rc.abs_binary +
                      "' did not produce a valid campaign runtime handshake (nonce/spec_sha256 mismatch)";
    } else if (proc.timed_out) {
        stats.ok = false;
        stats.stop_reason = "hard_timeout";
        stats.error = "fuzzer process exceeded hard timeout (" + std::to_string(hard_timeout_sec) + "s)";
    } else if (stats.unique_crashes > 0 || stats.undeduplicated_crashes > 0) {
        stats.ok = true;
        stats.stop_reason = "crash_found";
    } else if (has_fuzzer_evidence && proc.exit_code == 0 && proc.term_signal == 0) {
        stats.ok = true;
        stats.stop_reason = "time_budget";
    } else if (!has_fuzzer_evidence) {
        stats.ok = false;
        stats.stop_reason = "no_fuzzer_stats";
        stats.error = "target did not emit LibFuzzer execution stats (is it a LibFuzzer binary? exit=" +
                      std::to_string(proc.exit_code) + ", signal=" + std::to_string(proc.term_signal) + ")";
        if (!multi_job_stats_error.empty()) {
            stats.error += "; " + multi_job_stats_error;
        }
        const std::string tail = extract_last_nonempty_line(fuzzer_log);
        if (!tail.empty()) {
            stats.error += "; last output: " + tail;
        }
    } else if (proc.term_signal != 0) {
        stats.ok = false;
        stats.stop_reason = "signal";
        stats.error = "fuzzer terminated by signal " + std::to_string(proc.term_signal) + " without crash artifact";
    } else {
        stats.ok = false;
        stats.stop_reason = "nonzero_exit";
        stats.error = "fuzzer exited with code " + std::to_string(proc.exit_code) + " without a verified crash";
    }

    // Stage 4: Collect source-based coverage & update manifest history.
    if (stats.ok) {
        collect_campaign_coverage(opt, rc, corpus_dir, artifact_paths, stats);
    }

    append_run_record(rc.manifest, manifest_path, opt, rc, stats, run_started_utc, corpus_sha256_at_start);

    std::cerr << "[mutforge] finished in " << std::fixed << std::setprecision(2) << stats.elapsed_sec
              << "s (execs=" << stats.total_runs << ", stop_reason=" << stats.stop_reason
              << ", coverage_scope=" << stats.coverage_scope << ", unique_crashes=" << stats.unique_crashes << ")\n";
    return stats;
}

} // namespace mutforge::cli
