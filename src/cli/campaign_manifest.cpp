#include "campaign.hpp"

#include <mutforge/checksum.hpp>

#include <algorithm>
#include <fstream>
#include <sstream>

namespace mutforge::cli {

namespace {

Json current_mutator_env_json(std::string_view engine) {
    Json m = Json::object();
    m["MUTFORGE_BAD_LENGTH_PCT"] = read_env_or("MUTFORGE_BAD_LENGTH_PCT", "3");
    m["MUTFORGE_BAD_CHECKSUM_PCT"] = read_env_or("MUTFORGE_BAD_CHECKSUM_PCT", "3");
    m["MUTFORGE_RAW_FALLBACK_PCT"] = read_env_or("MUTFORGE_RAW_FALLBACK_PCT", "5");
    if (engine == "aflpp") {
        m["MUTFORGE_AFL_HAVOC_PCT"] = read_env_or("MUTFORGE_AFL_HAVOC_PCT", "50");
    }
    return m;
}

Json string_vec_to_json(const std::vector<std::string>& v) {
    Json arr = Json::array();
    for (const auto& s : v) {
        arr.as_array().push_back(s);
    }
    return arr;
}

std::string json_str_or(const Json& obj, std::string_view key, std::string_view def = "") {
    if (const auto* v = obj.find(key); v && v->is_string()) {
        return v->as_string();
    }
    return std::string(def);
}

bool parse_positive_flag_value(std::string_view arg, std::string_view prefix, int& out) {
    if (arg.size() <= prefix.size() || arg.substr(0, prefix.size()) != prefix) {
        return false;
    }
    const std::string value(arg.substr(prefix.size()));
    size_t used = 0;
    try {
        int parsed = std::stoi(value, &used);
        if (used == value.size() && parsed >= 1) {
            out = parsed;
            return true;
        }
    } catch (...) {
    }
    return false;
}

struct NormalizedArgs {
    int jobs = 1;
    int workers = 0;
    bool jobs_from_args = false;
    bool workers_from_args = false;
    std::string dict_path;
    std::vector<std::string> remaining_sorted;
};

NormalizedArgs normalize_fuzzer_args(const CampaignOptions& opt) {
    NormalizedArgs n;
    n.jobs = std::max(1, opt.jobs);
    n.workers = std::max(0, opt.workers);
    n.jobs_from_args = opt.jobs_explicit;
    n.workers_from_args = opt.workers_explicit;
    n.dict_path = opt.dict_path;

    constexpr std::string_view kDictPrefix = "-dict=";
    constexpr std::string_view kJobsPrefix = "-jobs=";
    constexpr std::string_view kWorkersPrefix = "-workers=";

    for (const auto& a : opt.extra_fuzzer_args) {
        int val = 0;
        if (parse_positive_flag_value(a, kJobsPrefix, val)) {
            n.jobs = val;
            n.jobs_from_args = true;
            continue;
        }
        if (parse_positive_flag_value(a, kWorkersPrefix, val)) {
            n.workers = val;
            n.workers_from_args = true;
            continue;
        }
        if (a.size() > kDictPrefix.size() && std::string_view(a).substr(0, kDictPrefix.size()) == kDictPrefix) {
            n.dict_path = a.substr(kDictPrefix.size());
            continue;
        }
        n.remaining_sorted.push_back(a);
    }
    std::sort(n.remaining_sorted.begin(), n.remaining_sorted.end());
    return n;
}

// Legacy v2/v3 manifests stored -jobs=, -workers=, -dict= inside extra_fuzzer_args.
// Canonicalize recorded args the same way so resuming older manifests works seamlessly.
std::vector<std::string> canonicalize_recorded_extra_args(const Json& prev) {
    std::vector<std::string> out;
    const auto* arr = prev.find("extra_fuzzer_args");
    if (!arr || !arr->is_array()) {
        return out;
    }
    for (const auto& item : arr->as_array()) {
        if (!item.is_string()) {
            continue;
        }
        const std::string& a = item.as_string();
        int dummy = 0;
        if (parse_positive_flag_value(a, "-jobs=", dummy) || parse_positive_flag_value(a, "-workers=", dummy) ||
            a.rfind("-dict=", 0) == 0) {
            continue;
        }
        out.push_back(a);
    }
    std::sort(out.begin(), out.end());
    return out;
}

} // namespace

void clear_profraw_files(const fs::path& work_dir) {
    if (!fs::exists(work_dir) || !fs::is_directory(work_dir)) {
        return;
    }
    for (const auto& entry : fs::directory_iterator(work_dir)) {
        const std::string name = entry.path().filename().string();
        if (name.size() > 8 && name.compare(name.size() - 8, 8, ".profraw") == 0) {
            std::error_code ec;
            fs::remove(entry.path(), ec);
        }
    }
}

void clear_managed_campaign_outputs(const fs::path& work_dir) {
    const fs::path managed_dirs[] = {work_dir / "corpus", work_dir / "artifacts", work_dir / "job_logs",
                                     work_dir / "afl_out"};
    for (const auto& d : managed_dirs) {
        if (fs::exists(d)) {
            fs::remove_all(d);
        }
    }
    const fs::path managed_files[] = {work_dir / "fuzzer.log", work_dir / "campaign.profdata",
                                      work_dir / ".mutforge_rt_handshake", work_dir / "run.json"};
    for (const auto& f : managed_files) {
        std::error_code ec;
        fs::remove(f, ec);
    }
    clear_profraw_files(work_dir);
    if (fs::exists(work_dir) && fs::is_directory(work_dir)) {
        for (const auto& entry : fs::directory_iterator(work_dir)) {
            const std::string name = entry.path().filename().string();
            if (name.rfind(".mutforge_rt_handshake.tmp", 0) == 0) {
                std::error_code ec;
                fs::remove(entry.path(), ec);
            }
        }
    }
}

ResolvedCampaign resolve_and_validate_campaign(const CampaignOptions& opt) {
    ResolvedCampaign rc;
    const fs::path caller_cwd = fs::current_path().lexically_normal();
    const fs::path abs_work_dir = fs::absolute(opt.work_dir).lexically_normal();
    const fs::path abs_job_log_dir = abs_work_dir / "job_logs";
    const fs::path corpus_dir = opt.work_dir / "corpus";
    const fs::path artifact_dir = opt.work_dir / "artifacts";
    const fs::path manifest_path = opt.work_dir / "run.json";

    NormalizedArgs norm = normalize_fuzzer_args(opt);

    if (opt.resume) {
        const bool has_prior_run = fs::exists(opt.work_dir) && fs::is_directory(opt.work_dir) &&
                                   (fs::exists(corpus_dir) || fs::exists(opt.work_dir / "fuzzer.log"));
        if (!has_prior_run) {
            throw std::runtime_error(
                "--resume requires an existing MutForge run directory with corpus/ or fuzzer.log: " +
                opt.work_dir.string());
        }
        if (!fs::exists(manifest_path)) {
            throw std::runtime_error("--resume requires an existing run.json manifest to verify experiment identity: " +
                                     manifest_path.string());
        }
        std::ifstream ifs(manifest_path);
        std::ostringstream oss;
        oss << ifs.rdbuf();
        Json prev = Json::parse(oss.str());
        if (!prev.is_object()) {
            throw std::runtime_error("corrupt run.json manifest in " + manifest_path.string());
        }

        // Restore omitted parameters from run.json so `mutforge fuzz --resume --out <dir> --time 60` just works.
        const std::string rec_engine = json_str_or(prev, "engine", "libfuzzer");
        rc.engine = opt.engine.empty() ? rec_engine : opt.engine;
        if (rc.engine != rec_engine) {
            throw std::runtime_error("--resume mismatch: engine changed (recorded '" + rec_engine + "', current '" +
                                     rc.engine + "')");
        }
        const std::string eff_bin = !opt.bin_path.empty() ? opt.bin_path : json_str_or(prev, "binary_path_abs");
        const std::string eff_spec =
            !opt.spec_path.empty() ? resolve_spec_path(opt.spec_path) : json_str_or(prev, "spec_path_abs");
        const std::string eff_dict = !norm.dict_path.empty() ? norm.dict_path : json_str_or(prev, "dict_path_abs");

        ensure_executable_file(eff_bin, "fuzzer binary");
        rc.abs_binary = fs::absolute(eff_bin).lexically_normal().string();
        rc.bin_sha256 = sha256_file_hex(rc.abs_binary);

        if (!eff_spec.empty()) {
            rc.abs_spec = fs::absolute(eff_spec).lexically_normal().string();
            rc.loaded_spec = FrameSpec::load_file(rc.abs_spec);
            rc.spec_sha256 = sha256_file_hex(rc.abs_spec);
        }
        if (!eff_dict.empty()) {
            ensure_regular_file(eff_dict, "dictionary file");
            rc.abs_dict = fs::absolute(eff_dict).lexically_normal().string();
            rc.dict_sha256 = sha256_file_hex(rc.abs_dict);
        }
        if (!opt.seed_corpus.empty()) {
            if (!fs::exists(opt.seed_corpus) || !fs::is_directory(opt.seed_corpus)) {
                throw std::runtime_error("seed corpus directory not found: " + opt.seed_corpus);
            }
            rc.abs_input_corpus = fs::absolute(opt.seed_corpus).lexically_normal().string();
            rc.input_corpus_sha256 = hash_directory_sha256(rc.abs_input_corpus);
        } else {
            rc.abs_input_corpus = json_str_or(prev, "input_corpus_path_abs");
            rc.input_corpus_sha256 = json_str_or(prev, "input_corpus_sha256");
        }

        const auto* prev_jobs = prev.find("jobs");
        const auto* prev_workers = prev.find("workers");
        const auto* prev_workers_mode = prev.find("workers_mode");
        const int rec_jobs = (prev_jobs && prev_jobs->is_number()) ? static_cast<int>(prev_jobs->as_int()) : 1;
        const int rec_workers =
            (prev_workers && prev_workers->is_number()) ? static_cast<int>(prev_workers->as_int()) : 0;
        const std::string rec_workers_mode =
            (prev_workers_mode && prev_workers_mode->is_string()) ? prev_workers_mode->as_string() : "auto";

        rc.effective_jobs = norm.jobs_from_args ? norm.jobs : rec_jobs;
        rc.configured_workers = norm.workers_from_args ? norm.workers : rec_workers;

        const auto rec_extra = canonicalize_recorded_extra_args(prev);
        rc.canonical_extra_args = norm.remaining_sorted.empty() ? rec_extra : norm.remaining_sorted;

        const auto* prev_auto_seed = prev.find("auto_seed_count");
        const uint64_t rec_auto_seed = (prev_auto_seed && prev_auto_seed->is_number()) ? prev_auto_seed->as_uint() : 0;
        rc.auto_seed_count = opt.auto_seed_explicit ? opt.auto_seed_count : static_cast<size_t>(rec_auto_seed);

        if (!opt.target_cwd.empty()) {
            if (!fs::exists(opt.target_cwd) || !fs::is_directory(opt.target_cwd)) {
                throw std::runtime_error("target working directory not found: " + opt.target_cwd);
            }
            rc.target_cwd_abs = fs::absolute(opt.target_cwd).lexically_normal().string();
        } else {
            const std::string rec_cwd = json_str_or(prev, "target_cwd_abs");
            if (!rec_cwd.empty()) {
                rc.target_cwd_abs = rec_cwd;
            } else {
                rc.target_cwd_abs = (rc.effective_jobs > 1) ? abs_job_log_dir.string() : caller_cwd.string();
            }
        }

        // Strict identity verification against recorded run.json.
        auto check_str = [&](const char* key, const std::string& expected, const char* label) {
            const std::string got = json_str_or(prev, key);
            if (got != expected) {
                throw std::runtime_error(std::string("--resume mismatch: ") + label + " changed (recorded '" + got +
                                         "', current '" + expected + "'); use a fresh --out or --overwrite");
            }
        };
        check_str("binary_sha256", rc.bin_sha256, "target binary");
        check_str("spec_sha256", rc.spec_sha256, "FrameSpec");
        check_str("dict_sha256", rc.dict_sha256, "dictionary");
        if (!opt.seed_corpus.empty()) {
            check_str("input_corpus_sha256", rc.input_corpus_sha256, "input corpus");
        }
        if (opt.auto_seed_explicit && rec_auto_seed != static_cast<uint64_t>(opt.auto_seed_count)) {
            throw std::runtime_error("--resume mismatch: auto-seed count changed (recorded " +
                                     std::to_string(rec_auto_seed) + ", current " +
                                     std::to_string(opt.auto_seed_count) + ")");
        }

        const auto* prev_env = prev.find("mutator_env");
        const Json cur_env = current_mutator_env_json(rc.engine);
        if (!prev_env || !prev_env->is_object() || prev_env->dump() != cur_env.dump()) {
            throw std::runtime_error(
                "--resume mismatch: mutator environment (MUTFORGE_*_PCT) changed since original run");
        }

        if (rc.engine == "aflpp") {
            const auto* prev_afl_only = prev.find("afl_only");
            const bool rec_afl_only = (prev_afl_only && prev_afl_only->is_bool()) ? prev_afl_only->as_bool() : false;
            rc.afl_only = opt.afl_only_explicit ? opt.afl_only : rec_afl_only;
            if (opt.afl_only_explicit && opt.afl_only != rec_afl_only) {
                throw std::runtime_error("--resume mismatch: afl_only changed since original run");
            }
            std::vector<std::string> rec_target_args;
            if (const auto* prev_targs = prev.find("target_args"); prev_targs && prev_targs->is_array()) {
                for (const auto& item : prev_targs->as_array()) {
                    if (item.is_string()) {
                        rec_target_args.push_back(item.as_string());
                    }
                }
            }
            if (rec_target_args.empty()) {
                rec_target_args.emplace_back("@@");
            }
            rc.target_args = opt.target_args.empty() ? rec_target_args : opt.target_args;
            if (!opt.target_args.empty() && opt.target_args != rec_target_args) {
                throw std::runtime_error("--resume mismatch: target_args changed since original run");
            }
        }

        if (rec_extra != rc.canonical_extra_args) {
            throw std::runtime_error(
                "--resume mismatch: fuzzer arguments (extra_fuzzer_args) changed since original run");
        }

        const std::string cur_workers_mode = rc.configured_workers > 0 ? "fixed" : "auto";
        if (rec_jobs != rc.effective_jobs || rec_workers != rc.configured_workers ||
            rec_workers_mode != cur_workers_mode) {
            throw std::runtime_error("--resume mismatch: jobs/workers changed (recorded " + std::to_string(rec_jobs) +
                                     "/" + std::to_string(rec_workers) + ", current " +
                                     std::to_string(rc.effective_jobs) + "/" + std::to_string(rc.configured_workers) +
                                     ", workers_mode " + rec_workers_mode + " -> " + cur_workers_mode + ")");
        }
        if (!opt.target_cwd.empty()) {
            check_str("target_cwd_abs", rc.target_cwd_abs, "target working directory");
        }
        rc.manifest = std::move(prev);
        return rc;
    }

    // Fresh run (not --resume).
    rc.engine = opt.engine.empty() ? "libfuzzer" : opt.engine;
    if (rc.engine != "libfuzzer" && rc.engine != "aflpp") {
        throw CliUsageError("--engine must be 'libfuzzer' or 'aflpp'");
    }
    ensure_executable_file(opt.bin_path, "fuzzer binary");
    rc.abs_binary = fs::absolute(opt.bin_path).lexically_normal().string();
    rc.bin_sha256 = sha256_file_hex(rc.abs_binary);

    if (!opt.spec_path.empty()) {
        rc.abs_spec = fs::absolute(resolve_spec_path(opt.spec_path)).lexically_normal().string();
        rc.loaded_spec = FrameSpec::load_file(rc.abs_spec);
        rc.spec_sha256 = sha256_file_hex(rc.abs_spec);
    }
    if (!norm.dict_path.empty()) {
        ensure_regular_file(norm.dict_path, "dictionary file");
        rc.abs_dict = fs::absolute(norm.dict_path).lexically_normal().string();
        rc.dict_sha256 = sha256_file_hex(rc.abs_dict);
    }
    if (!opt.seed_corpus.empty()) {
        if (!fs::exists(opt.seed_corpus) || !fs::is_directory(opt.seed_corpus)) {
            throw std::runtime_error("seed corpus directory not found: " + opt.seed_corpus);
        }
        rc.abs_input_corpus = fs::absolute(opt.seed_corpus).lexically_normal().string();
        rc.input_corpus_sha256 = hash_directory_sha256(rc.abs_input_corpus);
    }

    rc.effective_jobs = norm.jobs;
    rc.configured_workers = norm.workers;
    rc.auto_seed_count = opt.auto_seed_count;
    if (rc.engine == "aflpp") {
        rc.afl_only = opt.afl_only;
        rc.target_args = opt.target_args.empty() ? std::vector<std::string>{"@@"} : opt.target_args;
        if (rc.loaded_spec && rc.abs_input_corpus.empty() && !opt.auto_seed_explicit) {
            rc.auto_seed_count = 8; // AFL++ requires a non-empty initial corpus directory.
        }
    }
    rc.canonical_extra_args = std::move(norm.remaining_sorted);

    if (!opt.target_cwd.empty()) {
        if (!fs::exists(opt.target_cwd) || !fs::is_directory(opt.target_cwd)) {
            throw std::runtime_error("target working directory not found: " + opt.target_cwd);
        }
        rc.target_cwd_abs = fs::absolute(opt.target_cwd).lexically_normal().string();
    } else if (rc.effective_jobs > 1) {
        rc.target_cwd_abs = abs_job_log_dir.string();
    } else {
        rc.target_cwd_abs = caller_cwd.string();
    }

    if (dir_has_entries(corpus_dir) || dir_has_entries(artifact_dir)) {
        if (opt.overwrite) {
            clear_managed_campaign_outputs(opt.work_dir);
        } else {
            throw std::runtime_error(
                "output directory already contains previous run corpus/artifacts: " + opt.work_dir.string() +
                " (use a fresh --out, or pass --resume / --overwrite explicitly)");
        }
    }

    return rc;
}

Json build_run_manifest(const CampaignOptions& opt, const ResolvedCampaign& rc,
                        const std::string& initial_corpus_sha256) {
    Json j = Json::object();
    j["schema_version"] = 4;
    j["engine"] = rc.engine;
    j["hash_algorithm"] = "sha256";
    j["created_utc"] = current_utc_iso8601();
    j["binary_path"] = opt.bin_path;
    j["binary_path_abs"] = rc.abs_binary;
    j["binary_sha256"] = rc.bin_sha256;
    j["spec_path"] = opt.spec_path;
    j["spec_path_abs"] = rc.abs_spec;
    j["spec_sha256"] = rc.spec_sha256;
    j["dict_path"] = opt.dict_path.empty() ? rc.abs_dict : opt.dict_path;
    j["dict_path_abs"] = rc.abs_dict;
    j["dict_sha256"] = rc.dict_sha256;
    j["input_corpus_path"] = opt.seed_corpus;
    j["input_corpus_path_abs"] = rc.abs_input_corpus;
    j["input_corpus_sha256"] = rc.input_corpus_sha256;
    j["initial_corpus_sha256"] = initial_corpus_sha256;
    j["auto_seed_count"] = static_cast<uint64_t>(rc.auto_seed_count);
    j["jobs"] = rc.effective_jobs;
    j["workers"] = rc.configured_workers;
    j["workers_mode"] = rc.configured_workers > 0 ? "fixed" : "auto";
    j["target_cwd"] = opt.target_cwd;
    j["target_cwd_abs"] = rc.target_cwd_abs;
    j["job_logs_path_abs"] = (fs::absolute(opt.work_dir) / "job_logs").lexically_normal().string();
    j["mutator_env"] = current_mutator_env_json(rc.engine);
    if (rc.engine == "aflpp") {
        j["afl_only"] = rc.afl_only;
        j["target_args"] = string_vec_to_json(rc.target_args);
    }
    j["extra_fuzzer_args"] = string_vec_to_json(rc.canonical_extra_args);
    j["llvm_profdata"] = read_env_or("MUTFORGE_LLVM_PROFDATA", "llvm-profdata");
    j["llvm_cov"] = read_env_or("MUTFORGE_LLVM_COV", "llvm-cov");
    j["runs"] = Json::array();
    return j;
}

void append_run_record(Json& manifest, const fs::path& manifest_path, const CampaignOptions& opt,
                       const ResolvedCampaign& rc, const CampaignStats& stats, const std::string& run_started_utc,
                       const std::string& corpus_sha256_at_start) {
    if (!manifest.is_object()) {
        return;
    }
    if (!manifest.contains("runs") || !manifest.at("runs").is_array()) {
        manifest["runs"] = Json::array();
    }
    Json rec = Json::object();
    rec["started_utc"] = run_started_utc;
    rec["resumed"] = opt.resume;
    rec["effective_jobs"] = rc.effective_jobs;
    rec["configured_workers"] = rc.configured_workers;
    rec["workers_mode"] = rc.configured_workers > 0 ? "fixed" : "auto";
    rec["target_cwd_abs"] = rc.target_cwd_abs;
    rec["input_corpus_sha256"] = rc.input_corpus_sha256;
    rec["corpus_sha256_at_start"] = corpus_sha256_at_start;
    rec["time_budget_sec"] = opt.duration_sec;
    rec["hard_timeout_sec"] = stats.hard_timeout_sec;
    rec["elapsed_sec"] = stats.elapsed_sec;
    rec["total_runs"] = stats.total_runs;
    rec["stop_reason"] = stats.stop_reason;
    rec["ok"] = stats.ok;
    rec["new_crash_files"] = static_cast<uint64_t>(stats.new_crash_files);
    rec["coverage_scope"] = stats.coverage_scope;
    rec["coverage_complete"] = stats.coverage_complete;
    manifest["runs"].as_array().push_back(std::move(rec));
    write_text_file(manifest_path.string(), manifest.dump(2) + "\n");
}

} // namespace mutforge::cli
