#pragma once

#include "cli_common.hpp"

#include <mutforge/cov_frontier.hpp>
#include <mutforge/frame_spec.hpp>
#include <mutforge/json.hpp>

#include <optional>
#include <string>
#include <vector>

namespace mutforge::cli {

struct CampaignOptions {
    std::string engine = "libfuzzer"; // "libfuzzer" or "aflpp"
    std::string bin_path;
    std::string spec_path;
    std::string dict_path;
    std::string overlay_path;
    std::string stats_out_path;
    int duration_sec = 15;
    int jobs = 1;
    int workers = 0; // 0 means LibFuzzer auto worker selection
    bool jobs_explicit = false;
    bool workers_explicit = false;
    bool afl_only = false;
    bool afl_only_explicit = false;
    std::vector<std::string> target_args; // AFL++ target args (default: {"@@"})
    fs::path work_dir;
    std::string target_cwd;
    std::string path_filter;
    std::string seed_corpus;
    size_t auto_seed_count = 0;
    bool auto_seed_explicit = false;
    bool resume = false;
    bool overwrite = false;
    std::vector<std::string> extra_fuzzer_args;
};

struct ResolvedCampaign {
    std::string engine = "libfuzzer";
    std::string abs_binary;
    std::string abs_spec;
    std::string abs_dict;
    std::string abs_input_corpus;
    std::string target_cwd_abs;

    std::string bin_sha256;
    std::string spec_sha256;
    std::string dict_sha256;
    std::string input_corpus_sha256;

    std::optional<FrameSpec> loaded_spec;
    int effective_jobs = 1;
    int configured_workers = 0; // 0 = auto
    size_t auto_seed_count = 0;
    bool afl_only = false;
    std::vector<std::string> target_args;
    std::vector<std::string> canonical_extra_args; // sorted, excluding -jobs/-workers/-dict
    Json manifest;
};

struct CampaignStats {
    std::string engine = "libfuzzer";
    bool ok = false;
    bool runtime_verified = false;
    std::string stop_reason;
    std::string error;
    std::string run_dir;
    std::string manifest_path;
    int time_budget_sec = 0;
    int hard_timeout_sec = 0;
    size_t initial_seeds = 0;
    int exit_code = -1;
    int term_signal = 0;
    double elapsed_sec = 0.0;
    uint64_t total_runs = 0;
    uint64_t execs_per_sec = 0;
    double bitmap_cvg_percent = -1.0; // AFL++ bitmap coverage when reported
    size_t new_crash_files = 0;
    size_t crash_files = 0;
    size_t unique_crashes = 0;
    size_t undeduplicated_crashes = 0;
    bool dedup_complete = true;
    std::string first_crash;
    bool coverage_ok = false;
    bool coverage_complete = false;
    std::string coverage_scope = "none";
    std::string coverage_note;
    std::string coverage_error;
    FrontierReport frontier;
};

void clear_managed_campaign_outputs(const fs::path& work_dir);
void clear_profraw_files(const fs::path& work_dir);

bool verify_handshake_json(const fs::path& hs_path, const std::string& expected_nonce,
                           const std::string& expected_spec_sha256, const std::string& expected_spec_name);

bool preflight_runtime_handshake(const std::string& bin_path, const std::string& spec_path,
                                 const std::string& spec_sha256, const std::string& spec_name,
                                 const fs::path& probe_hs_path, const std::string& target_cwd, std::string& out_reason,
                                 std::string& out_error, const std::string& dict_path = "");

// Resolves paths, computes SHA-256 provenance, normalizes LibFuzzer args, and validates/restores `--resume` state.
ResolvedCampaign resolve_and_validate_campaign(const CampaignOptions& opt);

Json build_run_manifest(const CampaignOptions& opt, const ResolvedCampaign& rc,
                        const std::string& initial_corpus_sha256);

void append_run_record(Json& manifest, const fs::path& manifest_path, const CampaignOptions& opt,
                       const ResolvedCampaign& rc, const CampaignStats& stats, const std::string& run_started_utc,
                       const std::string& corpus_sha256_at_start);

CampaignStats run_campaign(const CampaignOptions& opt);

} // namespace mutforge::cli
