#pragma once

#include <mutforge/json.hpp>

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace mutforge {

struct FrameSpec;

struct TargetInvocation {
    std::string binary_path;
    std::vector<std::string> argv_template; // optional args where "@@" is replaced with the input path
    bool use_stdin = false;
    std::string working_directory;
};

struct CrashFrame {
    std::string function;
    std::string location;
};

enum class CrashOutcome {
    CleanExit,
    SanitizerCrash,
    SignalCrash,
    Timeout,
    LaunchError,
    NonZeroExit,
};

struct CrashReport {
    bool crashed = false;      // true ONLY for SanitizerCrash or SignalCrash
    bool deduplicated = false; // true ONLY when stack_hash was computed from >= 1 non-runtime stack frame
    CrashOutcome outcome = CrashOutcome::CleanExit;
    int exit_code = 0;
    int term_signal = 0;
    std::string sanitizer;  // AddressSanitizer / UndefinedBehaviorSanitizer / signal
    std::string error_kind; // heap-buffer-overflow, SIGSEGV, etc.
    std::string summary_line;
    std::string stack_hash; // deterministic 64-bit hex hash of top normalized frames (empty if deduplicated==false)
    std::vector<CrashFrame> frames;
    std::string raw_excerpt;

    [[nodiscard]] Json to_json() const;
};

enum class PatchStatus {
    Fixed,
    StillCrashes,
    NoReproBefore,
    AfterError, // after_bin failed to launch, timed out, or exited non-zero unexpectedly
    Regression, // after_bin fixed the PoC, but failed one or more --corpus regression inputs
};

struct RegressionSummary {
    size_t total = 0;
    size_t passed = 0;
    size_t failed = 0;
    std::string first_failure;
    std::string first_failure_outcome;
};

struct PatchVerifyResult {
    PatchStatus status = PatchStatus::NoReproBefore;
    CrashReport before;
    CrashReport after;
    RegressionSummary regression;

    [[nodiscard]] Json to_json() const;
};

struct EvidenceBundleResult {
    std::string bundle_dir;
    std::string poc_path;
    std::string repro_path;
    std::string evidence_json_path;
    std::string verify_script_path;
    std::string advisory_md_path;
    int repro_hits = 0;
    int repro_runs = 0;
};

[[nodiscard]] std::string_view crash_outcome_name(CrashOutcome o) noexcept;
[[nodiscard]] std::string_view patch_status_name(PatchStatus s) noexcept;

// Redact common local user/mount absolute path prefixes for shareable advisories.
[[nodiscard]] std::string redact_local_paths(std::string_view text);

// Parse ASan/UBSan output + process termination metadata into a structured CrashReport.
// Non-zero exit without a sanitizer error or fatal crash signal is classified as NonZeroExit (crashed=false).
[[nodiscard]] CrashReport parse_sanitizer_output(std::string_view log, int exit_code, int term_signal = 0,
                                                 bool timed_out = false, bool launch_failed = false);

// Run target under ASan/UBSan and analyze crash output.
[[nodiscard]] CrashReport prove_crash(const TargetInvocation& target, const std::string& input_path,
                                      int timeout_sec = 15);
[[nodiscard]] CrashReport prove_crash(const std::string& binary_path, const std::string& input_path,
                                      int timeout_sec = 15, const std::string& working_directory = "");

// Minimize a crashing input (optional FrameSpec enables structure-aware shrinking before ddmin).
[[nodiscard]] bool minimize_crash_input(const TargetInvocation& target, const std::string& input_path,
                                        const std::string& out_path, int timeout_sec = 30,
                                        const FrameSpec* optional_spec = nullptr);
[[nodiscard]] bool minimize_crash_input(const std::string& binary_path, const std::string& input_path,
                                        const std::string& out_path, int timeout_sec = 30,
                                        const std::string& working_directory = "");

// Emit a single-file C reproducer harness embedding the PoC bytes.
void emit_c_reproducer(const std::string& poc_path, const std::string& out_c_path,
                       const std::string& target_fn = "LLVMFuzzerTestOneInput");

// Emit a privacy-safe evidence bundle (min_poc.bin, repro.c/repro.sh, evidence.json, verify.sh, advisory.md).
[[nodiscard]] EvidenceBundleResult emit_evidence_bundle(const TargetInvocation& target, const std::string& poc_path,
                                                        const std::string& bundle_dir, const CrashReport& baseline,
                                                        const std::string& target_fn = "LLVMFuzzerTestOneInput",
                                                        int repro_runs = 5, int timeout_sec = 15,
                                                        bool minimized = false);

// Verify that a PoC triggers a real crash on `before`, exits cleanly on `after`, and passes optional regression corpus.
[[nodiscard]] PatchVerifyResult verify_patch(const TargetInvocation& before, const TargetInvocation& after,
                                             const std::string& poc_path, int timeout_sec = 15,
                                             const std::string& regression_corpus_dir = "");
[[nodiscard]] PatchVerifyResult verify_patch(const std::string& before_bin, const std::string& after_bin,
                                             const std::string& poc_path, int timeout_sec = 15,
                                             const std::string& working_directory = "");

} // namespace mutforge
