#pragma once

#include <mutforge/json.hpp>

#include <string>
#include <string_view>
#include <vector>

namespace mutforge {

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
};

struct PatchVerifyResult {
    PatchStatus status = PatchStatus::NoReproBefore;
    CrashReport before;
    CrashReport after;

    [[nodiscard]] Json to_json() const;
};

[[nodiscard]] std::string_view crash_outcome_name(CrashOutcome o) noexcept;
[[nodiscard]] std::string_view patch_status_name(PatchStatus s) noexcept;

// Parse ASan/UBSan output + process termination metadata into a structured CrashReport.
// Non-zero exit without a sanitizer error or fatal crash signal is classified as NonZeroExit (crashed=false).
[[nodiscard]] CrashReport parse_sanitizer_output(std::string_view log, int exit_code, int term_signal = 0,
                                                 bool timed_out = false, bool launch_failed = false);

// Run `binary <input_file>` under ASan/UBSan and analyze crash output.
[[nodiscard]] CrashReport prove_crash(const std::string& binary_path, const std::string& input_path,
                                      int timeout_sec = 15, const std::string& working_directory = "");

// Minimize a crashing input using LibFuzzer `-minimize_crash=1` into `out_path`.
[[nodiscard]] bool minimize_crash_input(const std::string& binary_path, const std::string& input_path,
                                        const std::string& out_path, int timeout_sec = 30,
                                        const std::string& working_directory = "");

// Emit a single-file C reproducer harness embedding the PoC bytes.
void emit_c_reproducer(const std::string& poc_path, const std::string& out_c_path,
                       const std::string& target_fn = "LLVMFuzzerTestOneInput");

// Verify that a PoC triggers a real crash on `before_bin` and exits cleanly on `after_bin`.
[[nodiscard]] PatchVerifyResult verify_patch(const std::string& before_bin, const std::string& after_bin,
                                             const std::string& poc_path, int timeout_sec = 15,
                                             const std::string& working_directory = "");

} // namespace mutforge
