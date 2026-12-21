#pragma once

#include <mutforge/json.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace mutforge {

struct CrashFrame {
    std::string function;
    std::string location;
};

struct CrashReport {
    bool crashed = false;
    std::string sanitizer;  // AddressSanitizer / UndefinedBehaviorSanitizer / signal
    std::string error_kind; // heap-buffer-overflow, stack-buffer-overflow, SEGV, etc.
    std::string summary_line;
    std::string stack_hash; // deterministic 64-bit hex hash of top normalized frames
    std::vector<CrashFrame> frames;
    std::string raw_excerpt;

    [[nodiscard]] Json to_json() const;
};

enum class PatchStatus {
    Fixed,
    StillCrashes,
    NoReproBefore,
};

struct PatchVerifyResult {
    PatchStatus status = PatchStatus::NoReproBefore;
    CrashReport before;
    CrashReport after;

    [[nodiscard]] Json to_json() const;
};

[[nodiscard]] std::string_view patch_status_name(PatchStatus s) noexcept;

// Parse ASan/UBSan stderr output into a structured CrashReport with normalized stack_hash.
[[nodiscard]] CrashReport parse_sanitizer_output(std::string_view log, int exit_code);

// Run `binary <input_file>` under ASan/UBSan and analyze crash output.
[[nodiscard]] CrashReport prove_crash(const std::string& binary_path, const std::string& input_path,
                                      int timeout_sec = 15);

// Minimize a crashing input using LibFuzzer `-minimize_crash=1` into `out_path`.
[[nodiscard]] bool minimize_crash_input(const std::string& binary_path, const std::string& input_path,
                                        const std::string& out_path, int timeout_sec = 20);

// Emit a standalone single-file C reproducer embedding the PoC bytes.
void emit_c_reproducer(const std::string& poc_path, const std::string& out_c_path,
                       const std::string& target_fn = "LLVMFuzzerTestOneInput");

// Verify that a PoC crashes `before_bin` and exits cleanly on `after_bin`.
[[nodiscard]] PatchVerifyResult verify_patch(const std::string& before_bin, const std::string& after_bin,
                                             const std::string& poc_path, int timeout_sec = 15);

} // namespace mutforge
