#pragma once

#include <mutforge/json.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace mutforge {

struct CoverageSummary {
    uint64_t branches_total = 0;
    uint64_t branches_covered = 0;
    uint64_t lines_total = 0;
    uint64_t lines_covered = 0;
    uint64_t functions_total = 0;
    uint64_t functions_covered = 0;
};

struct FrontierBranch {
    std::string file;
    uint64_t line_start = 0;
    uint64_t col_start = 0;
    uint64_t line_end = 0;
    uint64_t col_end = 0;
    uint64_t true_count = 0;
    uint64_t false_count = 0;
    std::string stuck_side; // "true" or "false"
    std::string snippet;    // source context lines around line_start
    std::string blocker_hint;
    std::vector<std::string> extracted_literals;
    std::vector<uint64_t> extracted_numbers;
};

struct FrontierOptions {
    uint64_t min_hits = 1;
    size_t top_k = 15;
    size_t context_lines = 4;
    std::string path_filter; // optional substring filter to focus on target files
};

struct FrontierReport {
    CoverageSummary summary;
    std::vector<FrontierBranch> branches;

    [[nodiscard]] Json to_json() const;
};

// Analyze an already-exported `llvm-cov export` JSON payload.
[[nodiscard]] FrontierReport analyze_llvm_cov_json(const Json& cov_json, const FrontierOptions& opts = {});

// Invoke `llvm-cov export <binary> -instr-profile=<profdata>` and analyze it.
[[nodiscard]] FrontierReport analyze_profdata(const std::string& binary_path, const std::string& profdata_path,
                                              const FrontierOptions& opts = {});

} // namespace mutforge
