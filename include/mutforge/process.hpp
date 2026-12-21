#pragma once

#include <string>
#include <utility>
#include <vector>

namespace mutforge {

struct ProcessResult {
    int exit_code = -1;
    bool timed_out = false;
    bool truncated = false;
    std::string output;        // combined (if capture_stderr=true) or stdout-only (if capture_stderr=false)
    std::string stderr_output; // populated separately when capture_stderr=false
};

// Safely executes argv without invoking a shell (no command injection).
[[nodiscard]] ProcessResult run_process(const std::vector<std::string>& argv,
                                        const std::vector<std::pair<std::string, std::string>>& env_overrides = {},
                                        int timeout_sec = 0, bool capture_stderr = true, bool disable_aslr = false);

} // namespace mutforge
