#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mutforge {

struct ProcessResult {
    int exit_code = -1;
    int term_signal = 0; // non-zero if terminated by POSIX signal (WIFSIGNALED)
    bool timed_out = false;
    bool launch_failed = false; // true if chdir or execvp failed before target started
    int launch_errno = 0;       // errno from failed chdir/execvp
    std::string launch_error;   // human-readable launch failure reason (empty on success)
    bool truncated = false;
    std::string output;        // combined (if capture_stderr=true) or stdout-only (if capture_stderr=false)
    std::string stderr_output; // populated separately when capture_stderr=false
};

using OutputCallback = std::function<void(std::string_view)>;

// Safely executes argv without invoking a shell (no command injection).
// Forwards SIGINT/SIGTERM to the active child process group so Ctrl-C never leaves orphan fuzzers.
[[nodiscard]] ProcessResult run_process(const std::vector<std::string>& argv,
                                        const std::vector<std::pair<std::string, std::string>>& env_overrides = {},
                                        int timeout_sec = 0, bool capture_stderr = true, bool disable_aslr = false,
                                        const OutputCallback& on_stdout = {}, const std::string& working_directory = "",
                                        const std::string& stdin_file_path = "");

} // namespace mutforge
