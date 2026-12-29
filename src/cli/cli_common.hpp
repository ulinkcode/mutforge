#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mutforge::cli {

namespace fs = std::filesystem;

struct CliUsageError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

constexpr int64_t kMaxSeedCount = 100000;

bool has_help_flag(const std::vector<std::string>& args);
const std::string& require_value(const std::vector<std::string>& args, size_t& i, std::string_view opt);
int64_t parse_int_strict(const std::string& s, std::string_view opt, int64_t min_val, int64_t max_val);

void write_text_file(const std::string& path, const std::string& content);
void write_bytes_file(const fs::path& path, const std::vector<uint8_t>& bytes);
std::vector<uint8_t> read_bytes_file(const std::string& path);

double monotonic_sec();
fs::path make_default_run_dir(std::string_view prefix);
bool dir_has_entries(const fs::path& dir);
void ensure_executable_file(const std::string& path, std::string_view label);
void ensure_regular_file(const std::string& path, std::string_view label);
void move_file_cross_device(const fs::path& src, const fs::path& dst);

std::string hash_directory_sha256(const fs::path& dir);
std::string generate_nonce_hex();
std::string read_env_or(const char* name, std::string_view fallback);
std::string current_utc_iso8601();
std::string to_lower_copy(std::string_view sv);
std::string trim_copy(std::string_view sv);
std::string extract_last_nonempty_line(std::string_view text);

// Cross-platform helpers for locating bundled specs/skills/libs and TTY-aware output.
fs::path get_executable_dir();
bool is_stdout_tty();
std::string resolve_spec_path(std::string_view name_or_path);
struct BuiltinSpecEntry {
    std::string short_name;
    std::string category;
    fs::path path;
};
std::vector<BuiltinSpecEntry> list_builtin_specs();
std::optional<fs::path> find_share_subdir(std::string_view subdir);

// Subcommand entrypoints
int cmd_extract(const std::vector<std::string>& args);
int cmd_draft(const std::vector<std::string>& args);
int cmd_dict(const std::vector<std::string>& args);
int cmd_init(const std::vector<std::string>& args);
int cmd_validate(const std::vector<std::string>& args);
int cmd_inspect(const std::vector<std::string>& args);
int cmd_seed(const std::vector<std::string>& args);
int cmd_fuzz(const std::vector<std::string>& args);
int cmd_frontier(const std::vector<std::string>& args);
int cmd_prove(const std::vector<std::string>& args);
int cmd_verify_patch(const std::vector<std::string>& args);
int cmd_bench(const std::vector<std::string>& args);
int cmd_mutate(const std::vector<std::string>& args);
int cmd_spec(const std::vector<std::string>& args);
int cmd_setup(const std::vector<std::string>& args);

} // namespace mutforge::cli
