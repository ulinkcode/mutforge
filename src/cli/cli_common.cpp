#include "cli_common.hpp"

#include <mutforge/checksum.hpp>

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <span>

namespace mutforge::cli {

bool has_help_flag(const std::vector<std::string>& args) {
    for (const auto& a : args) {
        if (a == "-h" || a == "--help") {
            return true;
        }
    }
    return false;
}

const std::string& require_value(const std::vector<std::string>& args, size_t& i, std::string_view opt) {
    if (i + 1 >= args.size()) {
        throw CliUsageError("missing value for option: " + std::string(opt));
    }
    return args[++i];
}

int64_t parse_int_strict(const std::string& s, std::string_view opt, int64_t min_val, int64_t max_val) {
    if (s.empty()) {
        throw CliUsageError("empty integer value for " + std::string(opt));
    }
    size_t pos = 0;
    long long v = 0;
    try {
        v = std::stoll(s, &pos, 10);
    } catch (const std::exception&) {
        throw CliUsageError("invalid integer for " + std::string(opt) + ": " + s);
    }
    if (pos != s.size()) {
        throw CliUsageError("invalid integer for " + std::string(opt) + ": " + s);
    }
    if (v < min_val || v > max_val) {
        throw CliUsageError(std::string(opt) + " out of range [" + std::to_string(min_val) + ", " +
                            std::to_string(max_val) + "]: " + s);
    }
    return static_cast<int64_t>(v);
}

void write_text_file(const std::string& path, const std::string& content) {
    std::ofstream ofs(path);
    if (!ofs) {
        throw std::runtime_error("cannot write file: " + path);
    }
    ofs << content;
}

void write_bytes_file(const fs::path& path, const std::vector<uint8_t>& bytes) {
    std::ofstream ofs(path, std::ios::binary);
    if (!ofs) {
        throw std::runtime_error("cannot write file: " + path.string());
    }
    if (!bytes.empty()) {
        ofs.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
}

std::vector<uint8_t> read_bytes_file(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("cannot read file: " + path);
    }
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

double monotonic_sec() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
}

fs::path make_default_run_dir(std::string_view prefix) {
    const std::time_t now = std::time(nullptr);
    struct tm tm_buf {};
    localtime_r(&now, &tm_buf);
    char ts[32];
    std::strftime(ts, sizeof(ts), "%Y%m%d_%H%M%S", &tm_buf);
    std::string dir_name = std::string(prefix) + "_" + ts + "_" + std::to_string(static_cast<long>(getpid()));
    return fs::path("mutforge_runs") / dir_name;
}

bool dir_has_entries(const fs::path& dir) {
    if (!fs::exists(dir) || !fs::is_directory(dir)) {
        return false;
    }
    return fs::directory_iterator(dir) != fs::directory_iterator{};
}

void ensure_executable_file(const std::string& path, std::string_view label) {
    if (path.empty()) {
        throw std::runtime_error(std::string(label) + " path is empty");
    }
    std::error_code ec;
    if (!fs::exists(path, ec) || !fs::is_regular_file(path, ec)) {
        throw std::runtime_error(std::string(label) + " not found: " + path);
    }
    if (::access(path.c_str(), X_OK) != 0) {
        throw std::runtime_error(std::string(label) + " is not executable: " + path);
    }
}

void ensure_regular_file(const std::string& path, std::string_view label) {
    std::error_code ec;
    if (!fs::exists(path, ec) || !fs::is_regular_file(path, ec)) {
        throw std::runtime_error(std::string(label) + " not found: " + path);
    }
}

void move_file_cross_device(const fs::path& src, const fs::path& dst) {
    if (src.lexically_normal() == dst.lexically_normal()) {
        return;
    }
    std::error_code ec;
    fs::rename(src, dst, ec);
    if (!ec) {
        return;
    }
    // Cross-device move (e.g. /tmp -> /mnt/d on WSL2 or Docker bind mount): fall back to copy + remove.
    fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
    if (ec) {
        throw std::runtime_error("failed to archive file '" + src.string() + "' -> '" + dst.string() +
                                 "': " + ec.message());
    }
    fs::remove(src, ec);
}

std::string hash_directory_sha256(const fs::path& dir) {
    if (!fs::exists(dir) || !fs::is_directory(dir)) {
        return "";
    }
    std::vector<fs::path> files;
    for (const auto& entry : fs::directory_iterator(dir)) {
        if (entry.is_regular_file()) {
            files.push_back(entry.path());
        }
    }
    std::sort(files.begin(), files.end());
    std::string index;
    for (const auto& f : files) {
        index += f.filename().string() + ":" + sha256_file_hex(f.string()) + "\n";
    }
    return sha256_hex(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(index.data()), index.size()));
}

std::string generate_nonce_hex() {
    uint64_t v = 0;
    std::ifstream urand("/dev/urandom", std::ios::binary);
    if (urand && urand.read(reinterpret_cast<char*>(&v), sizeof(v))) {
        // filled from OS CSPRNG
    } else {
        struct timespec ts {};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        v = static_cast<uint64_t>(ts.tv_nsec) ^ (static_cast<uint64_t>(ts.tv_sec) << 21U) ^
            (static_cast<uint64_t>(getpid()) << 43U);
    }
    char hex[17];
    std::snprintf(hex, sizeof(hex), "%016llx", static_cast<unsigned long long>(v));
    return std::string(hex);
}

std::string read_env_or(const char* name, std::string_view fallback) {
    if (const char* v = std::getenv(name); v && *v) {
        return std::string(v);
    }
    return std::string(fallback);
}

std::string current_utc_iso8601() {
    const std::time_t now = std::time(nullptr);
    struct tm tm_buf {};
    gmtime_r(&now, &tm_buf);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
    return std::string(buf);
}

std::string to_lower_copy(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

std::string trim_copy(std::string_view sv) {
    size_t a = 0;
    while (a < sv.size() && std::isspace(static_cast<unsigned char>(sv[a]))) {
        ++a;
    }
    size_t b = sv.size();
    while (b > a && std::isspace(static_cast<unsigned char>(sv[b - 1]))) {
        --b;
    }
    return std::string(sv.substr(a, b - a));
}

std::string extract_last_nonempty_line(std::string_view text) {
    size_t end = text.size();
    while (end > 0 && (text[end - 1] == '\n' || text[end - 1] == '\r' || text[end - 1] == ' ')) {
        --end;
    }
    if (end == 0) {
        return "";
    }
    size_t start = text.rfind('\n', end - 1);
    start = (start == std::string_view::npos) ? 0 : start + 1;
    std::string line(text.substr(start, end - start));
    if (line.size() > 240) {
        line.resize(240);
    }
    return line;
}

} // namespace mutforge::cli
