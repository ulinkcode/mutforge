#include <mutforge/crash_prover.hpp>
#include <mutforge/process.hpp>

#include <algorithm>
#include <csignal>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace mutforge {

namespace {

uint64_t fnv1a_64(std::string_view data, uint64_t seed = 14695981039346656037ULL) noexcept {
    uint64_t h = seed;
    for (unsigned char c : data) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

std::string hex64(uint64_t v) {
    char buf[17];
    std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(v));
    return std::string(buf);
}

std::string trim(std::string_view s) {
    size_t b = 0;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n'))
        ++b;
    size_t e = s.size();
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n'))
        --e;
    return std::string(s.substr(b, e - b));
}

bool is_runtime_frame(std::string_view fn) noexcept {
    return fn == "main" || fn == "_start" || fn.find("__asan") != std::string_view::npos ||
           fn.find("__ubsan") != std::string_view::npos || fn.find("__msan") != std::string_view::npos ||
           fn.find("__tsan") != std::string_view::npos || fn.find("__sanitizer") != std::string_view::npos ||
           fn.find("__libc_start") != std::string_view::npos || fn.find("fuzzer::") != std::string_view::npos;
}

bool is_fatal_crash_signal(int sig) noexcept {
    switch (sig) {
    case SIGSEGV:
    case SIGABRT:
    case SIGBUS:
    case SIGFPE:
    case SIGILL:
    case SIGTRAP:
        return true;
    default:
        return false;
    }
}

std::string fatal_signal_name(int sig) {
    switch (sig) {
    case SIGSEGV:
        return "SIGSEGV";
    case SIGABRT:
        return "SIGABRT";
    case SIGBUS:
        return "SIGBUS";
    case SIGFPE:
        return "SIGFPE";
    case SIGILL:
        return "SIGILL";
    case SIGTRAP:
        return "SIGTRAP";
    default:
        return "SIG_" + std::to_string(sig);
    }
}

// Normalize "/path/to/demo_proto.c:119:17" -> "demo_proto.c:119" (empty if only binary offset).
std::string normalize_frame_location(std::string_view loc) {
    if (loc.empty() || loc[0] == '(') {
        return "";
    }
    const size_t colon1 = loc.find(':');
    if (colon1 == std::string_view::npos) {
        return "";
    }
    std::string_view file_part = loc.substr(0, colon1);
    const size_t slash = file_part.find_last_of("/\\");
    if (slash != std::string_view::npos) {
        file_part = file_part.substr(slash + 1);
    }
    std::string_view rest = loc.substr(colon1 + 1);
    const size_t colon2 = rest.find(':');
    std::string_view line_part = (colon2 == std::string_view::npos) ? rest : rest.substr(0, colon2);
    if (file_part.empty() || line_part.empty()) {
        return "";
    }
    return std::string(file_part) + ":" + std::string(line_part);
}

CrashFrame parse_stack_frame(std::string_view after_in) {
    CrashFrame cf;
    size_t mod_pos = after_in.find(" (/");
    if (mod_pos == std::string_view::npos) {
        mod_pos = after_in.find(" (<");
    }
    if (mod_pos != std::string_view::npos) {
        cf.function = trim(after_in.substr(0, mod_pos));
        cf.location = trim(after_in.substr(mod_pos + 1));
        return cf;
    }
    const size_t last_sp = after_in.rfind(' ');
    if (last_sp != std::string_view::npos) {
        std::string_view tail = after_in.substr(last_sp + 1);
        if (tail.find('/') != std::string_view::npos || tail.find(':') != std::string_view::npos) {
            cf.function = trim(after_in.substr(0, last_sp));
            cf.location = trim(tail);
            return cf;
        }
    }
    cf.function = trim(after_in);
    return cf;
}

bool is_ubsan_runtime_error_line(std::string_view line) noexcept {
    const size_t pos = line.find(": runtime error:");
    if (pos == std::string_view::npos || pos == 0) {
        return false;
    }
    size_t i = pos;
    auto strip_trailing_digits = [&]() -> bool {
        const size_t end = i;
        while (i > 0 && line[i - 1] >= '0' && line[i - 1] <= '9') {
            --i;
        }
        return i < end;
    };
    if (!strip_trailing_digits() || i == 0 || line[i - 1] != ':') {
        return false;
    }
    --i; // consume ':' before trailing number
    // Optionally consume :<digits> when formatted as file:line:col: runtime error:
    size_t saved = i;
    if (strip_trailing_digits() && i > 0 && line[i - 1] == ':') {
        --i;
    } else {
        i = saved;
    }
    if (i == 0) {
        return false;
    }
    const char last = line[i - 1];
    return last != ' ' && last != '\t';
}

double monotonic_seconds() noexcept {
    struct timespec ts {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0.0;
    }
    return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
}

bool write_binary_file(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        return false;
    }
    if (!data.empty()) {
        ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }
    ofs.flush();
    return ofs.good();
}

struct TempFileGuard {
    std::string path;
    ~TempFileGuard() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
};

bool is_valid_c_identifier(std::string_view s) noexcept {
    if (s.empty()) {
        return false;
    }
    const auto is_start = [](char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'; };
    const auto is_cont = [&](char c) { return is_start(c) || (c >= '0' && c <= '9'); };
    if (!is_start(s[0])) {
        return false;
    }
    for (size_t i = 1; i < s.size(); ++i) {
        if (!is_cont(s[i])) {
            return false;
        }
    }
    return true;
}

} // namespace

std::string_view crash_outcome_name(CrashOutcome o) noexcept {
    switch (o) {
    case CrashOutcome::CleanExit:
        return "clean_exit";
    case CrashOutcome::SanitizerCrash:
        return "sanitizer_crash";
    case CrashOutcome::SignalCrash:
        return "signal_crash";
    case CrashOutcome::Timeout:
        return "timeout";
    case CrashOutcome::LaunchError:
        return "launch_error";
    case CrashOutcome::NonZeroExit:
        return "nonzero_exit";
    }
    return "clean_exit";
}

std::string_view patch_status_name(PatchStatus s) noexcept {
    switch (s) {
    case PatchStatus::Fixed:
        return "FIXED";
    case PatchStatus::StillCrashes:
        return "STILL_CRASHES";
    case PatchStatus::NoReproBefore:
        return "NO_REPRO";
    case PatchStatus::AfterError:
        return "AFTER_ERROR";
    }
    return "NO_REPRO";
}

Json CrashReport::to_json() const {
    Json root = Json::object();
    root["crashed"] = crashed;
    root["deduplicated"] = deduplicated;
    root["outcome"] = std::string(crash_outcome_name(outcome));
    root["exit_code"] = exit_code;
    root["term_signal"] = term_signal;
    root["sanitizer"] = sanitizer;
    root["error_kind"] = error_kind;
    root["summary_line"] = summary_line;
    root["stack_hash"] = stack_hash;
    Json farr = Json::array();
    for (const auto& f : frames) {
        Json fo = Json::object();
        fo["function"] = f.function;
        fo["location"] = f.location;
        farr.as_array().push_back(std::move(fo));
    }
    root["frames"] = std::move(farr);
    root["raw_excerpt"] = raw_excerpt;
    return root;
}

Json PatchVerifyResult::to_json() const {
    Json root = Json::object();
    root["status"] = std::string(patch_status_name(status));
    root["before"] = before.to_json();
    root["after"] = after.to_json();
    return root;
}

CrashReport parse_sanitizer_output(std::string_view log, int exit_code, int term_signal, bool timed_out,
                                   bool launch_failed) {
    CrashReport report;
    report.exit_code = exit_code;
    report.term_signal = term_signal;

    if (launch_failed) {
        report.outcome = CrashOutcome::LaunchError;
        report.error_kind = "launch_failed";
        return report;
    }
    if (timed_out) {
        report.outcome = CrashOutcome::Timeout;
        report.error_kind = "timeout";
        return report;
    }

    std::istringstream iss{std::string(log)};
    std::string line;
    std::vector<std::string> excerpt_lines;

    bool secondary_stack = false;
    bool has_sanitizer_error = false;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.find("allocated by thread") != std::string::npos ||
            line.find("freed by thread") != std::string::npos ||
            line.find("Previous write of size") != std::string::npos ||
            line.find("Previous read of size") != std::string::npos ||
            line.find("Previous atomic write of size") != std::string::npos ||
            line.find("Previous atomic read of size") != std::string::npos ||
            line.find("Location is ") != std::string::npos || line.find("Mutex M") != std::string::npos) {
            secondary_stack = true;
        }

        if (line.find("ERROR: AddressSanitizer:") != std::string::npos) {
            has_sanitizer_error = true;
            report.sanitizer = "AddressSanitizer";
            const size_t pos = line.find("AddressSanitizer:");
            std::string rest = trim(line.substr(pos + 17));
            const size_t sp = rest.find(' ');
            report.error_kind = (sp == std::string::npos) ? rest : rest.substr(0, sp);
            excerpt_lines.push_back(line);
        } else if (line.find("ERROR: MemorySanitizer:") != std::string::npos) {
            has_sanitizer_error = true;
            report.sanitizer = "MemorySanitizer";
            const size_t pos = line.find("MemorySanitizer:");
            std::string rest = trim(line.substr(pos + 16));
            const size_t sp = rest.find(' ');
            report.error_kind = (sp == std::string::npos) ? rest : rest.substr(0, sp);
            excerpt_lines.push_back(line);
        } else if (line.find("WARNING: ThreadSanitizer:") != std::string::npos) {
            has_sanitizer_error = true;
            report.sanitizer = "ThreadSanitizer";
            const size_t pos = line.find("ThreadSanitizer:");
            std::string rest = trim(line.substr(pos + 16));
            const size_t lp = rest.find('(');
            report.error_kind = trim((lp == std::string::npos) ? rest : rest.substr(0, lp));
            excerpt_lines.push_back(line);
        } else if (line.find("ERROR: LeakSanitizer:") != std::string::npos) {
            has_sanitizer_error = true;
            report.sanitizer = "LeakSanitizer";
            const size_t pos = line.find("LeakSanitizer:");
            report.error_kind = trim(line.substr(pos + 14));
            excerpt_lines.push_back(line);
        } else if (line.find("ERROR: libFuzzer:") != std::string::npos) {
            has_sanitizer_error = true;
            if (report.sanitizer.empty())
                report.sanitizer = "libFuzzer";
            if (report.error_kind.empty()) {
                const size_t pos = line.find("libFuzzer:");
                report.error_kind = trim(line.substr(pos + 10));
            }
            excerpt_lines.push_back(line);
        } else if (is_ubsan_runtime_error_line(line)) {
            has_sanitizer_error = true;
            if (report.sanitizer.empty())
                report.sanitizer = "UndefinedBehaviorSanitizer";
            if (report.error_kind.empty()) {
                const size_t pos = line.find("runtime error:");
                report.error_kind = trim(line.substr(pos + 14));
            }
            excerpt_lines.push_back(line);
        } else if (line.find("SUMMARY:") != std::string::npos) {
            report.summary_line = trim(line);
            const size_t ubsan_pos = line.find("UndefinedBehaviorSanitizer:");
            if (ubsan_pos != std::string::npos) {
                has_sanitizer_error = true;
                if (report.sanitizer.empty())
                    report.sanitizer = "UndefinedBehaviorSanitizer";
                if (report.error_kind.empty()) {
                    std::string rest = trim(line.substr(ubsan_pos + 27));
                    const size_t sp = rest.find(' ');
                    report.error_kind = (sp == std::string::npos) ? rest : rest.substr(0, sp);
                }
            }
            excerpt_lines.push_back(line);
        } else {
            const std::string t = trim(line);
            if (!secondary_stack && t.size() > 2 && t[0] == '#' && t[1] >= '0' && t[1] <= '9') {
                if (excerpt_lines.size() < 16)
                    excerpt_lines.push_back(t);
                const size_t in_pos = t.find(" in ");
                if (in_pos != std::string::npos) {
                    report.frames.push_back(parse_stack_frame(std::string_view(t).substr(in_pos + 4)));
                }
            }
        }
    }

    if (has_sanitizer_error) {
        report.crashed = true;
        report.outcome = CrashOutcome::SanitizerCrash;
    } else if (is_fatal_crash_signal(term_signal)) {
        report.crashed = true;
        report.outcome = CrashOutcome::SignalCrash;
        report.sanitizer = "signal";
        report.error_kind = fatal_signal_name(term_signal);
    } else if (exit_code != 0) {
        report.crashed = false;
        report.outcome = CrashOutcome::NonZeroExit;
        report.error_kind = "exit_" + std::to_string(exit_code);
    } else {
        report.crashed = false;
        report.outcome = CrashOutcome::CleanExit;
    }

    if (report.crashed) {
        std::string sig = report.sanitizer + "|" + report.error_kind;
        int counted = 0;
        for (const auto& f : report.frames) {
            if (is_runtime_frame(f.function))
                continue;
            sig += "|" + f.function;
            const std::string norm_loc = normalize_frame_location(f.location);
            if (!norm_loc.empty()) {
                sig += "@" + norm_loc;
            }
            if (++counted >= 4)
                break;
        }
        // Only assign a deduplication stack_hash when at least one non-runtime frame is available;
        // stackless signal crashes must not be collapsed into a single synthetic hash.
        if (counted > 0) {
            report.deduplicated = true;
            report.stack_hash = hex64(fnv1a_64(sig));
        } else {
            report.deduplicated = false;
            report.stack_hash.clear();
        }
    }

    for (size_t i = 0; i < excerpt_lines.size(); ++i) {
        if (i > 0)
            report.raw_excerpt.push_back('\n');
        report.raw_excerpt += excerpt_lines[i];
    }
    return report;
}

CrashReport prove_crash(const std::string& binary_path, const std::string& input_path, int timeout_sec,
                        const std::string& working_directory) {
    if (!std::filesystem::exists(binary_path)) {
        return parse_sanitizer_output("", 127, 0, false, true);
    }
    const std::string abs_bin = std::filesystem::absolute(binary_path).lexically_normal().string();
    const std::string abs_in = std::filesystem::absolute(input_path).lexically_normal().string();
    auto proc = run_process({abs_bin, abs_in},
                            {{"ASAN_OPTIONS", "detect_leaks=0:symbolize=1:abort_on_error=0"},
                             {"UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1"}},
                            timeout_sec, true, true, {}, working_directory);
    return parse_sanitizer_output(proc.output, proc.exit_code, proc.term_signal, proc.timed_out, proc.launch_failed);
}

bool minimize_crash_input(const std::string& binary_path, const std::string& input_path, const std::string& out_path,
                          int timeout_sec, const std::string& working_directory) {
    if (!std::filesystem::exists(binary_path) || !std::filesystem::exists(input_path)) {
        return false;
    }
    const std::string abs_bin = std::filesystem::absolute(binary_path).lexically_normal().string();
    const std::string abs_in = std::filesystem::absolute(input_path).lexically_normal().string();
    const std::string abs_out = std::filesystem::absolute(out_path).lexically_normal().string();
    std::error_code ec;
    std::filesystem::remove(abs_out, ec);

    const int budget_sec = std::max(3, timeout_sec - 2);
    auto proc = run_process({abs_bin, "-minimize_crash=1", "-max_total_time=" + std::to_string(budget_sec),
                             "-exact_artifact_path=" + abs_out, abs_in},
                            {{"ASAN_OPTIONS", "detect_leaks=0:symbolize=0:abort_on_error=0"}}, timeout_sec, true, true,
                            {}, working_directory);
    if (!proc.launch_failed && std::filesystem::exists(abs_out) && std::filesystem::file_size(abs_out) > 0) {
        return true;
    }
    std::filesystem::remove(abs_out, ec);

    // Fallback: time-budgeted delta-debugging (ddmin) for standalone / AFL++ targets.
    const double deadline = monotonic_seconds() + static_cast<double>(budget_sec);
    const int per_run_timeout = std::clamp(timeout_sec / 4, 2, 10);
    const CrashReport baseline = prove_crash(abs_bin, abs_in, per_run_timeout, working_directory);
    if (!baseline.crashed) {
        return false;
    }

    std::ifstream ifs(abs_in, std::ios::binary);
    if (!ifs) {
        return false;
    }
    std::vector<uint8_t> cur((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    if (cur.empty()) {
        return false;
    }

    TempFileGuard tmp_guard{abs_out + ".ddmin.tmp"};
    auto same_crash = [&](const std::vector<uint8_t>& cand) -> bool {
        if (!write_binary_file(tmp_guard.path, cand)) {
            return false;
        }
        const CrashReport r = prove_crash(abs_bin, tmp_guard.path, per_run_timeout, working_directory);
        return r.crashed && r.outcome == baseline.outcome && r.sanitizer == baseline.sanitizer &&
               r.error_kind == baseline.error_kind &&
               (!baseline.deduplicated || (r.deduplicated && r.stack_hash == baseline.stack_hash));
    };

    size_t n = 2;
    while (cur.size() > 1 && monotonic_seconds() < deadline) {
        const size_t chunk_len = (cur.size() + n - 1) / n;
        bool reduced = false;
        for (size_t i = 0; i < n && monotonic_seconds() < deadline; ++i) {
            const size_t start = i * chunk_len;
            if (start >= cur.size()) {
                break;
            }
            const size_t end = std::min(cur.size(), start + chunk_len);
            std::vector<uint8_t> cand;
            cand.reserve(cur.size() - (end - start));
            cand.insert(cand.end(), cur.begin(), cur.begin() + static_cast<std::ptrdiff_t>(start));
            cand.insert(cand.end(), cur.begin() + static_cast<std::ptrdiff_t>(end), cur.end());
            if (!cand.empty() && same_crash(cand)) {
                cur = std::move(cand);
                n = std::max<size_t>(2, n - 1);
                reduced = true;
                break;
            }
        }
        if (!reduced) {
            if (n >= cur.size()) {
                break;
            }
            n = std::min(cur.size(), n * 2);
        }
    }

    if (!write_binary_file(abs_out, cur)) {
        return false;
    }
    return std::filesystem::exists(abs_out) && std::filesystem::file_size(abs_out) > 0;
}

void emit_c_reproducer(const std::string& poc_path, const std::string& out_c_path, const std::string& target_fn) {
    if (!is_valid_c_identifier(target_fn)) {
        throw std::runtime_error("invalid C identifier for target_fn: " + target_fn);
    }
    std::ifstream ifs(poc_path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("cannot read PoC file: " + poc_path);
    }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());

    std::ofstream ofs(out_c_path);
    if (!ofs) {
        throw std::runtime_error("cannot write C reproducer: " + out_c_path);
    }

    const std::string repro_name = std::filesystem::path(out_c_path).filename().string();
    ofs << "/* Auto-generated C reproducer harness by MutForge.\n"
        << " * Link with your target implementation, e.g.:\n"
        << " *   clang -fsanitize=address,undefined -g <target.c> " << repro_name << " -o repro && ./repro\n"
        << " */\n"
        << "#include <stddef.h>\n"
        << "#include <stdint.h>\n\n"
        << "#ifdef __cplusplus\n"
        << "extern \"C\"\n"
        << "#endif\n"
        << "int " << target_fn << "(const uint8_t *data, size_t size);\n\n"
        << "static const uint8_t kPocBytes[] = {\n";
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (i % 12 == 0)
            ofs << "    ";
        char hex[8];
        std::snprintf(hex, sizeof(hex), "0x%02x", bytes[i]);
        ofs << hex;
        if (i + 1 < bytes.size())
            ofs << ", ";
        if (i % 12 == 11 || i + 1 == bytes.size())
            ofs << "\n";
    }
    if (bytes.empty()) {
        ofs << "    0x00\n";
    }
    ofs << "};\n\n"
        << "int main(void) {\n"
        << "    (void)" << target_fn << "(kPocBytes, " << bytes.size() << ");\n"
        << "    return 0;\n"
        << "}\n";
}

PatchVerifyResult verify_patch(const std::string& before_bin, const std::string& after_bin, const std::string& poc_path,
                               int timeout_sec, const std::string& working_directory) {
    PatchVerifyResult res;
    res.before = prove_crash(before_bin, poc_path, timeout_sec, working_directory);
    if (!res.before.crashed) {
        res.status = PatchStatus::NoReproBefore;
        return res;
    }
    res.after = prove_crash(after_bin, poc_path, timeout_sec, working_directory);
    if (res.after.crashed) {
        res.status = PatchStatus::StillCrashes;
    } else if (res.after.outcome == CrashOutcome::CleanExit) {
        res.status = PatchStatus::Fixed;
    } else {
        // LaunchError, Timeout, or NonZeroExit on patched binary cannot be reported as FIXED.
        res.status = PatchStatus::AfterError;
    }
    return res;
}

} // namespace mutforge
