#include "process.hpp"
#include <mutforge/crash_prover.hpp>
#include <mutforge/frame_spec.hpp>

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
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
    timespec ts{};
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
    case PatchStatus::Regression:
        return "REGRESSION";
    }
    return "NO_REPRO";
}

namespace {

bool is_path_char(char c) noexcept {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.' || c == '/';
}

std::string redact_prefix(std::string_view in, std::string_view prefix, size_t skip_segments) {
    std::string out;
    out.reserve(in.size());
    size_t i = 0;
    while (i < in.size()) {
        if (in.substr(i, prefix.size()) == prefix) {
            const bool boundary = (i == 0) || !is_path_char(in[i - 1]);
            if (boundary) {
                size_t p = i + prefix.size();
                size_t segs = 0;
                bool ok = true;
                while (segs < skip_segments) {
                    const size_t seg_start = p;
                    while (p < in.size() && in[p] != '/' && is_path_char(in[p])) {
                        ++p;
                    }
                    if (p == seg_start) {
                        ok = false;
                        break;
                    }
                    ++segs;
                    if (segs < skip_segments) {
                        if (p < in.size() && in[p] == '/') {
                            ++p;
                        } else {
                            ok = false;
                            break;
                        }
                    }
                }
                if (ok && ((skip_segments == 0 && p > i && in[p - 1] == '/') || (p < in.size() && in[p] == '/'))) {
                    out += "<REDACTED>";
                    i = (skip_segments == 0) ? (p - 1) : p; // keep trailing '/'
                    continue;
                }
            }
        }
        out.push_back(in[i++]);
    }
    return out;
}

std::vector<std::string> build_target_argv(const TargetInvocation& target, const std::string& abs_in) {
    std::vector<std::string> argv;
    argv.push_back(std::filesystem::absolute(target.binary_path).lexically_normal().string());
    if (target.use_stdin) {
        for (const auto& a : target.argv_template) {
            argv.push_back(a);
        }
        return argv;
    }
    if (target.argv_template.empty()) {
        argv.push_back(abs_in);
        return argv;
    }
    bool replaced = false;
    for (const auto& a : target.argv_template) {
        std::string cur = a;
        size_t pos = 0;
        while ((pos = cur.find("@@", pos)) != std::string::npos) {
            cur.replace(pos, 2, abs_in);
            pos += abs_in.size();
            replaced = true;
        }
        argv.push_back(std::move(cur));
    }
    if (!replaced) {
        argv.push_back(abs_in);
    }
    return argv;
}

bool same_crash_signature(const CrashReport& baseline, const CrashReport& cand) noexcept {
    return cand.crashed && cand.outcome == baseline.outcome && cand.sanitizer == baseline.sanitizer &&
           cand.error_kind == baseline.error_kind &&
           (!baseline.deduplicated || (cand.deduplicated && cand.stack_hash == baseline.stack_hash));
}

bool shrink_field_values(const FrameSpec& spec, std::vector<FieldValue>& vals, const auto& try_candidate) {
    for (size_t i = 0; i < spec.fields.size() && i < vals.size(); ++i) {
        const auto& f = spec.fields[i];
        auto& v = vals[i];
        if (f.kind == FieldKind::Repeat && v.repeat_values.size() > f.min_items) {
            for (size_t k = v.repeat_values.size(); k > 0; --k) {
                if (v.repeat_values.size() <= f.min_items) {
                    break;
                }
                const size_t idx = k - 1;
                auto saved = std::move(v.repeat_values[idx]);
                v.repeat_values.erase(v.repeat_values.begin() + static_cast<std::ptrdiff_t>(idx));
                if (try_candidate()) {
                    return true;
                }
                v.repeat_values.insert(v.repeat_values.begin() + static_cast<std::ptrdiff_t>(idx), std::move(saved));
            }
            if (f.sub_spec) {
                for (auto& item : v.repeat_values) {
                    if (shrink_field_values(*f.sub_spec, item, try_candidate)) {
                        return true;
                    }
                }
            }
        } else if ((f.kind == FieldKind::TlvList || f.kind == FieldKind::ChunkList) && v.tlv_val.size() > f.min_items) {
            for (size_t k = v.tlv_val.size(); k > 0; --k) {
                if (v.tlv_val.size() <= f.min_items) {
                    break;
                }
                const size_t idx = k - 1;
                auto saved = std::move(v.tlv_val[idx]);
                v.tlv_val.erase(v.tlv_val.begin() + static_cast<std::ptrdiff_t>(idx));
                if (try_candidate()) {
                    return true;
                }
                v.tlv_val.insert(v.tlv_val.begin() + static_cast<std::ptrdiff_t>(idx), std::move(saved));
            }
            for (auto& item : v.tlv_val) {
                if (item.value.size() > f.min_val_len) {
                    const size_t new_len = std::max(f.min_val_len, item.value.size() / 2);
                    if (new_len < item.value.size()) {
                        auto saved = item.value;
                        item.value.resize(new_len);
                        if (try_candidate()) {
                            return true;
                        }
                        item.value = std::move(saved);
                    }
                }
            }
        } else if ((f.kind == FieldKind::Bytes || f.kind == FieldKind::CString) && v.bytes_val.size() > f.min_len) {
            const size_t new_len = std::max(f.min_len, v.bytes_val.size() / 2);
            if (new_len < v.bytes_val.size()) {
                auto saved = v.bytes_val;
                v.bytes_val.resize(new_len);
                if (try_candidate()) {
                    return true;
                }
                v.bytes_val = std::move(saved);
            }
        } else if (f.kind == FieldKind::Struct && f.sub_spec) {
            if (shrink_field_values(*f.sub_spec, v.struct_values, try_candidate)) {
                return true;
            }
        } else if (f.kind == FieldKind::Switch && !v.switch_values.empty()) {
            const FrameSpec* branch = nullptr;
            if (v.switch_case_idx >= 0 && static_cast<size_t>(v.switch_case_idx) < f.switch_cases.size()) {
                branch = f.switch_cases[static_cast<size_t>(v.switch_case_idx)].branch_spec.get();
            } else if (v.switch_case_idx == -1) {
                branch = f.switch_default.get();
            }
            if (branch && shrink_field_values(*branch, v.switch_values, try_candidate)) {
                return true;
            }
        }
    }
    return false;
}

std::string shell_single_quote(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('\'');
    for (char c : s) {
        if (c == '\'') {
            out += "'\\''";
        } else {
            out.push_back(c);
        }
    }
    out.push_back('\'');
    return out;
}

} // namespace

std::string redact_local_paths(std::string_view text) {
    std::string s(text);
    s = redact_prefix(s, "/home/", 1);
    s = redact_prefix(s, "/Users/", 1);
    s = redact_prefix(s, "/mnt/", 1);
    s = redact_prefix(s, "/root/", 0);
    return s;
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
    if (regression.total > 0 || regression.failed > 0) {
        Json reg = Json::object();
        reg["total"] = static_cast<uint64_t>(regression.total);
        reg["passed"] = static_cast<uint64_t>(regression.passed);
        reg["failed"] = static_cast<uint64_t>(regression.failed);
        if (!regression.first_failure.empty()) {
            reg["first_failure"] = regression.first_failure;
            reg["first_failure_outcome"] = regression.first_failure_outcome;
        }
        root["regression"] = std::move(reg);
    }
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

CrashReport prove_crash(const TargetInvocation& target, const std::string& input_path, int timeout_sec) {
    if (!std::filesystem::exists(target.binary_path)) {
        return parse_sanitizer_output("", 127, 0, false, true);
    }
    const std::string abs_in = std::filesystem::absolute(input_path).lexically_normal().string();
    const std::vector<std::string> argv = build_target_argv(target, abs_in);
    const std::string stdin_file = target.use_stdin ? abs_in : "";
    auto proc = run_process(argv,
                            {{"ASAN_OPTIONS", "detect_leaks=0:symbolize=1:abort_on_error=0"},
                             {"UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1"}},
                            timeout_sec, false, true, {}, target.working_directory, stdin_file);
    // Inspect stderr only so target stdout cannot spoof sanitizer crash signatures.
    return parse_sanitizer_output(proc.stderr_output, proc.exit_code, proc.term_signal, proc.timed_out,
                                  proc.launch_failed);
}

CrashReport prove_crash(const std::string& binary_path, const std::string& input_path, int timeout_sec,
                        const std::string& working_directory) {
    TargetInvocation target;
    target.binary_path = binary_path;
    target.working_directory = working_directory;
    return prove_crash(target, input_path, timeout_sec);
}

bool minimize_crash_input(const TargetInvocation& target, const std::string& input_path, const std::string& out_path,
                          int timeout_sec, const FrameSpec* optional_spec) {
    if (!std::filesystem::exists(target.binary_path) || !std::filesystem::exists(input_path)) {
        return false;
    }
    const std::string abs_bin = std::filesystem::absolute(target.binary_path).lexically_normal().string();
    const std::string abs_in = std::filesystem::absolute(input_path).lexically_normal().string();
    const std::string abs_out = std::filesystem::absolute(out_path).lexically_normal().string();
    std::error_code ec;
    std::filesystem::remove(abs_out, ec);

    const int budget_sec = std::max(3, timeout_sec - 2);
    const double deadline = monotonic_seconds() + static_cast<double>(budget_sec);
    const int per_run_timeout = std::clamp(timeout_sec / 4, 2, 10);

    // Fast path for standard LibFuzzer argv[1] binaries when no FrameSpec is requested.
    if (optional_spec == nullptr && target.argv_template.empty() && !target.use_stdin) {
        auto proc = run_process({abs_bin, "-minimize_crash=1", "-max_total_time=" + std::to_string(budget_sec),
                                 "-exact_artifact_path=" + abs_out, abs_in},
                                {{"ASAN_OPTIONS", "detect_leaks=0:symbolize=0:abort_on_error=0"}}, timeout_sec, true,
                                true, {}, target.working_directory);
        if (!proc.launch_failed && std::filesystem::exists(abs_out) && std::filesystem::file_size(abs_out) > 0) {
            return true;
        }
        std::filesystem::remove(abs_out, ec);
    }

    const CrashReport baseline = prove_crash(target, abs_in, per_run_timeout);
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

    TempFileGuard tmp_guard{abs_out + ".ddmin." + std::to_string(::getpid()) + ".tmp"};
    auto same_crash = [&](const std::vector<uint8_t>& cand) -> bool {
        if (!write_binary_file(tmp_guard.path, cand)) {
            return false;
        }
        const CrashReport r = prove_crash(target, tmp_guard.path, per_run_timeout);
        return same_crash_signature(baseline, r);
    };

    // Phase 1: Optional structure-aware shrinking (removes items & halves payloads while repairing lengths/checksums).
    if (optional_spec != nullptr) {
        FrameInstance inst;
        if (parse_frame(*optional_spec, cur, inst)) {
            bool improved = true;
            while (improved && monotonic_seconds() < deadline) {
                improved = false;
                auto try_inst = [&]() -> bool {
                    if (monotonic_seconds() >= deadline) {
                        return false;
                    }
                    const auto res = serialize_frame(*optional_spec, inst, true);
                    if (res.bytes.empty() || res.bytes.size() >= cur.size()) {
                        return false;
                    }
                    if (same_crash(res.bytes)) {
                        cur = res.bytes;
                        return true;
                    }
                    return false;
                };
                if (shrink_field_values(*optional_spec, inst.values, try_inst)) {
                    improved = true;
                }
            }
        }
    }

    // Phase 2: Time-budgeted delta-debugging (ddmin) for final byte-level reduction.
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

bool minimize_crash_input(const std::string& binary_path, const std::string& input_path, const std::string& out_path,
                          int timeout_sec, const std::string& working_directory) {
    TargetInvocation target;
    target.binary_path = binary_path;
    target.working_directory = working_directory;
    return minimize_crash_input(target, input_path, out_path, timeout_sec, nullptr);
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

EvidenceBundleResult emit_evidence_bundle(const TargetInvocation& target, const std::string& poc_path,
                                          const std::string& bundle_dir, const CrashReport& baseline,
                                          const std::string& target_fn, int repro_runs, int timeout_sec,
                                          bool minimized) {
    namespace fs = std::filesystem;
    const fs::path bdir = fs::path(bundle_dir);
    fs::create_directories(bdir);

    EvidenceBundleResult out;
    out.bundle_dir = bdir.string();
    out.poc_path = (bdir / "min_poc.bin").string();
    out.evidence_json_path = (bdir / "evidence.json").string();
    out.verify_script_path = (bdir / "verify.sh").string();
    out.advisory_md_path = (bdir / "advisory.md").string();
    out.repro_runs = std::max(1, repro_runs);

    std::error_code eq_ec;
    const bool same_file =
        fs::exists(out.poc_path, eq_ec) && !eq_ec && fs::equivalent(poc_path, out.poc_path, eq_ec) && !eq_ec;
    if (!same_file) {
        fs::copy_file(poc_path, out.poc_path, fs::copy_options::overwrite_existing);
    }

    const std::string abs_poc = fs::absolute(out.poc_path).lexically_normal().string();
    for (int i = 0; i < out.repro_runs; ++i) {
        const CrashReport r = prove_crash(target, abs_poc, timeout_sec);
        if (same_crash_signature(baseline, r)) {
            ++out.repro_hits;
        }
    }

    // Build portable reproducer command description.
    const std::string bin_name = fs::path(target.binary_path).filename().string();
    std::string repro_cmd = "./" + bin_name;
    if (target.use_stdin) {
        for (const auto& a : target.argv_template) {
            repro_cmd += " " + shell_single_quote(a);
        }
        repro_cmd += " < min_poc.bin";
    } else if (target.argv_template.empty()) {
        repro_cmd += " min_poc.bin";
    } else {
        bool has_placeholder = false;
        for (const auto& a : target.argv_template) {
            if (a.find("@@") != std::string::npos) {
                has_placeholder = true;
                std::string cur = a;
                size_t p = 0;
                while ((p = cur.find("@@", p)) != std::string::npos) {
                    cur.replace(p, 2, "min_poc.bin");
                    p += 11;
                }
                repro_cmd += " " + shell_single_quote(cur);
            } else {
                repro_cmd += " " + shell_single_quote(a);
            }
        }
        if (!has_placeholder) {
            repro_cmd += " min_poc.bin";
        }
    }

    if (target.argv_template.empty() && !target.use_stdin) {
        out.repro_path = (bdir / "repro.c").string();
        emit_c_reproducer(out.poc_path, out.repro_path, target_fn);
    } else {
        out.repro_path = (bdir / "repro.sh").string();
        std::ofstream rsh(out.repro_path, std::ios::trunc);
        if (!rsh) {
            throw std::runtime_error("cannot write repro.sh: " + out.repro_path);
        }
        rsh << "#!/usr/bin/env sh\nset -eu\n"
            << "BIN=\"${1:-" << shell_single_quote(bin_name) << "}\"\n"
            << "POC=\"$(dirname \"$0\")/min_poc.bin\"\n"
            << "export ASAN_OPTIONS=\"${ASAN_OPTIONS:-detect_leaks=0:symbolize=1:abort_on_error=0}\"\n"
            << "export UBSAN_OPTIONS=\"${UBSAN_OPTIONS:-print_stacktrace=1:halt_on_error=1}\"\n";
        if (target.use_stdin) {
            rsh << "exec \"$BIN\"";
            for (const auto& a : target.argv_template) {
                rsh << " " << shell_single_quote(a);
            }
            rsh << " < \"$POC\"\n";
        } else {
            rsh << "exec \"$BIN\"";
            bool has_ph = false;
            for (const auto& a : target.argv_template) {
                if (a.find("@@") != std::string::npos) {
                    has_ph = true;
                    rsh << " ";
                    size_t start = 0;
                    while (true) {
                        const size_t p = a.find("@@", start);
                        if (p == std::string::npos) {
                            if (start < a.size()) {
                                rsh << shell_single_quote(a.substr(start));
                            }
                            break;
                        }
                        if (p > start) {
                            rsh << shell_single_quote(a.substr(start, p - start));
                        }
                        rsh << "\"$POC\"";
                        start = p + 2;
                    }
                } else {
                    rsh << " " << shell_single_quote(a);
                }
            }
            if (!has_ph) {
                rsh << " \"$POC\"";
            }
            rsh << "\n";
        }
        rsh.close();
        ::chmod(out.repro_path.c_str(), 0755);
    }

    {
        std::ofstream vsh(out.verify_script_path, std::ios::trunc);
        if (!vsh) {
            throw std::runtime_error("cannot write verify.sh: " + out.verify_script_path);
        }
        vsh << "#!/usr/bin/env sh\nset -eu\n"
            << "if [ \"$#\" -lt 2 ]; then\n"
            << "  echo \"Usage: $0 <before_bin> <after_bin>\" >&2\n"
            << "  exit 2\n"
            << "fi\n"
            << "POC=\"$(dirname \"$0\")/min_poc.bin\"\n"
            << "exec mutforge verify \"$1\" \"$2\" \"$POC\"" << (target.use_stdin ? " --stdin" : "");
        if (!target.argv_template.empty()) {
            vsh << " --";
            for (const auto& a : target.argv_template) {
                vsh << " " << shell_single_quote(a);
            }
        }
        vsh << "\n";
        vsh.close();
        ::chmod(out.verify_script_path.c_str(), 0755);
    }

    const uint64_t poc_bytes = fs::file_size(out.poc_path);
    Json ev = baseline.to_json();
    ev["target_binary"] = bin_name;
    ev["poc_file"] = "min_poc.bin";
    ev["poc_bytes"] = poc_bytes;
    ev["repro_file"] = fs::path(out.repro_path).filename().string();
    ev["repro_hits"] = out.repro_hits;
    ev["repro_runs"] = out.repro_runs;
    ev["minimized"] = minimized;
    ev["raw_excerpt"] = redact_local_paths(baseline.raw_excerpt);
    ev["summary_line"] = redact_local_paths(baseline.summary_line);
    Json clean_frames = Json::array();
    for (const auto& f : baseline.frames) {
        Json fo = Json::object();
        fo["function"] = f.function;
        fo["location"] = redact_local_paths(f.location);
        clean_frames.as_array().push_back(std::move(fo));
    }
    ev["frames"] = std::move(clean_frames);
    {
        std::ofstream ejs(out.evidence_json_path, std::ios::trunc);
        if (!ejs) {
            throw std::runtime_error("cannot write evidence.json: " + out.evidence_json_path);
        }
        ejs << ev.dump(2) << "\n";
    }

    {
        std::ofstream md(out.advisory_md_path, std::ios::trunc);
        if (!md) {
            throw std::runtime_error("cannot write advisory.md: " + out.advisory_md_path);
        }
        md << "# Crash Evidence Report\n\n"
           << "- **Target**: `" << bin_name << "`\n"
           << "- **Sanitizer**: `" << (baseline.sanitizer.empty() ? "unknown" : baseline.sanitizer) << "`\n"
           << "- **Error Kind**: `" << (baseline.error_kind.empty() ? "unknown" : baseline.error_kind) << "`\n"
           << "- **Stack Hash**: `" << (baseline.stack_hash.empty() ? "none" : baseline.stack_hash) << "`\n"
           << "- **Determinism**: `" << out.repro_hits << "/" << out.repro_runs << "`\n"
           << "- **PoC Size**: `" << poc_bytes << " bytes`" << (minimized ? " (minimized)" : "") << "\n\n"
           << "## Reproduction\n\n```sh\n"
           << "ASAN_OPTIONS=detect_leaks=0:symbolize=1 " << repro_cmd << "\n```\n\n"
           << "## Sanitizer Excerpt\n\n```text\n"
           << redact_local_paths(baseline.raw_excerpt) << "\n```\n\n"
           << "*Minimized and " << out.repro_hits << "/" << out.repro_runs << " sanitizer-verified with MutForge.*\n";
    }

    return out;
}

PatchVerifyResult verify_patch(const TargetInvocation& before, const TargetInvocation& after,
                               const std::string& poc_path, int timeout_sec, const std::string& regression_corpus_dir) {
    PatchVerifyResult res;
    res.before = prove_crash(before, poc_path, timeout_sec);
    if (!res.before.crashed) {
        res.status = PatchStatus::NoReproBefore;
        return res;
    }
    res.after = prove_crash(after, poc_path, timeout_sec);
    if (res.after.crashed) {
        res.status = PatchStatus::StillCrashes;
        return res;
    }
    if (res.after.outcome != CrashOutcome::CleanExit) {
        // LaunchError, Timeout, or NonZeroExit on patched binary cannot be reported as FIXED.
        res.status = PatchStatus::AfterError;
        return res;
    }
    if (!regression_corpus_dir.empty()) {
        namespace fs = std::filesystem;
        std::vector<fs::path> samples;
        if (fs::exists(regression_corpus_dir) && fs::is_directory(regression_corpus_dir)) {
            for (const auto& entry : fs::recursive_directory_iterator(regression_corpus_dir)) {
                if (entry.is_regular_file()) {
                    samples.push_back(entry.path());
                }
            }
            std::sort(samples.begin(), samples.end());
        } else {
            res.status = PatchStatus::AfterError;
            res.regression.first_failure = regression_corpus_dir;
            res.regression.first_failure_outcome = "missing_corpus_dir";
            return res;
        }
        res.regression.total = samples.size();
        for (const auto& s : samples) {
            const CrashReport r = prove_crash(after, s.string(), timeout_sec);
            if (r.outcome == CrashOutcome::CleanExit) {
                ++res.regression.passed;
            } else {
                ++res.regression.failed;
                if (res.regression.first_failure.empty()) {
                    res.regression.first_failure = s.string();
                    res.regression.first_failure_outcome = std::string(crash_outcome_name(r.outcome));
                }
            }
        }
        if (res.regression.failed > 0) {
            res.status = PatchStatus::Regression;
            return res;
        }
    }
    res.status = PatchStatus::Fixed;
    return res;
}

PatchVerifyResult verify_patch(const std::string& before_bin, const std::string& after_bin, const std::string& poc_path,
                               int timeout_sec, const std::string& working_directory) {
    TargetInvocation before;
    before.binary_path = before_bin;
    before.working_directory = working_directory;
    TargetInvocation after;
    after.binary_path = after_bin;
    after.working_directory = working_directory;
    return verify_patch(before, after, poc_path, timeout_sec, "");
}

} // namespace mutforge
