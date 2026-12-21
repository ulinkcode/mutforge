#include <mutforge/crash_prover.hpp>
#include <mutforge/process.hpp>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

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
           fn.find("__ubsan") != std::string_view::npos || fn.find("__sanitizer") != std::string_view::npos ||
           fn.find("__libc_start") != std::string_view::npos || fn.find("fuzzer::") != std::string_view::npos;
}

CrashFrame parse_stack_frame(std::string_view after_in) {
    CrashFrame cf;
    // ASan emits either "<fn> /path/file.c:12:3" or "<fn> (/path/bin+0x123) (BuildId: ...)".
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

} // namespace

std::string_view patch_status_name(PatchStatus s) noexcept {
    switch (s) {
    case PatchStatus::Fixed:
        return "FIXED";
    case PatchStatus::StillCrashes:
        return "STILL_CRASHES";
    case PatchStatus::NoReproBefore:
        return "NO_REPRO";
    }
    return "NO_REPRO";
}

Json CrashReport::to_json() const {
    Json root = Json::object();
    root["crashed"] = crashed;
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

CrashReport parse_sanitizer_output(std::string_view log, int exit_code) {
    CrashReport report;
    std::istringstream iss{std::string(log)};
    std::string line;
    std::vector<std::string> excerpt_lines;

    bool secondary_stack = false;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.find("allocated by thread") != std::string::npos ||
            line.find("freed by thread") != std::string::npos) {
            secondary_stack = true;
        }

        if (line.find("ERROR: AddressSanitizer:") != std::string::npos) {
            report.crashed = true;
            report.sanitizer = "AddressSanitizer";
            const size_t pos = line.find("AddressSanitizer:");
            std::string rest = trim(line.substr(pos + 17));
            const size_t sp = rest.find(' ');
            report.error_kind = (sp == std::string::npos) ? rest : rest.substr(0, sp);
            excerpt_lines.push_back(line);
        } else if (line.find("runtime error:") != std::string::npos) {
            report.crashed = true;
            if (report.sanitizer.empty())
                report.sanitizer = "UndefinedBehaviorSanitizer";
            if (report.error_kind.empty()) {
                const size_t pos = line.find("runtime error:");
                report.error_kind = trim(line.substr(pos + 14));
            }
            excerpt_lines.push_back(line);
        } else if (line.find("SUMMARY:") != std::string::npos) {
            report.summary_line = trim(line);
            excerpt_lines.push_back(line);
        } else {
            // Stack frame lines: "    #0 0x... in func_name /path/file.c:42:5"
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

    if (!report.crashed && exit_code != 0) {
        report.crashed = true;
        report.sanitizer = "exit_code";
        report.error_kind = "exit_" + std::to_string(exit_code);
    }

    if (report.crashed) {
        // Compute deterministic stack hash from sanitizer + error_kind + top 4 non-runtime frames.
        std::string sig = report.sanitizer + "|" + report.error_kind;
        int counted = 0;
        for (const auto& f : report.frames) {
            if (is_runtime_frame(f.function))
                continue;
            sig += "|" + f.function;
            if (++counted >= 4)
                break;
        }
        report.stack_hash = hex64(fnv1a_64(sig));
    }

    for (size_t i = 0; i < excerpt_lines.size(); ++i) {
        if (i > 0)
            report.raw_excerpt.push_back('\n');
        report.raw_excerpt += excerpt_lines[i];
    }
    return report;
}

CrashReport prove_crash(const std::string& binary_path, const std::string& input_path, int timeout_sec) {
    auto proc = run_process({binary_path, input_path},
                            {{"ASAN_OPTIONS", "detect_leaks=0:symbolize=1:abort_on_error=0"},
                             {"UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1"}},
                            timeout_sec, true, true);
    return parse_sanitizer_output(proc.output, proc.exit_code);
}

bool minimize_crash_input(const std::string& binary_path, const std::string& input_path, const std::string& out_path,
                          int timeout_sec) {
    auto proc = run_process({binary_path, "-minimize_crash=1",
                             "-max_total_time=" + std::to_string(std::max(3, timeout_sec - 2)),
                             "-exact_artifact_path=" + out_path, input_path},
                            {{"ASAN_OPTIONS", "detect_leaks=0:symbolize=0:abort_on_error=0"}}, timeout_sec, true, true);
    (void)proc;
    return std::filesystem::exists(out_path) && std::filesystem::file_size(out_path) > 0;
}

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

    ofs << "/* Auto-generated standalone crash reproducer by MutForge */\n"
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
                               int timeout_sec) {
    PatchVerifyResult res;
    res.before = prove_crash(before_bin, poc_path, timeout_sec);
    if (!res.before.crashed) {
        res.status = PatchStatus::NoReproBefore;
        return res;
    }
    res.after = prove_crash(after_bin, poc_path, timeout_sec);
    res.status = res.after.crashed ? PatchStatus::StillCrashes : PatchStatus::Fixed;
    return res;
}

} // namespace mutforge
