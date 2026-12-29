#include <mutforge/cov_frontier.hpp>
#include <mutforge/process.hpp>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

namespace mutforge {

namespace {

const std::vector<std::string>& load_file_lines(const std::string& path,
                                                std::unordered_map<std::string, std::vector<std::string>>& cache) {
    auto it = cache.find(path);
    if (it != cache.end()) {
        return it->second;
    }
    std::vector<std::string> lines;
    std::ifstream ifs(path);
    if (ifs) {
        std::string line;
        while (std::getline(ifs, line)) {
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            lines.push_back(std::move(line));
        }
    }
    return cache.emplace(path, std::move(lines)).first->second;
}

std::string build_snippet(const std::vector<std::string>& lines, uint64_t target_line, size_t ctx) {
    if (lines.empty() || target_line == 0) {
        return "";
    }
    const size_t idx = std::min<size_t>(static_cast<size_t>(target_line - 1), lines.size() - 1);
    const size_t from = (idx > ctx) ? (idx - ctx) : 0;
    const size_t to = std::min<size_t>(lines.size() - 1, idx + ctx);
    std::ostringstream oss;
    for (size_t i = from; i <= to; ++i) {
        oss << (i == idx ? ">> " : "   ") << (i + 1) << " | " << lines[i];
        if (i < to)
            oss << '\n';
    }
    return oss.str();
}

std::string to_lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

int hex_digit_val(char c) noexcept {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

bool is_printable_ascii(std::string_view s) noexcept {
    for (char ch : s) {
        const auto b = static_cast<unsigned char>(ch);
        if (b < 0x20U || b > 0x7EU) {
            return false;
        }
    }
    return !s.empty();
}

std::vector<std::string> extract_line_literals(std::string_view line) {
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    auto push = [&](std::string s) {
        if (!s.empty() && out.size() < 12 && seen.insert(s).second) {
            out.push_back(std::move(s));
        }
    };
    std::string char_run;
    auto flush_char_run = [&]() {
        if (char_run.size() >= 2 && char_run.size() <= 8) {
            push(char_run);
        }
        char_run.clear();
    };
    for (size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        const char next = (i + 1 < line.size()) ? line[i + 1] : '\0';
        if (c == '/' && next == '/') {
            break;
        }
        if (c == '"') {
            flush_char_run();
            std::string s;
            ++i;
            while (i < line.size() && line[i] != '"') {
                if (line[i] == '\\' && i + 1 < line.size()) {
                    ++i;
                }
                s.push_back(line[i++]);
            }
            if (s.size() >= 2 && s.size() <= 64) {
                push(std::move(s));
            }
            continue;
        }
        if (c == '\'') {
            std::string decoded;
            size_t j = i + 1;
            bool closed = false;
            while (j < line.size() && decoded.size() <= 8) {
                if (line[j] == '\'') {
                    closed = true;
                    break;
                }
                if (line[j] == '\\' && j + 1 < line.size()) {
                    ++j;
                    const char esc = line[j];
                    if (esc == 'n') {
                        decoded.push_back('\n');
                    } else if (esc == 'r') {
                        decoded.push_back('\r');
                    } else if (esc == 't') {
                        decoded.push_back('\t');
                    } else if (esc == '0') {
                        decoded.push_back('\0');
                    } else if (esc == '\\' || esc == '\'') {
                        decoded.push_back(esc);
                    } else if (esc == 'x' && j + 2 < line.size()) {
                        const int hi = hex_digit_val(line[j + 1]);
                        const int lo = hex_digit_val(line[j + 2]);
                        if (hi >= 0 && lo >= 0) {
                            decoded.push_back(static_cast<char>((hi << 4) | lo));
                            j += 2;
                        } else {
                            decoded.push_back(esc);
                        }
                    } else {
                        decoded.push_back(esc);
                    }
                } else {
                    decoded.push_back(line[j]);
                }
                ++j;
            }
            if (closed && !decoded.empty()) {
                if (decoded.size() >= 2 && decoded.size() <= 8 && is_printable_ascii(decoded)) {
                    flush_char_run();
                    push(std::move(decoded));
                } else if (decoded.size() == 1 && is_printable_ascii(decoded)) {
                    if (char_run.size() == 8) {
                        flush_char_run();
                    }
                    char_run.push_back(decoded[0]);
                } else {
                    flush_char_run();
                }
                i = j;
                continue;
            }
            flush_char_run();
            continue;
        }
        if (c == '0' && (next == 'x' || next == 'X')) {
            const bool prev_ident =
                (i > 0 && (std::isalnum(static_cast<unsigned char>(line[i - 1])) || line[i - 1] == '_'));
            if (!prev_ident) {
                size_t j = i + 2;
                while (j < line.size() && std::isxdigit(static_cast<unsigned char>(line[j]))) {
                    ++j;
                }
                if (j > i + 2) {
                    flush_char_run();
                    push(std::string(line.substr(i, j - i)));
                    i = j - 1;
                }
            }
        }
    }
    flush_char_run();
    return out;
}

std::vector<uint64_t> extract_line_numbers(std::string_view line) {
    std::vector<uint64_t> out;
    std::unordered_set<uint64_t> seen;
    auto push = [&](uint64_t v) {
        if (out.size() < 12 && seen.insert(v).second) {
            out.push_back(v);
        }
    };
    const size_t cmt = line.find("//");
    if (cmt != std::string_view::npos) {
        line = line.substr(0, cmt);
    }
    for (size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        const char next = (i + 1 < line.size()) ? line[i + 1] : '\0';
        if (c == '0' && (next == 'x' || next == 'X')) {
            const bool prev_id =
                (i > 0 && (std::isalnum(static_cast<unsigned char>(line[i - 1])) || line[i - 1] == '_'));
            if (!prev_id) {
                size_t j = i + 2;
                uint64_t v = 0;
                while (j < line.size() && std::isxdigit(static_cast<unsigned char>(line[j]))) {
                    v = (v << 4U) | static_cast<uint64_t>(hex_digit_val(line[j]));
                    ++j;
                }
                if (j > i + 2) {
                    push(v);
                    i = j - 1;
                }
            }
            continue;
        }
        if (std::isdigit(static_cast<unsigned char>(c))) {
            const bool prev_id =
                (i > 0 && (std::isalnum(static_cast<unsigned char>(line[i - 1])) || line[i - 1] == '_'));
            if (!prev_id) {
                size_t j = i;
                uint64_t v = 0;
                bool overflow = false;
                while (j < line.size() && std::isdigit(static_cast<unsigned char>(line[j]))) {
                    const uint64_t d = static_cast<uint64_t>(line[j] - '0');
                    if (v > (UINT64_MAX - d) / 10ULL) {
                        overflow = true;
                        break;
                    }
                    v = v * 10ULL + d;
                    ++j;
                }
                if (!overflow && j > i) {
                    push(v);
                }
                i = j - 1;
            }
        }
    }
    return out;
}

std::string classify_blocker_hint(std::string_view line) {
    const std::string low = to_lower_ascii(line);
    if (low.find("crc") != std::string::npos || low.find("checksum") != std::string::npos ||
        low.find("csum") != std::string::npos || low.find("adler") != std::string::npos ||
        low.find("hash") != std::string::npos || low.find("digest") != std::string::npos) {
        return "checksum_check";
    }
    if (low.find("memcmp") != std::string::npos || low.find("strcmp") != std::string::npos ||
        low.find("strncmp") != std::string::npos || low.find("magic") != std::string::npos ||
        low.find("sig") != std::string::npos || low.find("0x") != std::string::npos ||
        low.find('"') != std::string::npos || low.find("== '") != std::string::npos ||
        low.find("!= '") != std::string::npos || low.find("=='") != std::string::npos ||
        low.find("!='") != std::string::npos) {
        return "magic_or_string_cmp";
    }
    if (low.find("len") != std::string::npos || low.find("size") != std::string::npos ||
        low.find("count") != std::string::npos || low.find("bound") != std::string::npos ||
        low.find("offset") != std::string::npos || low.find("cap") != std::string::npos) {
        return "length_or_bounds_check";
    }
    if (low.find("switch") != std::string::npos || low.find("case ") != std::string::npos ||
        low.find("type") != std::string::npos || low.find("cmd") != std::string::npos ||
        low.find("opcode") != std::string::npos || low.find("tag") != std::string::npos) {
        return "enum_or_switch";
    }
    if (low.find("state") != std::string::npos || low.find("flag") != std::string::npos ||
        low.find("mode") != std::string::npos || low.find("status") != std::string::npos) {
        return "state_or_flag";
    }
    return "general";
}

} // namespace

Json FrontierReport::to_json() const {
    Json root = Json::object();
    Json sum = Json::object();
    sum["branches_total"] = summary.branches_total;
    sum["branches_covered"] = summary.branches_covered;
    sum["branches_percent"] =
        summary.branches_total > 0
            ? (100.0 * static_cast<double>(summary.branches_covered) / static_cast<double>(summary.branches_total))
            : 0.0;
    sum["lines_total"] = summary.lines_total;
    sum["lines_covered"] = summary.lines_covered;
    sum["lines_percent"] =
        summary.lines_total > 0
            ? (100.0 * static_cast<double>(summary.lines_covered) / static_cast<double>(summary.lines_total))
            : 0.0;
    sum["functions_total"] = summary.functions_total;
    sum["functions_covered"] = summary.functions_covered;
    root["summary"] = std::move(sum);

    Json arr = Json::array();
    for (const auto& b : branches) {
        Json item = Json::object();
        item["file"] = b.file;
        item["line_start"] = b.line_start;
        item["col_start"] = b.col_start;
        item["line_end"] = b.line_end;
        item["col_end"] = b.col_end;
        item["true_count"] = b.true_count;
        item["false_count"] = b.false_count;
        item["stuck_side"] = b.stuck_side;
        item["snippet"] = b.snippet;
        item["blocker_hint"] = b.blocker_hint;
        Json lits = Json::array();
        for (const auto& l : b.extracted_literals) {
            lits.as_array().push_back(l);
        }
        item["extracted_literals"] = std::move(lits);
        Json nums = Json::array();
        for (uint64_t v : b.extracted_numbers) {
            nums.as_array().push_back(v);
        }
        item["extracted_numbers"] = std::move(nums);
        arr.as_array().push_back(std::move(item));
    }
    root["frontier_branches"] = std::move(arr);
    return root;
}

FrontierReport analyze_llvm_cov_json(const Json& cov_json, const FrontierOptions& opts) {
    FrontierReport report;
    const auto* data = cov_json.find("data");
    if (!data || !data->is_array()) {
        throw std::runtime_error("llvm-cov JSON missing 'data' array");
    }

    std::unordered_map<std::string, std::vector<std::string>> file_cache;

    for (const auto& entry : data->as_array()) {
        const auto* files = entry.find("files");
        if (!files || !files->is_array())
            continue;

        for (const auto& file_obj : files->as_array()) {
            const std::string filename = file_obj.at("filename").as_string();
            if (!opts.path_filter.empty() && filename.find(opts.path_filter) == std::string::npos) {
                continue;
            }

            if (const auto* sum = file_obj.find("summary")) {
                if (const auto* br = sum->find("branches")) {
                    report.summary.branches_total += br->at("count").as_uint();
                    report.summary.branches_covered += br->at("covered").as_uint();
                }
                if (const auto* ln = sum->find("lines")) {
                    report.summary.lines_total += ln->at("count").as_uint();
                    report.summary.lines_covered += ln->at("covered").as_uint();
                }
                if (const auto* fn = sum->find("functions")) {
                    report.summary.functions_total += fn->at("count").as_uint();
                    report.summary.functions_covered += fn->at("covered").as_uint();
                }
            }

            const auto* branches = file_obj.find("branches");
            if (!branches || !branches->is_array())
                continue;

            for (const auto& br : branches->as_array()) {
                if (!br.is_array() || br.as_array().size() < 6)
                    continue;
                const auto& a = br.as_array();
                const uint64_t ls = a[0].as_uint();
                const uint64_t cs = a[1].as_uint();
                const uint64_t le = a[2].as_uint();
                const uint64_t ce = a[3].as_uint();
                const uint64_t true_cnt = a[4].as_uint();
                const uint64_t false_cnt = a[5].as_uint();

                const uint64_t hi = std::max(true_cnt, false_cnt);
                const uint64_t lo = std::min(true_cnt, false_cnt);
                if (lo == 0 && hi >= opts.min_hits) {
                    FrontierBranch fb;
                    fb.file = filename;
                    fb.line_start = ls;
                    fb.col_start = cs;
                    fb.line_end = le;
                    fb.col_end = ce;
                    fb.true_count = true_cnt;
                    fb.false_count = false_cnt;
                    fb.stuck_side = (true_cnt == 0) ? "true" : "false";
                    report.branches.push_back(std::move(fb));
                }
            }
        }
    }

    // Rank by highest observed hit count on the taken side (hottest frontier first).
    std::sort(report.branches.begin(), report.branches.end(), [](const FrontierBranch& a, const FrontierBranch& b) {
        const uint64_t ha = std::max(a.true_count, a.false_count);
        const uint64_t hb = std::max(b.true_count, b.false_count);
        if (ha != hb)
            return ha > hb;
        if (a.file != b.file)
            return a.file < b.file;
        return a.line_start < b.line_start;
    });

    if (opts.top_k > 0 && report.branches.size() > opts.top_k) {
        report.branches.resize(opts.top_k);
    }

    for (auto& fb : report.branches) {
        const auto& lines = load_file_lines(fb.file, file_cache);
        fb.snippet = build_snippet(lines, fb.line_start, opts.context_lines);
        if (!lines.empty() && fb.line_start > 0) {
            const size_t idx = std::min<size_t>(static_cast<size_t>(fb.line_start - 1), lines.size() - 1);
            fb.blocker_hint = classify_blocker_hint(lines[idx]);
            fb.extracted_literals = extract_line_literals(lines[idx]);
            fb.extracted_numbers = extract_line_numbers(lines[idx]);
        } else {
            fb.blocker_hint = "general";
        }
    }

    return report;
}

FrontierReport analyze_profdata(const std::string& binary_path, const std::string& profdata_path,
                                const FrontierOptions& opts) {
    const char* env_cov = std::getenv("MUTFORGE_LLVM_COV");
    const std::string llvm_cov_bin = (env_cov && *env_cov) ? std::string(env_cov) : std::string("llvm-cov");
    // Drop per-function & macro expansion arrays that we don't consume, dramatically shrinking JSON output on large
    // binaries.
    auto proc = run_process(
        {llvm_cov_bin, "export", "-skip-expansions", "-skip-functions", binary_path, "-instr-profile=" + profdata_path},
        {}, 60, false);
    if (proc.launch_failed) {
        throw std::runtime_error("failed to launch " + llvm_cov_bin + " (set MUTFORGE_LLVM_COV or check PATH)");
    }
    if (proc.timed_out) {
        throw std::runtime_error(llvm_cov_bin + " export timed out after 60s");
    }
    if (proc.exit_code != 0) {
        std::string msg = llvm_cov_bin + " export failed with exit code " + std::to_string(proc.exit_code);
        if (!proc.stderr_output.empty()) {
            msg += ": " + proc.stderr_output.substr(0, 400);
        }
        throw std::runtime_error(msg);
    }
    if (proc.truncated) {
        throw std::runtime_error(llvm_cov_bin + " export output exceeded 64 MiB buffer limit");
    }
    return analyze_llvm_cov_json(Json::parse(proc.output), opts);
}

} // namespace mutforge
