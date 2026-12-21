#include <mutforge/cov_frontier.hpp>
#include <mutforge/process.hpp>

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <unordered_map>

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
