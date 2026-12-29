#include <mutforge/json.hpp>
#include <mutforge/mutator.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>
#ifdef __APPLE__
#include <sys/resource.h>
#endif

namespace {

using namespace mutforge;
namespace fs = std::filesystem;

uint32_t raw_state = 0x9e3779b9U;

size_t deterministic_raw_mutate(uint8_t* data, size_t size, size_t max_size) {
    raw_state ^= raw_state << 13U;
    raw_state ^= raw_state >> 17U;
    raw_state ^= raw_state << 5U;
    if (max_size == 0) {
        return 0;
    }
    if (size == 0 || (raw_state & 3U) == 0U) {
        if (size < max_size) {
            data[size++] = static_cast<uint8_t>(raw_state >> 24U);
        }
        return size;
    }
    data[raw_state % size] ^= static_cast<uint8_t>(1U << ((raw_state >> 8U) & 7U));
    return size;
}

double monotonic_sec() {
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
}

uint64_t fnv1a_update(uint64_t hash, std::span<const uint8_t> data) {
    for (uint8_t b : data) {
        hash ^= b;
        hash *= 1099511628211ULL;
    }
    return hash;
}

struct CaseConfig {
    std::string name;
    fs::path spec;
};

std::optional<uint64_t> peak_rss_kib() {
#ifdef __APPLE__
    struct rusage ru {};
    if (getrusage(RUSAGE_SELF, &ru) == 0 && ru.ru_maxrss > 0) {
        return static_cast<uint64_t>(ru.ru_maxrss) / 1024ULL;
    }
    return std::nullopt;
#else
    std::ifstream ifs("/proc/self/status");
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.rfind("VmHWM:", 0) == 0) {
            std::istringstream iss(line.substr(6));
            uint64_t value = 0;
            if (iss >> value) {
                return value;
            }
        }
    }
    return std::nullopt;
#endif
}

} // namespace

int main(int argc, char** argv) {
    const fs::path root = fs::path(MUTFORGE_SOURCE_DIR);
    const std::vector<CaseConfig> all_cases = {
        {"modbus_rtu", root / "specs/network/modbus_rtu.spec.json"},
        {"png", root / "specs/files/png.spec.json"},
        {"demo_proto", root / "targets/demo_proto/demo_proto.spec.json"},
        {"dns", root / "specs/network/dns.spec.json"},
        {"mqtt", root / "specs/network/mqtt.spec.json"},
    };
    std::string selected = "all";
    size_t iterations = 100000;
    bool in_place = true;
    bool adaptive = true;
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--case" && i + 1 < argc) {
            selected = argv[++i];
        } else if (std::string_view(argv[i]) == "--no-inplace") {
            in_place = false;
        } else if (std::string_view(argv[i]) == "--no-adaptive") {
            adaptive = false;
        } else if (std::string_view(argv[i]) == "--iterations" && i + 1 < argc) {
            try {
                size_t used = 0;
                const std::string s(argv[++i]);
                iterations = static_cast<size_t>(std::stoull(s, &used));
                if (used != s.size()) {
                    throw std::invalid_argument("trailing");
                }
            } catch (...) {
                std::cerr << "invalid --iterations value\n";
                return 2;
            }
        } else {
            std::cerr << "Usage: mutforge_mutator_microbench [--case modbus_rtu|png|demo_proto|dns|mqtt|all] "
                         "[--iterations N] [--no-inplace] [--no-adaptive]\n";
            return 2;
        }
    }
    if (iterations == 0) {
        return 2;
    }
    if (selected != "all" &&
        std::none_of(all_cases.begin(), all_cases.end(), [&](const CaseConfig& c) { return c.name == selected; })) {
        std::cerr << "unknown benchmark case: " << selected << "\n";
        return 2;
    }

    Json cases_arr = Json::array();
    for (const auto& c : all_cases) {
        if (selected != "all" && selected != c.name) {
            continue;
        }
        const FrameSpec spec = FrameSpec::load_file(c.spec.string());
        MutatorConfig mcfg;
        mcfg.in_place_fast_path = in_place;
        mcfg.adaptive_scheduler = adaptive;
        const StructureMutator mut(spec, mcfg);
        const std::vector<uint8_t> initial = mut.generate_bytes(0x12345678ULL, spec.max_frame_size);
        std::vector<uint8_t> data = initial;
        data.resize(std::max<size_t>(spec.max_frame_size, 1));
        size_t size = initial.size();
        raw_state = 0x9e3779b9U;
        const size_t sample_stride = std::max<size_t>(1, iterations / 200);
        size_t sampled = 0;
        size_t sampled_valid = 0;
        const double start = monotonic_sec();
        for (size_t i = 0; i < iterations; ++i) {
            size = mut.mutate(data.data(), size, spec.max_frame_size, static_cast<uint32_t>(i + 1),
                              &deterministic_raw_mutate);
        }
        const double elapsed = std::max(monotonic_sec() - start, 1e-9);
        const auto timed_stats = mut.stats_snapshot();

        const StructureMutator mut_semantic(spec, mcfg);
        data = initial;
        data.resize(std::max<size_t>(spec.max_frame_size, 1));
        size_t semantic_size = initial.size();
        raw_state = 0x9e3779b9U;
        uint64_t hash = 14695981039346656037ULL;
        for (size_t i = 0; i < iterations; ++i) {
            semantic_size = mut_semantic.mutate(data.data(), semantic_size, spec.max_frame_size,
                                                static_cast<uint32_t>(i + 1), &deterministic_raw_mutate);
            hash = fnv1a_update(hash, std::span<const uint8_t>(data.data(), semantic_size));
            if (i % sample_stride == 0 && sampled < 200) {
                ++sampled;
                if (validate_sample_strict(spec, std::span<const uint8_t>(data.data(), semantic_size))) {
                    ++sampled_valid;
                }
            }
        }
        if (semantic_size != size) {
            std::cerr << "timed/semantic final size mismatch for " << c.name << "\n";
            return 1;
        }

        const double total_ops = static_cast<double>(std::max<uint64_t>(timed_stats.total_calls, 1));
        const double inplace_pct = 100.0 * static_cast<double>(timed_stats.inplace_calls) / total_ops;
        const double structural_pct = 100.0 * static_cast<double>(timed_stats.structural_calls) / total_ops;
        const double raw_pct = 100.0 * static_cast<double>(timed_stats.raw_calls) / total_ops;
        const double valid_pct =
            sampled > 0 ? (100.0 * static_cast<double>(sampled_valid) / static_cast<double>(sampled)) : 0.0;

        char hex[17];
        std::snprintf(hex, sizeof(hex), "%016llx", static_cast<unsigned long long>(hash));
        Json item = Json::object();
        item["name"] = c.name;
        item["ns_per_op"] = (elapsed * 1e9) / static_cast<double>(iterations);
        item["ops_per_sec"] = static_cast<double>(iterations) / elapsed;
        item["final_size"] = static_cast<uint64_t>(size);
        item["inplace_pct"] = inplace_pct;
        item["structural_pct"] = structural_pct;
        item["raw_pct"] = raw_pct;
        item["sampled_valid_pct"] = valid_pct;
        item["sampled_count"] = static_cast<uint64_t>(sampled);
        item["trajectory_fnv1a"] = std::string(hex);
        cases_arr.as_array().push_back(std::move(item));
    }

    Json out = Json::object();
    out["schema_version"] = 2;
    out["adaptive_scheduler"] = adaptive;
    out["in_place_fast_path"] = in_place;
    out["iterations"] = static_cast<uint64_t>(iterations);
    out["cases"] = std::move(cases_arr);
    if (auto rss = peak_rss_kib()) {
        out["peak_rss_kib"] = *rss;
    } else {
        out["peak_rss_kib"] = nullptr;
    }
    std::cout << out.dump(2) << "\n";
    return 0;
}
