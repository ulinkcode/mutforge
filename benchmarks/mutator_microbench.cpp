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
}

} // namespace

int main(int argc, char** argv) {
    const fs::path root = fs::path(MUTFORGE_SOURCE_DIR);
    const std::vector<CaseConfig> all_cases = {
        {"modbus_rtu", root / "examples/modbus_rtu.spec.json"},
        {"png", root / "examples/png.spec.json"},
        {"demo_proto", root / "targets/demo_proto/demo_proto.spec.json"},
        {"dns", root / "examples/dns.spec.json"},
        {"mqtt", root / "examples/mqtt.spec.json"},
    };
    std::string selected = "all";
    size_t iterations = 100000;
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--case" && i + 1 < argc) {
            selected = argv[++i];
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
                         "[--iterations N]\n";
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
        const StructureMutator mut(spec);
        const std::vector<uint8_t> initial = mut.generate_bytes(0x12345678ULL, spec.max_frame_size);
        std::vector<uint8_t> data = initial;
        data.resize(std::max<size_t>(spec.max_frame_size, 1));
        size_t size = initial.size();
        raw_state = 0x9e3779b9U;
        const double start = monotonic_sec();
        for (size_t i = 0; i < iterations; ++i) {
            size = mut.mutate(data.data(), size, spec.max_frame_size, static_cast<uint32_t>(i + 1),
                              &deterministic_raw_mutate);
        }
        const double elapsed = std::max(monotonic_sec() - start, 1e-9);

        data = initial;
        data.resize(std::max<size_t>(spec.max_frame_size, 1));
        size_t semantic_size = initial.size();
        raw_state = 0x9e3779b9U;
        uint64_t hash = 14695981039346656037ULL;
        for (size_t i = 0; i < iterations; ++i) {
            semantic_size = mut.mutate(data.data(), semantic_size, spec.max_frame_size, static_cast<uint32_t>(i + 1),
                                       &deterministic_raw_mutate);
            hash = fnv1a_update(hash, std::span<const uint8_t>(data.data(), semantic_size));
        }
        if (semantic_size != size) {
            std::cerr << "timed/semantic final size mismatch for " << c.name << "\n";
            return 1;
        }

        char hex[17];
        std::snprintf(hex, sizeof(hex), "%016llx", static_cast<unsigned long long>(hash));
        Json item = Json::object();
        item["name"] = c.name;
        item["ns_per_op"] = (elapsed * 1e9) / static_cast<double>(iterations);
        item["ops_per_sec"] = static_cast<double>(iterations) / elapsed;
        item["final_size"] = static_cast<uint64_t>(size);
        item["trajectory_fnv1a"] = std::string(hex);
        cases_arr.as_array().push_back(std::move(item));
    }

    Json out = Json::object();
    out["schema_version"] = 1;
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
