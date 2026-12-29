#include "frame_internal.hpp"
#include "handshake_internal.hpp"
#include <mutforge/checksum.hpp>
#include <mutforge/json.hpp>
#include <mutforge/mutator.hpp>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <string>
#include <unistd.h>

extern "C" size_t LLVMFuzzerMutate(uint8_t* Data, size_t Size, size_t MaxSize);

namespace {

mutforge::StructureMutator* g_mutator_raw = nullptr;
std::string g_stats_out_path;

void dump_stats_now() {
    if (!g_mutator_raw || g_stats_out_path.empty()) {
        return;
    }
    try {
        const char* per_pid_env = std::getenv("MUTFORGE_STATS_PER_PID");
        const bool per_pid =
            per_pid_env && (std::string_view(per_pid_env) == "1" || std::string_view(per_pid_env) == "true");
        const std::string target = per_pid ? (g_stats_out_path + "." + std::to_string(::getpid())) : g_stats_out_path;
        const std::string tmp = target + ".tmp." + std::to_string(::getpid());
        {
            std::ofstream ofs(tmp, std::ios::trunc);
            if (ofs) {
                ofs << g_mutator_raw->stats_snapshot().to_json().dump(2) << "\n";
            }
        }
        std::rename(tmp.c_str(), target.c_str());
    } catch (...) {
        // Best effort telemetry dump at exit.
    }
    g_mutator_raw = nullptr;
}

const mutforge::StructureMutator* get_mutator() {
    static std::unique_ptr<mutforge::StructureMutator> instance = []() -> std::unique_ptr<mutforge::StructureMutator> {
        const char* spec_arg = std::getenv("MUTFORGE_SPEC");
        const std::string embedded_copy = mutforge::internal::get_embedded_spec_json();
        if ((!spec_arg || !*spec_arg) && embedded_copy.empty()) {
            return nullptr;
        }
        std::string resolved_path;
        try {
            std::string spec_sha256;
            mutforge::FrameSpec spec;
            if (spec_arg && *spec_arg) {
                resolved_path = mutforge::internal::resolve_builtin_spec_path(spec_arg);
                spec_sha256 = mutforge::sha256_file_hex(resolved_path);
                spec = mutforge::FrameSpec::load_file(resolved_path);
            } else {
                spec_sha256 = mutforge::sha256_hex(std::span<const uint8_t>(
                    reinterpret_cast<const uint8_t*>(embedded_copy.data()), embedded_copy.size()));
                spec = mutforge::FrameSpec::from_json(mutforge::Json::parse(embedded_copy));
            }
            const std::string spec_name = spec.name;
            auto cfg = mutforge::mutator_config_from_env_strict();
            if (!std::getenv("MUTFORGE_SCHEDULER")) {
                cfg.adaptive_scheduler = true;
            }
            g_stats_out_path = cfg.stats_out_path;
            auto mut = std::make_unique<mutforge::StructureMutator>(std::move(spec), std::move(cfg));
            (void)mutforge::internal::write_handshake_if_requested(spec_name, spec_sha256, "[mutforge_rt]", true);
            return mut;
        } catch (const std::exception& e) {
            std::fprintf(stderr, "[mutforge_rt] fatal: failed to load spec '%s': %s\n",
                         (spec_arg && *spec_arg) ? spec_arg : "<embedded>", e.what());
            std::fflush(stderr);
            std::_Exit(2);
        }
    }();
    struct StatsDumper {
        explicit StatsDumper(mutforge::StructureMutator* m) {
            if (m && !g_stats_out_path.empty()) {
                g_mutator_raw = m;
            }
        }
        ~StatsDumper() { dump_stats_now(); }
    };
    static StatsDumper dumper(instance.get());
    (void)dumper;
    return instance.get();
}

struct EagerSpecLoader {
    EagerSpecLoader() {
        if (const char* spec_path = std::getenv("MUTFORGE_SPEC"); spec_path && *spec_path) {
            (void)get_mutator();
        }
    }
};

const EagerSpecLoader kEagerSpecLoader{};

} // namespace

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* Data, size_t Size, size_t MaxSize, unsigned int Seed) {
    try {
        if (const auto* m = get_mutator()) {
            return m->mutate(Data, Size, MaxSize, Seed, &LLVMFuzzerMutate);
        }
        return LLVMFuzzerMutate(Data, Size, MaxSize);
    } catch (...) {
        return LLVMFuzzerMutate(Data, Size, MaxSize);
    }
}

extern "C" size_t LLVMFuzzerCustomCrossOver(const uint8_t* Data1, size_t Size1, const uint8_t* Data2, size_t Size2,
                                            uint8_t* Out, size_t MaxOutSize, unsigned int Seed) {
    try {
        if (const auto* m = get_mutator()) {
            return m->crossover({Data1, Size1}, {Data2, Size2}, Out, MaxOutSize, Seed);
        }
        if (!Out || MaxOutSize == 0 || (Size1 == 0 && Size2 == 0)) {
            return 0;
        }
        const size_t cut1 = (Size1 > 0) ? (static_cast<size_t>(Seed) % (Size1 + 1)) : 0;
        const size_t n1 = std::min(cut1, MaxOutSize);
        if (n1 > 0 && Data1) {
            std::memcpy(Out, Data1, n1);
        }
        const size_t rem = MaxOutSize - n1;
        const size_t off2 = (Size2 > 0) ? (static_cast<size_t>(Seed >> 8U) % Size2) : 0;
        const size_t n2 = (Data2 && off2 < Size2) ? std::min(Size2 - off2, rem) : 0;
        if (n2 > 0) {
            std::memcpy(Out + n1, Data2 + off2, n2);
        }
        return n1 + n2;
    } catch (...) {
        return 0;
    }
}
