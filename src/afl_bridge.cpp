#include "frame_internal.hpp"
#include "handshake_internal.hpp"
#include <mutforge/checksum.hpp>
#include <mutforge/mutator.hpp>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace {

unsigned int read_havoc_probability() noexcept {
    const char* env = std::getenv("MUTFORGE_AFL_HAVOC_PCT");
    if (!env || !*env) {
        return 50U;
    }
    unsigned int parsed = 50U;
    const std::string_view sv(env);
    auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), parsed);
    if (ec != std::errc{} || ptr != sv.data() + sv.size()) {
        return 50U;
    }
    return std::min<unsigned int>(parsed, 100U);
}

bool read_post_process_enabled() noexcept {
    const char* env = std::getenv("MUTFORGE_AFL_POST_PROCESS");
    if (!env || !*env) {
        return false; // opt-in so SpanTape speedup and intentional bad checksum/length rates are preserved
    }
    const std::string_view sv(env);
    return sv == "1" || sv == "true" || sv == "on";
}

struct AflMutatorState {
    mutforge::StructureMutator mutator;
    std::string stats_out_path;
    uint32_t seed = 1;
    unsigned int havoc_pct = 50U;
    bool post_process_enabled = false;
    bool pending_external_credit = false;
    std::vector<uint8_t> out_buf;
    std::vector<uint8_t> post_buf;

    AflMutatorState(mutforge::FrameSpec spec, mutforge::MutatorConfig cfg, uint32_t s)
        : mutator(std::move(spec), cfg), stats_out_path(cfg.stats_out_path), seed(s == 0 ? 1U : s),
          havoc_pct(read_havoc_probability()), post_process_enabled(read_post_process_enabled()) {}

    uint32_t next_seed() noexcept {
        uint32_t x = seed;
        x ^= x << 13U;
        x ^= x >> 17U;
        x ^= x << 5U;
        seed = (x == 0) ? 1U : x;
        return seed;
    }
};

} // namespace

/* Standard AFL++ Custom Mutator C ABI (zero dependency on AFL++ headers).
 * Usage:
 *   AFL_CUSTOM_MUTATOR_LIBRARY=/path/to/libmutforge_afl.so
 *   MUTFORGE_SPEC=/path/to/protocol.spec.json
 *   afl-fuzz -i in -o out -- ./target @@
 */

extern "C" {

void* afl_custom_init(void* /*afl*/, unsigned int seed) {
    const char* spec_path = std::getenv("MUTFORGE_SPEC");
    if (!spec_path || !*spec_path) {
        std::fprintf(stderr, "[mutforge_afl] MUTFORGE_SPEC environment variable is not set\n");
        return nullptr;
    }
    try {
        const std::string resolved = mutforge::internal::resolve_builtin_spec_path(spec_path);
        const std::string spec_sha256 = mutforge::sha256_file_hex(resolved);
        auto spec = mutforge::FrameSpec::load_file(resolved);
        const std::string spec_name = spec.name;
        auto cfg = mutforge::mutator_config_from_env_strict();
        if (!std::getenv("MUTFORGE_SCHEDULER")) {
            cfg.adaptive_scheduler = true;
        }
        cfg.external_credit_only = true;
        auto state = std::make_unique<AflMutatorState>(std::move(spec), std::move(cfg), seed);
        if (!mutforge::internal::write_handshake_if_requested(spec_name, spec_sha256, "[mutforge_afl]", false)) {
            return nullptr;
        }
        return state.release();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "[mutforge_afl] failed to load MUTFORGE_SPEC '%s': %s\n", spec_path, e.what());
        return nullptr;
    } catch (...) {
        std::fprintf(stderr, "[mutforge_afl] unknown error loading MUTFORGE_SPEC '%s'\n", spec_path);
        return nullptr;
    }
}

size_t afl_custom_fuzz(void* data, uint8_t* buf, size_t buf_size, uint8_t** out_buf, uint8_t* add_buf,
                       size_t add_buf_size, size_t max_size) {
    try {
        if (!data || !out_buf || max_size == 0) {
            return 0;
        }
        auto* st = static_cast<AflMutatorState*>(data);
        if (st->out_buf.size() < max_size) {
            st->out_buf.resize(max_size);
        }

        const uint32_t s = st->next_seed();
        if (add_buf && add_buf_size > 0 && buf && buf_size > 0 && (s % 5U == 0U)) {
            const size_t n =
                st->mutator.crossover({buf, buf_size}, {add_buf, add_buf_size}, st->out_buf.data(), max_size, s);
            if (n > 0) {
                st->pending_external_credit = true;
                *out_buf = st->out_buf.data();
                return n;
            }
        }

        const size_t copy_len = (buf && buf_size > 0) ? std::min(buf_size, max_size) : 0;
        if (copy_len > 0) {
            std::memcpy(st->out_buf.data(), buf, copy_len);
        }
        const size_t mutated = st->mutator.mutate(st->out_buf.data(), copy_len, max_size, s, nullptr);
        st->pending_external_credit = (mutated > 0);
        *out_buf = st->out_buf.data();
        return mutated;
    } catch (...) {
        return 0;
    }
}

unsigned int afl_custom_havoc_mutation_probability(void* data) {
    if (!data) {
        return 0U;
    }
    return static_cast<AflMutatorState*>(data)->havoc_pct;
}

size_t afl_custom_havoc_mutation(void* data, uint8_t* buf, size_t buf_size, uint8_t** out_buf, size_t max_size) {
    try {
        if (!data || !out_buf || max_size == 0) {
            return 0;
        }
        auto* st = static_cast<AflMutatorState*>(data);
        if (st->out_buf.size() < max_size) {
            st->out_buf.resize(max_size);
        }
        const size_t copy_len = (buf && buf_size > 0) ? std::min(buf_size, max_size) : 0;
        if (copy_len > 0) {
            std::memcpy(st->out_buf.data(), buf, copy_len);
        }
        const size_t mutated = st->mutator.mutate(st->out_buf.data(), copy_len, max_size, st->next_seed(), nullptr);
        st->pending_external_credit = (mutated > 0);
        *out_buf = st->out_buf.data();
        return mutated;
    } catch (...) {
        return 0;
    }
}

size_t afl_custom_post_process(void* data, uint8_t* buf, size_t buf_size, uint8_t** out_buf) {
    try {
        if (!data || !buf || !out_buf || buf_size == 0) {
            return 0;
        }
        auto* st = static_cast<AflMutatorState*>(data);
        if (!st->post_process_enabled) {
            *out_buf = buf;
            return buf_size;
        }
        if (!st->mutator.repair({buf, buf_size}, st->post_buf)) {
            *out_buf = buf;
            return buf_size;
        }
        *out_buf = st->post_buf.data();
        return st->post_buf.size();
    } catch (...) {
        if (out_buf) {
            *out_buf = buf;
        }
        return buf_size;
    }
}

uint8_t afl_custom_queue_new_entry(void* data, const uint8_t* /*filename_new_queue*/,
                                   const uint8_t* filename_orig_queue) {
    try {
        if (!data) {
            return 0;
        }
        auto* st = static_cast<AflMutatorState*>(data);
        // Only credit genuine mutations (not initial seed imports where orig_queue is NULL).
        if (filename_orig_queue != nullptr && st->pending_external_credit) {
            st->mutator.record_external_corpus_gain();
        }
        st->pending_external_credit = false;
    } catch (...) {
    }
    return 0;
}

void afl_custom_deinit(void* data) {
    try {
        auto* st = static_cast<AflMutatorState*>(data);
        if (st && !st->stats_out_path.empty()) {
            const std::string tmp = st->stats_out_path + ".tmp." + std::to_string(::getpid());
            {
                std::ofstream ofs(tmp, std::ios::trunc);
                if (ofs) {
                    ofs << st->mutator.stats_snapshot().to_json().dump(2) << "\n";
                }
            }
            std::rename(tmp.c_str(), st->stats_out_path.c_str());
        }
        delete st;
    } catch (...) {
    }
}

} // extern "C"
