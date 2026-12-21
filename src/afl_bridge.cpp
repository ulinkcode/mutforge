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
#include <memory>
#include <string_view>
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

struct AflMutatorState {
    mutforge::StructureMutator mutator;
    uint32_t seed = 1;
    unsigned int havoc_pct = 50U;
    std::vector<uint8_t> out_buf;
    std::vector<uint8_t> post_buf;

    AflMutatorState(mutforge::FrameSpec spec, uint32_t s)
        : mutator(std::move(spec), mutforge::mutator_config_from_env_strict()), seed(s == 0 ? 1U : s),
          havoc_pct(read_havoc_probability()) {}

    uint32_t next_seed() noexcept {
        // xorshift32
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
        const std::string spec_sha256 = mutforge::sha256_file_hex(spec_path);
        auto spec = mutforge::FrameSpec::load_file(spec_path);
        const std::string spec_name = spec.name;
        auto state = std::make_unique<AflMutatorState>(std::move(spec), seed);
        if (!mutforge::internal::write_handshake_if_requested(spec_name, spec_sha256, "[mutforge_afl]", false)) {
            return nullptr;
        }
        return state.release();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "[mutforge_afl] failed to load MUTFORGE_SPEC '%s': %s\n", spec_path, e.what());
        return nullptr;
    }
}

size_t afl_custom_fuzz(void* data, uint8_t* buf, size_t buf_size, uint8_t** out_buf, uint8_t* add_buf,
                       size_t add_buf_size, size_t max_size) {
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
            *out_buf = st->out_buf.data();
            return n;
        }
    }

    const size_t copy_len = (buf && buf_size > 0) ? std::min(buf_size, max_size) : 0;
    if (copy_len > 0) {
        std::memcpy(st->out_buf.data(), buf, copy_len);
    }
    const size_t mutated = st->mutator.mutate(st->out_buf.data(), copy_len, max_size, s, nullptr);
    *out_buf = st->out_buf.data();
    return mutated;
}

unsigned int afl_custom_havoc_mutation_probability(void* data) {
    if (!data) {
        return 0U;
    }
    return static_cast<AflMutatorState*>(data)->havoc_pct;
}

size_t afl_custom_havoc_mutation(void* data, uint8_t* buf, size_t buf_size, uint8_t** out_buf, size_t max_size) {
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
    *out_buf = st->out_buf.data();
    return mutated;
}

size_t afl_custom_post_process(void* data, uint8_t* buf, size_t buf_size, uint8_t** out_buf) {
    if (!data || !buf || !out_buf || buf_size == 0) {
        return 0;
    }
    auto* st = static_cast<AflMutatorState*>(data);
    if (!st->mutator.repair({buf, buf_size}, st->post_buf)) {
        *out_buf = buf;
        return buf_size;
    }
    *out_buf = st->post_buf.data();
    return st->post_buf.size();
}

void afl_custom_deinit(void* data) { delete static_cast<AflMutatorState*>(data); }

} // extern "C"
