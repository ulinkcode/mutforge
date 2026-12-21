#include <mutforge/mutator.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <vector>

namespace {

struct AflMutatorState {
    mutforge::StructureMutator mutator;
    uint32_t seed = 1;
    std::vector<uint8_t> out_buf;
    std::vector<uint8_t> post_buf;

    AflMutatorState(mutforge::FrameSpec spec, uint32_t s)
        : mutator(std::move(spec), mutforge::mutator_config_from_env()), seed(s == 0 ? 1U : s) {}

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
        auto spec = mutforge::FrameSpec::load_file(spec_path);
        return new AflMutatorState(std::move(spec), seed);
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

size_t afl_custom_post_process(void* data, uint8_t* buf, size_t buf_size, uint8_t** out_buf) {
    if (!data || !buf || !out_buf || buf_size == 0) {
        return 0;
    }
    auto* st = static_cast<AflMutatorState*>(data);
    mutforge::FrameInstance inst;
    if (!mutforge::parse_frame(st->mutator.spec(), {buf, buf_size}, inst)) {
        *out_buf = buf;
        return buf_size;
    }
    auto res = mutforge::serialize_frame(st->mutator.spec(), inst, true);
    st->post_buf = std::move(res.bytes);
    *out_buf = st->post_buf.data();
    return st->post_buf.size();
}

void afl_custom_deinit(void* data) { delete static_cast<AflMutatorState*>(data); }

} // extern "C"
