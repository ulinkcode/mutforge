#include "test_framework.hpp"
#include <mutforge/checksum.hpp>
#include <mutforge/frame_spec.hpp>

#include <cstdlib>
#include <dlfcn.h>
#include <string>
#include <vector>

using namespace mutforge;

using AflInitFn = void* (*)(void*, unsigned int);
using AflFuzzFn = size_t (*)(void*, uint8_t*, size_t, uint8_t**, uint8_t*, size_t, size_t);
using AflPostFn = size_t (*)(void*, uint8_t*, size_t, uint8_t**);
using AflDeinitFn = void (*)(void*);

MF_TEST(afl_bridge_dlopen_fuzz_and_post_process) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/targets/demo_proto/demo_proto.spec.json";
    setenv("MUTFORGE_SPEC", spec_path.c_str(), 1);

    void* handle = dlopen(MUTFORGE_AFL_LIB_PATH, RTLD_NOW);
    MF_EXPECT(handle != nullptr);

    auto init_fn = reinterpret_cast<AflInitFn>(dlsym(handle, "afl_custom_init"));
    auto fuzz_fn = reinterpret_cast<AflFuzzFn>(dlsym(handle, "afl_custom_fuzz"));
    auto post_fn = reinterpret_cast<AflPostFn>(dlsym(handle, "afl_custom_post_process"));
    auto deinit_fn = reinterpret_cast<AflDeinitFn>(dlsym(handle, "afl_custom_deinit"));
    MF_EXPECT(init_fn != nullptr);
    MF_EXPECT(fuzz_fn != nullptr);
    MF_EXPECT(post_fn != nullptr);
    MF_EXPECT(deinit_fn != nullptr);

    void* state = init_fn(nullptr, 1337U);
    MF_EXPECT(state != nullptr);

    std::vector<uint8_t> seed(64, 0);
    std::vector<uint8_t> add_seed(64, 0);
    uint8_t* out_ptr = nullptr;
    size_t out_len = 0;

    for (int i = 0; i < 64; ++i) {
        out_len = fuzz_fn(state, seed.data(), seed.size(), &out_ptr, add_seed.data(), add_seed.size(), 1024);
        MF_EXPECT(out_ptr != nullptr);
        MF_EXPECT(out_len >= 14 && out_len <= 1024);
        // Magic bytes always valid
        MF_EXPECT_EQ(out_ptr[0], uint8_t{'M'});
        MF_EXPECT_EQ(out_ptr[1], uint8_t{'F'});
        MF_EXPECT_EQ(out_ptr[2], uint8_t{'P'});
        MF_EXPECT_EQ(out_ptr[3], uint8_t{'1'});
        add_seed = seed;
        seed.assign(out_ptr, out_ptr + out_len);
    }

    // Corrupt trailing CRC32 and verify afl_custom_post_process repairs it cleanly.
    std::vector<uint8_t> corrupted = seed;
    corrupted[corrupted.size() - 1] ^= 0xFFU;
    uint8_t* repaired_ptr = nullptr;
    const size_t repaired_len = post_fn(state, corrupted.data(), corrupted.size(), &repaired_ptr);
    MF_EXPECT(repaired_ptr != nullptr);
    MF_EXPECT_EQ(repaired_len, corrupted.size());
    const uint32_t calc = crc32_ieee(std::span<const uint8_t>(repaired_ptr, repaired_len - 4));
    const uint64_t wire =
        read_uint(std::span<const uint8_t>(repaired_ptr, repaired_len), repaired_len - 4, 4, Endian::Big);
    MF_EXPECT_EQ(wire, static_cast<uint64_t>(calc));

    deinit_fn(state);
    dlclose(handle);
}

int main() { return mutforge::test::run_all(); }
