#include "test_framework.hpp"
#include <mutforge/checksum.hpp>
#include <mutforge/frame_spec.hpp>
#include <mutforge/json.hpp>

#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

using namespace mutforge;

using AflInitFn = void* (*)(void*, unsigned int);
using AflFuzzFn = size_t (*)(void*, uint8_t*, size_t, uint8_t**, uint8_t*, size_t, size_t);
using AflHavocProbFn = unsigned int (*)(void*);
using AflHavocMutFn = size_t (*)(void*, uint8_t*, size_t, uint8_t**, size_t);
using AflPostFn = size_t (*)(void*, uint8_t*, size_t, uint8_t**);
using AflDeinitFn = void (*)(void*);

MF_TEST(afl_bridge_dlopen_fuzz_havoc_handshake_and_post_process) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/targets/demo_proto/demo_proto.spec.json";
    const std::string hs_path = "/tmp/mutforge_test_afl_hs.json";
    const std::string nonce = "deadbeef12345678";
    std::remove(hs_path.c_str());

    setenv("MUTFORGE_SPEC", spec_path.c_str(), 1);
    setenv("MUTFORGE_HANDSHAKE_FILE", hs_path.c_str(), 1);
    setenv("MUTFORGE_HANDSHAKE_NONCE", nonce.c_str(), 1);
    setenv("MUTFORGE_AFL_HAVOC_PCT", "65", 1);

    void* handle = dlopen(MUTFORGE_AFL_LIB_PATH, RTLD_NOW);
    MF_EXPECT(handle != nullptr);

    auto init_fn = reinterpret_cast<AflInitFn>(dlsym(handle, "afl_custom_init"));
    auto fuzz_fn = reinterpret_cast<AflFuzzFn>(dlsym(handle, "afl_custom_fuzz"));
    auto havoc_prob_fn = reinterpret_cast<AflHavocProbFn>(dlsym(handle, "afl_custom_havoc_mutation_probability"));
    auto havoc_mut_fn = reinterpret_cast<AflHavocMutFn>(dlsym(handle, "afl_custom_havoc_mutation"));
    auto post_fn = reinterpret_cast<AflPostFn>(dlsym(handle, "afl_custom_post_process"));
    auto deinit_fn = reinterpret_cast<AflDeinitFn>(dlsym(handle, "afl_custom_deinit"));
    MF_EXPECT(init_fn != nullptr);
    MF_EXPECT(fuzz_fn != nullptr);
    MF_EXPECT(havoc_prob_fn != nullptr);
    MF_EXPECT(havoc_mut_fn != nullptr);
    MF_EXPECT(post_fn != nullptr);
    MF_EXPECT(deinit_fn != nullptr);

    void* state = init_fn(nullptr, 1337U);
    MF_EXPECT(state != nullptr);

    // Verify atomic SHA-256 handshake JSON written by afl_custom_init.
    {
        std::ifstream ifs(hs_path);
        MF_EXPECT(static_cast<bool>(ifs));
        std::ostringstream oss;
        oss << ifs.rdbuf();
        Json hs = Json::parse(oss.str());
        MF_EXPECT(hs.at("ready").as_bool());
        MF_EXPECT_EQ(hs.at("hash_algorithm").as_string(), std::string("sha256"));
        MF_EXPECT_EQ(hs.at("nonce").as_string(), nonce);
        MF_EXPECT_EQ(hs.at("spec_sha256").as_string(), sha256_file_hex(spec_path));
    }
    std::remove(hs_path.c_str());

    MF_EXPECT_EQ(havoc_prob_fn(state), 65U);

    std::vector<uint8_t> seed(64, 0);
    std::vector<uint8_t> add_seed(64, 0);
    uint8_t* out_ptr = nullptr;
    size_t out_len = 0;

    for (int i = 0; i < 64; ++i) {
        out_len = fuzz_fn(state, seed.data(), seed.size(), &out_ptr, add_seed.data(), add_seed.size(), 1024);
        MF_EXPECT(out_ptr != nullptr);
        MF_EXPECT(out_len >= 14 && out_len <= 1024);
        MF_EXPECT_EQ(out_ptr[0], uint8_t{'M'});
        MF_EXPECT_EQ(out_ptr[1], uint8_t{'F'});
        MF_EXPECT_EQ(out_ptr[2], uint8_t{'P'});
        MF_EXPECT_EQ(out_ptr[3], uint8_t{'1'});
        add_seed = seed;
        seed.assign(out_ptr, out_ptr + out_len);
    }

    // Verify afl_custom_havoc_mutation produces valid framed output.
    uint8_t* havoc_ptr = nullptr;
    const size_t havoc_len = havoc_mut_fn(state, seed.data(), seed.size(), &havoc_ptr, 1024);
    MF_EXPECT(havoc_ptr != nullptr);
    MF_EXPECT(havoc_len >= 14 && havoc_len <= 1024);

    // Default afl_custom_post_process is pass-through (preserves intentional bad checksums & SpanTape speed).
    std::vector<uint8_t> corrupted = seed;
    corrupted[corrupted.size() - 1] ^= 0xFFU;
    const uint8_t orig_last = corrupted.back();
    uint8_t* repaired_ptr = nullptr;
    size_t repaired_len = post_fn(state, corrupted.data(), corrupted.size(), &repaired_ptr);
    MF_EXPECT(repaired_ptr != nullptr);
    MF_EXPECT_EQ(repaired_len, corrupted.size());
    MF_EXPECT_EQ(repaired_ptr[repaired_len - 1], orig_last);
    deinit_fn(state);

    // With MUTFORGE_AFL_POST_PROCESS=1, afl_custom_post_process repairs corrupted trailing CRC32.
    setenv("MUTFORGE_AFL_POST_PROCESS", "1", 1);
    state = init_fn(nullptr, 1337U);
    MF_EXPECT(state != nullptr);
    repaired_ptr = nullptr;
    repaired_len = post_fn(state, corrupted.data(), corrupted.size(), &repaired_ptr);
    MF_EXPECT(repaired_ptr != nullptr);
    MF_EXPECT_EQ(repaired_len, corrupted.size());
    const uint32_t calc = crc32_ieee(std::span<const uint8_t>(repaired_ptr, repaired_len - 4));
    const uint64_t wire =
        read_uint(std::span<const uint8_t>(repaired_ptr, repaired_len), repaired_len - 4, 4, Endian::Big);
    MF_EXPECT_EQ(wire, static_cast<uint64_t>(calc));
    unsetenv("MUTFORGE_AFL_POST_PROCESS");

    // Fail closed: invalid MUTFORGE_DICT must return nullptr.
    setenv("MUTFORGE_SPEC", spec_path.c_str(), 1);
    setenv("MUTFORGE_DICT", "/definitely/missing_dict.dict", 1);
    MF_EXPECT(init_fn(nullptr, 1U) == nullptr);
    unsetenv("MUTFORGE_DICT");

    // Fail closed: invalid MUTFORGE_SPEC must return nullptr.
    setenv("MUTFORGE_SPEC", "/definitely/missing_spec.json", 1);
    MF_EXPECT(init_fn(nullptr, 1U) == nullptr);

    unsetenv("MUTFORGE_HANDSHAKE_FILE");
    unsetenv("MUTFORGE_HANDSHAKE_NONCE");
    unsetenv("MUTFORGE_AFL_HAVOC_PCT");
    deinit_fn(state);
    dlclose(handle);
}

int main() { return mutforge::test::run_all(); }
