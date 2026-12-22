#include "demo_proto.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    (void)demo_proto_parse(data, size);
    return 0;
}

#ifdef MUTFORGE_AFL_STANDALONE
#ifdef __AFL_FUZZ_TESTCASE_LEN
#include <unistd.h>
__AFL_FUZZ_INIT();
#endif
int main(int argc, char** argv) {
#ifdef __AFL_FUZZ_TESTCASE_LEN
    if (argc < 2 || std::getenv("__AFL_SHM_ID") != nullptr) {
        __AFL_INIT();
        unsigned char* buf = __AFL_FUZZ_TESTCASE_BUF;
        while (__AFL_LOOP(10000)) {
            const size_t len = __AFL_FUZZ_TESTCASE_LEN;
            LLVMFuzzerTestOneInput(buf, len);
        }
        return 0;
    }
#endif
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <input_file>\n", argv[0]);
        return 2;
    }
    std::ifstream ifs(argv[1], std::ios::binary);
    if (!ifs) {
        return 2;
    }
    std::vector<uint8_t> buf((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    return LLVMFuzzerTestOneInput(buf.data(), buf.size());
}
#endif
