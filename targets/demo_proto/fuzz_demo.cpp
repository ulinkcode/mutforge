#include "demo_proto.h"

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    (void)demo_proto_parse(data, size);
    return 0;
}
