#include <cstddef>
#include <cstdint>

#include <vsomeip/defines.hpp>
#include <vsomeip/internal/logger.hpp>

#include "implementation/message/include/deserializer.hpp"
#include "implementation/message/include/message_header_impl.hpp"
#include "implementation/message/include/payload_impl.hpp"
#include "implementation/service_discovery/include/deserializer.hpp"
#include "implementation/service_discovery/include/message_impl.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4 || size > 4096) {
        return 0;
    }

    // 1. Direct SOME/IP-SD message deserialization (flags + reserved + entries + options)
    {
        vsomeip_v3::sd::deserializer sd_des(const_cast<uint8_t*>(data), size, 0);
        auto sd_msg = sd_des.deserialize_sd_message();
        if (sd_msg) {
            (void)sd_msg->get_entries().size();
            (void)sd_msg->get_options().size();
        }
    }

    // 2. Full SOME/IP header deserialization
    if (size >= VSOMEIP_FULL_HEADER_SIZE) {
        vsomeip_v3::deserializer des(const_cast<uint8_t*>(data), size, 0);
        vsomeip_v3::message_header_impl hdr;
        if (hdr.deserialize(&des)) {
            (void)hdr.service_;
            (void)hdr.method_;
            (void)hdr.length_;
        }
    }

    // 3. Payload deserialization
    {
        vsomeip_v3::deserializer des(const_cast<uint8_t*>(data), size, 0);
        vsomeip_v3::payload_impl pl;
        (void)pl.deserialize(&des);
    }

    return 0;
}
