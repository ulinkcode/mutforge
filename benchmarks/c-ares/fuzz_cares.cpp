#include <ares.h>
#include <ares_dns_record.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ares_dns_record_t* dnsrec = nullptr;
    if (ares_dns_parse(data, size, 0, &dnsrec) == ARES_SUCCESS && dnsrec != nullptr) {
        unsigned char* out = nullptr;
        size_t out_len = 0;
        if (ares_dns_write(dnsrec, &out, &out_len) == ARES_SUCCESS && out != nullptr) {
            ares_free_string(out);
        }
        ares_dns_record_destroy(dnsrec);
    }
    return 0;
}
