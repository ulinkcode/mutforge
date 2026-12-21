extern "C" {
#include "modbus-private.h"
#include "modbus-rtu.h"
}

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace {

ssize_t noop_send(modbus_t*, const uint8_t*, int req_length) { return req_length; }
int noop_flush(modbus_t*) { return 0; }

struct FuzzEnv {
    modbus_t* ctx = nullptr;
    modbus_backend_t backend{};
    modbus_mapping_t* mapping = nullptr;

    FuzzEnv() {
        ctx = modbus_new_rtu("/dev/null", 115200, 'N', 8, 1);
        if (ctx) {
            backend = *ctx->backend;
            backend.send = &noop_send;
            backend.flush = &noop_flush;
            ctx->backend = &backend;
            modbus_set_slave(ctx, 1);
            modbus_set_response_timeout(ctx, 0, 1);
            modbus_set_debug(ctx, 0);
        }
        mapping = modbus_mapping_new(64, 64, 64, 64);
    }

    ~FuzzEnv() {
        if (mapping) {
            modbus_mapping_free(mapping);
        }
        if (ctx) {
            modbus_free(ctx);
        }
    }
};

FuzzEnv& get_env() {
    static FuzzEnv env;
    return env;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    auto& env = get_env();
    if (!env.ctx || !env.mapping) {
        return 0;
    }
    if (size < 4 || size > MODBUS_RTU_MAX_ADU_LENGTH) {
        return 0;
    }

    uint8_t req[MODBUS_RTU_MAX_ADU_LENGTH];
    std::memcpy(req, data, size);

    const int rc = env.ctx->backend->check_integrity(env.ctx, req, static_cast<int>(size));
    if (rc > 0) {
        (void)modbus_reply(env.ctx, req, rc, env.mapping);
    }
    return 0;
}
