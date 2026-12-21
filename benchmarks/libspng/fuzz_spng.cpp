#include "spng.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    spng_ctx* ctx = spng_ctx_new(0);
    if (!ctx) {
        return 0;
    }

    spng_set_crc_action(ctx, SPNG_CRC_ERROR, SPNG_CRC_ERROR);
    spng_set_chunk_limits(ctx, 1U << 20U, 1U << 20U);
    spng_set_png_buffer(ctx, data, size);

    struct spng_ihdr ihdr {};
    if (spng_get_ihdr(ctx, &ihdr) == 0) {
        struct spng_plte plte {};
        (void)spng_get_plte(ctx, &plte);
        struct spng_trns trns {};
        (void)spng_get_trns(ctx, &trns);
        struct spng_phys phys {};
        (void)spng_get_phys(ctx, &phys);
        struct spng_sbit sbit {};
        (void)spng_get_sbit(ctx, &sbit);

        size_t out_size = 0;
        if (spng_decoded_image_size(ctx, SPNG_FMT_RGBA8, &out_size) == 0 && out_size <= (1U << 20U)) {
            void* out = std::malloc(out_size);
            if (out) {
                (void)spng_decode_image(ctx, out, out_size, SPNG_FMT_RGBA8, SPNG_DECODE_TRNS);
                std::free(out);
            }
        }
    }

    spng_ctx_free(ctx);
    return 0;
}
