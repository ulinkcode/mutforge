#include "demo_proto.h"

#include <stdlib.h>
#include <string.h>

static uint32_t demo_crc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1U) ? (0xEDB88320U ^ (crc >> 1U)) : (crc >> 1U);
        }
    }
    return crc ^ 0xFFFFFFFFU;
}

static uint16_t read_be16(const uint8_t* p) { return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]); }

static uint32_t read_be32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) | ((uint32_t)p[2] << 8U) | (uint32_t)p[3];
}

int demo_proto_parse(const uint8_t* buf, size_t len) {
    /* Header (10B) + trailing CRC32 (4B) */
    if (!buf || len < 14) {
        return -1;
    }

    if (buf[0] != 'M' || buf[1] != 'F' || buf[2] != 'P' || buf[3] != '1') {
        return -2;
    }

    const uint8_t version = buf[4];
    const uint8_t msg_type = buf[5];
    const uint8_t flags = buf[6];
    const uint16_t plen = read_be16(buf + 8);

    if (version != 1) {
        return -3;
    }

    if ((size_t)plen + 14U != len) {
        return -4;
    }

    /* Verify IEEE CRC32 over header + TLV payload */
    const uint32_t wire_crc = read_be32(buf + len - 4U);
    const uint32_t calc_crc = demo_crc32(buf, len - 4U);
    if (wire_crc != calc_crc) {
        return -5;
    }

    if (msg_type == DEMO_MSG_PING) {
        return (flags & 1U) ? 1 : 0;
    }

    if (msg_type != DEMO_MSG_CONFIG && msg_type != DEMO_MSG_DIAG && msg_type != DEMO_MSG_RESET) {
        return -6;
    }

    /* Parse TLV records: [u8 tag][u8 len][value...] */
    size_t pos = 10;
    const size_t end = 10U + plen;
    int has_auth = 0;
    int has_route = 0;
    uint32_t session = 0;
    uint8_t* diag_buf = NULL;
    int status = 0;

    while (pos < end) {
        if (pos + 2U > end) {
            status = -7;
            break;
        }
        const uint8_t tag = buf[pos];
        const uint8_t vlen = buf[pos + 1U];
        pos += 2U;
        if (pos + vlen > end) {
            status = -8;
            break;
        }

        const uint8_t* val = buf + pos;
        pos += vlen;

        switch (tag) {
        case DEMO_TLV_AUTH:
            if (vlen >= 2 && val[0] == 0xAA) {
                has_auth = 1;
            }
            break;
        case DEMO_TLV_SESSION_ID:
            if (vlen == 4) {
                session = read_be32(val);
            }
            break;
        case DEMO_TLV_ROUTE_ENTRY:
            if (vlen >= 4) {
                has_route = 1;
            }
            break;
        case DEMO_TLV_DIAG_CMD:
            if (msg_type == DEMO_MSG_DIAG && has_auth && has_route) {
                if (!diag_buf) {
                    diag_buf = (uint8_t*)malloc(32);
                    if (!diag_buf) {
                        return -9;
                    }
                }
#ifdef DEMO_PROTO_FIXED
                if (vlen > 32) {
                    status = -10;
                    break;
                }
#endif
                /* Intentional deep stateful heap-buffer-overflow when vlen > 32 */
                memcpy(diag_buf, val, vlen);
                status = (int)diag_buf[0] + (int)(session & 0xFFU);
            }
            break;
        case DEMO_TLV_EXT_PAYLOAD:
            if (msg_type == DEMO_MSG_CONFIG && vlen > 0) {
                status += val[0];
            }
            break;
        default:
            break;
        }
    }

    free(diag_buf);
    return status;
}
