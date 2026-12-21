#ifndef DEMO_PROTO_H
#define DEMO_PROTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum DemoMsgType { DEMO_MSG_PING = 0x01, DEMO_MSG_CONFIG = 0x02, DEMO_MSG_DIAG = 0x03, DEMO_MSG_RESET = 0x04 };

enum DemoTlvTag {
    DEMO_TLV_AUTH = 0x10,
    DEMO_TLV_SESSION_ID = 0x11,
    DEMO_TLV_ROUTE_ENTRY = 0x20,
    DEMO_TLV_DIAG_CMD = 0x30,
    DEMO_TLV_EXT_PAYLOAD = 0x40
};

struct DemoFrameHeader {
    uint8_t magic[4]; /* "MFP1" */
    uint8_t version;  /* 0x01 */
    uint8_t msg_type; /* enum DemoMsgType */
    uint8_t flags;
    uint8_t reserved;
    uint16_t payload_len; /* big-endian TLV section byte length */
};

int demo_proto_parse(const uint8_t* buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* DEMO_PROTO_H */
