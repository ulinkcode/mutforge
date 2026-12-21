#include <coap3/coap.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static bool log_inited = []() {
        coap_set_log_level(COAP_LOG_EMERG);
        return true;
    }();
    (void)log_inited;

    coap_pdu_t* pdu = coap_pdu_init(COAP_MESSAGE_CON, COAP_EMPTY_CODE, 0, size + 16);
    if (!pdu) {
        return 0;
    }

    if (coap_pdu_parse(COAP_PROTO_UDP, data, size, pdu)) {
        coap_opt_iterator_t opt_iter;
        coap_opt_t* opt = nullptr;
        coap_option_iterator_init(pdu, &opt_iter, COAP_OPT_ALL);
        while ((opt = coap_option_next(&opt_iter)) != nullptr) {
            (void)coap_opt_length(opt);
            (void)coap_opt_value(opt);
        }
        size_t len = 0;
        const uint8_t* body = nullptr;
        (void)coap_get_data(pdu, &len, &body);
        (void)coap_pdu_get_code(pdu);
        (void)coap_pdu_get_token(pdu);
    }

    coap_delete_pdu(pdu);
    return 0;
}
