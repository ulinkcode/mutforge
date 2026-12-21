#include <mutforge/frame_spec.hpp>
#include <mutforge/json.hpp>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string_view>

namespace {

const mutforge::FrameSpec& demo_tlv_spec() {
    static const mutforge::FrameSpec spec = mutforge::FrameSpec::from_json(mutforge::Json::parse(R"({
      "name": "self_fuzz_tlv",
      "fields": [
        { "name": "magic", "type": "const_bytes", "ascii": "MF" },
        { "name": "len", "type": "length_of", "width": 2, "endian": "be", "target": "tlvs" },
        { "name": "tlvs", "type": "tlv_list", "length_field": "len", "tag_width": 1, "len_width": 1, "min_items": 0, "max_items": 8 },
        { "name": "crc", "type": "checksum", "algo": "crc32_ieee", "endian": "be", "from": "magic", "to": "tlvs" }
      ]
    })"));
    return spec;
}

const mutforge::FrameSpec& bitfield_chunk_spec() {
    static const mutforge::FrameSpec spec = mutforge::FrameSpec::from_json(mutforge::Json::parse(R"({
      "name": "self_fuzz_bf_chunk",
      "fields": [
        {
          "name": "hdr",
          "type": "bitfield",
          "width": 1,
          "parts": [
            { "name": "ver", "bits": 2, "const": 1 },
            { "name": "flags", "bits": 2, "min": 0, "max": 3 },
            { "name": "tkl", "bits": 4, "length_of": "tok" }
          ]
        },
        { "name": "tok", "type": "bytes", "length_field": "tkl", "min_len": 0, "max_len": 15 },
        { "name": "chunks", "type": "chunk_list", "layout": "ltvc", "tag_width": 4, "len_width": 2, "checksum": "crc32_ieee", "min_items": 0, "max_items": 4 }
      ]
    })"));
    return spec;
}

const mutforge::FrameSpec& switch_crc16_spec() {
    static const mutforge::FrameSpec spec = mutforge::FrameSpec::from_json(mutforge::Json::parse(R"({
      "name": "self_fuzz_switch",
      "fields": [
        { "name": "id", "type": "u8" },
        { "name": "op", "type": "u8" },
        {
          "name": "pdu",
          "type": "switch",
          "discriminator": "op",
          "cases": [
            { "when": [1, 2], "fields": [{ "name": "a", "type": "u16", "endian": "be" }] },
            {
              "when": [16],
              "fields": [
                { "name": "cnt", "type": "length_of", "width": 1, "target": "vals" },
                { "name": "vals", "type": "bytes", "length_field": "cnt", "min_len": 0, "max_len": 32 }
              ]
            }
          ],
          "default": [{ "name": "raw", "type": "bytes", "min_len": 0, "max_len": 16 }]
        },
        { "name": "crc", "type": "checksum", "algo": "crc16_modbus", "endian": "le", "from": "id", "to": "pdu" }
      ]
    })"));
    return spec;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // 1. Fuzz strict RFC-8259 JSON parser and FrameSpec schema validator.
    try {
        auto parsed = mutforge::Json::parse(std::string_view(reinterpret_cast<const char*>(data), size));
        (void)parsed.dump();
        if (parsed.is_object() && parsed.contains("fields")) {
            (void)mutforge::FrameSpec::from_json(parsed);
        }
    } catch (const std::exception&) {
    }

    // 2. Fuzz wire-level parse_frame + serialize_frame across TLV, bitfield, chunk_list, and switch.
    mutforge::FrameInstance inst;
    if (mutforge::parse_frame(demo_tlv_spec(), {data, size}, inst)) {
        (void)mutforge::serialize_frame(demo_tlv_spec(), inst, true);
    }
    if (mutforge::parse_frame(bitfield_chunk_spec(), {data, size}, inst)) {
        (void)mutforge::serialize_frame(bitfield_chunk_spec(), inst, true);
    }
    if (mutforge::parse_frame(switch_crc16_spec(), {data, size}, inst)) {
        (void)mutforge::serialize_frame(switch_crc16_spec(), inst, true);
    }
    return 0;
}
