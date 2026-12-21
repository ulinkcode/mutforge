#include <mutforge/frame_spec.hpp>
#include <mutforge/json.hpp>
#include <mutforge/mutator.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string_view>
#include <vector>

namespace {

mutforge::MutatorConfig strict_cfg() {
    mutforge::MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    return cfg;
}

const mutforge::StructureMutator& demo_tlv_mut() {
    static const mutforge::StructureMutator m(mutforge::FrameSpec::from_json(mutforge::Json::parse(R"({
      "name": "self_fuzz_tlv",
      "fields": [
        { "name": "magic", "type": "const_bytes", "ascii": "MF" },
        { "name": "len", "type": "length_of", "width": 2, "endian": "be", "target": "tlvs" },
        { "name": "tlvs", "type": "tlv_list", "length_field": "len", "tag_width": 1, "len_width": 1, "min_items": 0, "max_items": 8 },
        { "name": "crc", "type": "checksum", "algo": "crc32_ieee", "endian": "be", "from": "magic", "to": "tlvs" }
      ]
    })")),
                                              strict_cfg());
    return m;
}

const mutforge::StructureMutator& bitfield_chunk_mut() {
    static const mutforge::StructureMutator m(mutforge::FrameSpec::from_json(mutforge::Json::parse(R"({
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
    })")),
                                              strict_cfg());
    return m;
}

const mutforge::StructureMutator& v2_stream_mut() {
    static const mutforge::StructureMutator m(mutforge::FrameSpec::from_json(mutforge::Json::parse(R"({
      "name": "self_fuzz_v2",
      "max_frame_size": 512,
      "$defs": {
        "kv": [
          { "name": "k", "type": "cstring", "min_len": 0, "max_len": 12, "charset": "printable" },
          { "name": "v", "type": "varint", "encoding": "uleb128" }
        ]
      },
      "fields": [
        { "name": "blen", "type": "length_of", "encoding": "mqtt", "target": "body" },
        {
          "name": "body",
          "type": "struct",
          "length_field": "blen",
          "fields": [
            { "name": "cnt", "type": "count_of", "width": 1, "target": "items" },
            { "name": "items", "type": "repeat", "count_field": "cnt", "min_items": 0, "max_items": 6, "item_ref": "kv" }
          ]
        },
        { "name": "crc", "type": "checksum", "algo": "crc16_modbus", "endian": "le", "from": "blen", "to": "body" }
      ]
    })")),
                                              strict_cfg());
    return m;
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

    // 2. Fuzz wire parse + repair + inspect + mutate + crossover across v1 and v2 specs.
    std::vector<uint8_t> repaired;
    std::vector<uint8_t> scratch(512);
    const uint32_t seed = size >= 4
                              ? (static_cast<uint32_t>(data[0]) | (static_cast<uint32_t>(data[1]) << 8U) |
                                 (static_cast<uint32_t>(data[2]) << 16U) | (static_cast<uint32_t>(data[3]) << 24U))
                              : static_cast<uint32_t>(size + 1);
    for (const auto* m : {&demo_tlv_mut(), &bitfield_chunk_mut(), &v2_stream_mut()}) {
        if (m->repair({data, size}, repaired)) {
            (void)mutforge::inspect_frame(m->spec(), {data, size});
        }
        if (size <= scratch.size()) {
            std::copy_n(data, size, scratch.data());
            (void)m->mutate(scratch.data(), size, scratch.size(), seed, nullptr);
        }
        const size_t half = size / 2;
        (void)m->crossover({data, half}, {data + half, size - half}, scratch.data(), scratch.size(), seed ^ 0xA5A5U);
    }
    return 0;
}
