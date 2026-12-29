#include "../src/frame_v3.hpp"
#include <mutforge/frame_spec.hpp>
#include <mutforge/json.hpp>
#include <mutforge/mutator.hpp>
#include <mutforge/sample_infer.hpp>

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

const mutforge::StructureMutator& v3_container_mut() {
    static const mutforge::StructureMutator m(mutforge::FrameSpec::from_json(mutforge::Json::parse(R"({
      "name": "self_fuzz_v3",
      "max_frame_size": 512,
      "fields": [
        { "name": "hlen", "type": "length_of", "width": 2, "endian": "le", "target": "hdr" },
        { "name": "hdr", "type": "json_block", "length_field": "hlen", "min_len": 2, "max_len": 128, "template": { "a": 1, "b": [2, 3] } },
        { "name": "pad", "type": "align", "alignment": 8, "fill": 0 },
        { "name": "off", "type": "offset_of", "width": 4, "endian": "le", "target": "body" },
        { "name": "body", "type": "bytes", "min_len": 0, "max_len": 128, "transform": "zlib" }
      ]
    })")),
                                              strict_cfg());
    return m;
}

const mutforge::StructureMutator& v3_session_mut() {
    static const mutforge::StructureMutator m(mutforge::FrameSpec::from_json(mutforge::Json::parse(R"({
      "name": "self_fuzz_session",
      "max_frame_size": 512,
      "mode": "session",
      "session_framing": "u16_be",
      "frames": {
        "open": [{ "name": "op", "type": "const_bytes", "hex": "01" }, { "name": "sid", "type": "u16", "endian": "be" }],
        "data": [{ "name": "op", "type": "const_bytes", "hex": "02" }, { "name": "sid", "type": "u16", "endian": "be" }, { "name": "p", "type": "bytes", "min_len": 0, "max_len": 16 }]
      },
      "sequence": {
        "min_frames": 1,
        "max_frames": 4,
        "initial": ["open", "data"],
        "bindings": [{ "to": "data.sid", "from": "open.sid" }]
      }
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
    // 1. Fuzz strict RFC-8259 JSON parser, FrameSpec schema validator, and StructureMutator compilation/execution.
    try {
        auto parsed = mutforge::Json::parse(std::string_view(reinterpret_cast<const char*>(data), size));
        (void)parsed.dump();
        if (parsed.is_object() && (parsed.contains("fields") || parsed.contains("frames"))) {
            auto spec = mutforge::FrameSpec::from_json(parsed);
            if (spec.fields.size() <= 32 && spec.session_frames.size() <= 8 && spec.max_frame_size <= 4096) {
                mutforge::StructureMutator sm(std::move(spec));
                auto g = sm.generate_bytes(static_cast<uint64_t>(size) + 1ULL, 512);
                if (!g.empty()) {
                    g.resize(512);
                    (void)sm.mutate(g.data(), std::min<size_t>(g.size(), 128), 512, 7U, nullptr);
                }
            }
        }
    } catch (const std::exception&) {
    }

    // 2. Fuzz zero-dep zlib stored-block decoder and PCAP/PCAPNG parser.
    std::vector<uint8_t> zout;
    (void)mutforge::internal::zlib_try_unwrap_stored({data, size}, zout);
    (void)mutforge::parse_pcap_bytes({data, size});

    // 3. Fuzz wire parse + repair + inspect + mutate + crossover + SpanTape across v1/v2/v3 specs.
    std::vector<uint8_t> repaired;
    std::vector<uint8_t> scratch(512);
    const uint32_t seed = size >= 4
                              ? (static_cast<uint32_t>(data[0]) | (static_cast<uint32_t>(data[1]) << 8U) |
                                 (static_cast<uint32_t>(data[2]) << 16U) | (static_cast<uint32_t>(data[3]) << 24U))
                              : static_cast<uint32_t>(size + 1);
    for (const auto* m : {&demo_tlv_mut(), &v2_stream_mut(), &v3_container_mut(), &v3_session_mut()}) {
        if (m->repair({data, size}, repaired) && m->spec().mode == mutforge::FrameMode::Frame) {
            (void)mutforge::inspect_frame(m->spec(), {data, size});
        }
        if (size <= scratch.size()) {
            std::copy_n(data, size, scratch.data());
            (void)m->mutate(scratch.data(), size, scratch.size(), seed, nullptr);
            std::copy_n(data, size, scratch.data());
            (void)m->mutate_in_place(scratch.data(), size, seed);
        }
        const size_t half = size / 2;
        (void)m->crossover({data, half}, {data + half, size - half}, scratch.data(), scratch.size(), seed ^ 0xA5A5U);
    }

    // 4. Fuzz sample_infer when buffer splits cleanly into 3 non-empty chunks.
    if (size >= 12 && size <= 256) {
        const size_t c = size / 3;
        std::vector<std::vector<uint8_t>> samples = {
            {data, data + c},
            {data + c, data + 2 * c},
            {data + 2 * c, data + size},
        };
        try {
            (void)mutforge::infer_frame_spec(samples);
        } catch (const std::exception&) {
        }
    }
    return 0;
}
