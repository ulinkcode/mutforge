#include "test_framework.hpp"

#include "../src/frame_v3.hpp"
#include <mutforge/frame_spec.hpp>
#include <mutforge/mutator.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace {

using namespace mutforge;

MF_TEST(v3_align_and_offset_of_roundtrip) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "align_offset_test",
      "max_frame_size": 512,
      "fields": [
        { "name": "magic", "type": "const_bytes", "hex": "4d46" },
        { "name": "data_off", "type": "offset_of", "width": 2, "endian": "be", "target": "data" },
        { "name": "hdr_len", "type": "length_of", "width": 1, "target": "hdr" },
        { "name": "hdr", "type": "bytes", "length_field": "hdr_len", "min_len": 1, "max_len": 100 },
        { "name": "pad", "type": "align", "alignment": 8, "fill": 0 },
        { "name": "data", "type": "bytes", "min_len": 4, "max_len": 16 }
      ]
    })"));
    StructureMutator mut(spec);
    for (uint64_t s = 1; s <= 24; ++s) {
        auto bytes = mut.generate_bytes(s, spec.max_frame_size);
        std::string reason;
        MF_EXPECT(validate_sample_strict(spec, bytes, &reason));
    }

    // Regression: varint length_of expanding from 1 -> 2 bytes must recompute offset_of.
    auto vspec = FrameSpec::from_json(Json::parse(R"({
      "name": "varint_offset_test",
      "max_frame_size": 512,
      "fields": [
        { "name": "magic", "type": "const_bytes", "hex": "4d46" },
        { "name": "data_off", "type": "offset_of", "width": 2, "endian": "be", "target": "data" },
        { "name": "hdr_len", "type": "length_of", "encoding": "uleb128", "target": "hdr" },
        { "name": "hdr", "type": "bytes", "length_field": "hdr_len", "min_len": 1, "max_len": 200 },
        { "name": "data", "type": "bytes", "min_len": 4, "max_len": 16 }
      ]
    })"));
    auto hdr = std::vector<uint8_t>(140, 0x41);
    FrameInstance inst;
    inst.values.resize(vspec.fields.size());
    inst.values[0].bytes_val = {0x4d, 0x46};
    inst.values[2].uint_val = 1;
    inst.values[3].bytes_val = hdr;
    inst.values[4].bytes_val = {0xde, 0xad, 0xbe, 0xef};
    auto ser = serialize_frame(vspec, inst, true);
    // magic(2) + data_off(2) + uleb128(140)=2 + hdr(140) = 146.
    MF_EXPECT_EQ(read_uint(ser.bytes, 2, 2, Endian::Big), uint64_t{146});
    MF_EXPECT(validate_sample_strict(vspec, ser.bytes));
}

MF_TEST(v3_json_block_safetensors_roundtrip_and_mutate) {
    const std::string root = MUTFORGE_SOURCE_DIR;
    auto spec = FrameSpec::load_file(root + "/specs/ai_infra/safetensors.spec.json");
    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    StructureMutator mut(spec, cfg);
    auto buf = mut.generate_bytes(7, spec.max_frame_size);
    MF_EXPECT(validate_sample_strict(spec, buf));

    const uint64_t hdr_len = read_uint(buf, 0, 8, Endian::Little);
    MF_EXPECT(hdr_len >= 2 && 8 + hdr_len <= buf.size());
    const std::string_view jview(reinterpret_cast<const char*>(buf.data() + 8), static_cast<size_t>(hdr_len));
    auto parsed = Json::parse(jview);
    MF_EXPECT(parsed.is_object());

    buf.resize(spec.max_frame_size);
    size_t sz = 8 + static_cast<size_t>(hdr_len);
    for (uint32_t i = 1; i <= 20; ++i) {
        sz = mut.mutate(buf.data(), sz, spec.max_frame_size, i);
        MF_EXPECT(sz >= 10);
        const uint64_t hlen = read_uint(buf, 0, 8, Endian::Little);
        MF_EXPECT(8 + hlen <= sz);
        (void)Json::parse(std::string_view(reinterpret_cast<const char*>(buf.data() + 8), static_cast<size_t>(hlen)));
    }
}

MF_TEST(v3_zlib_stored_wrap_unwrap) {
    const std::vector<uint8_t> raw = {0x00, 0x01, 0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    const auto z = internal::zlib_wrap_stored(raw);
    MF_EXPECT(internal::looks_like_zlib_header(z));
    std::vector<uint8_t> out;
    MF_EXPECT(internal::zlib_try_unwrap_stored(z, out));
    MF_EXPECT(out == raw);

    // Corrupt adler32 trailer -> unwrap must reject
    auto bad = z;
    bad.back() ^= 0x01U;
    MF_EXPECT(!internal::zlib_try_unwrap_stored(bad, out));

    // Built-in specs/files/zlib.spec.json roundtrip
    const std::string root = MUTFORGE_SOURCE_DIR;
    auto spec = FrameSpec::load_file(root + "/specs/files/zlib.spec.json");
    StructureMutator mut(spec);
    for (uint64_t s = 1; s <= 10; ++s) {
        auto frame = mut.generate_bytes(s, spec.max_frame_size);
        std::string reason;
        MF_EXPECT(validate_sample_strict(spec, frame, &reason));
    }
}

MF_TEST(v3_session_mode_someip_and_uds) {
    // Verify built-in single-frame someip_sd spec (matches real vsomeip SD deserializer).
    const std::string root = MUTFORGE_SOURCE_DIR;
    {
        auto spec = FrameSpec::load_file(root + "/specs/automotive/someip_sd.spec.json");
        MutatorConfig cfg;
        cfg.bad_length_percent = 0;
        cfg.bad_checksum_percent = 0;
        cfg.raw_fallback_percent = 0;
        StructureMutator mut(spec, cfg);
        auto buf = mut.generate_bytes(11, spec.max_frame_size);
        std::string reason;
        MF_EXPECT(validate_sample_strict(spec, buf, &reason));

        size_t sz = buf.size();
        buf.resize(spec.max_frame_size);
        for (uint32_t i = 1; i <= 30; ++i) {
            sz = mut.mutate(buf.data(), sz, spec.max_frame_size, i);
            MF_EXPECT(sz >= 12);
        }
    }

    // Verify experimental session mode with non-overlapping frame tags and cross-frame bindings.
    auto session_spec = FrameSpec::from_json(Json::parse(R"({
      "name": "non_overlapping_session",
      "max_frame_size": 512,
      "mode": "session",
      "session_framing": "u16_be",
      "frames": {
        "open": [
          { "name": "tag", "type": "const_bytes", "hex": "01" },
          { "name": "sid", "type": "u16", "endian": "be", "min": 1, "max": 1000 }
        ],
        "data": [
          { "name": "tag", "type": "const_bytes", "hex": "02" },
          { "name": "sid", "type": "u16", "endian": "be", "min": 1, "max": 1000 },
          { "name": "payload", "type": "bytes", "min_len": 1, "max_len": 16 }
        ]
      },
      "sequence": {
        "min_frames": 2,
        "max_frames": 4,
        "initial": ["open", "data"],
        "bindings": [{ "to": "data.sid", "from": "open.sid" }]
      }
    })"));
    StructureMutator smut(session_spec);
    auto sbuf = smut.generate_bytes(7, session_spec.max_frame_size);
    std::string reason;
    MF_EXPECT(validate_sample_strict(session_spec, sbuf, &reason));
    // Corrupt data.sid and verify repair() restores cross-frame binding with open.sid.
    MF_EXPECT(sbuf.size() >= 10);
    sbuf[9] ^= 0xFFU;
    std::vector<uint8_t> repaired;
    MF_EXPECT(smut.repair(sbuf, repaired));
    MF_EXPECT_EQ(repaired[3], repaired[8]);
    MF_EXPECT_EQ(repaired[4], repaired[9]);
}

} // namespace

int main() { return mutforge::test::run_all(); }
