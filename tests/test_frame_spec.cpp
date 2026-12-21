#include "test_framework.hpp"
#include <mutforge/checksum.hpp>
#include <mutforge/frame_spec.hpp>

using namespace mutforge;

MF_TEST(checksum_known_vectors) {
    const std::string s = "123456789";
    std::span<const uint8_t> sp(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    MF_EXPECT_EQ(crc32_ieee(sp), uint32_t{0xCBF43926U});
    MF_EXPECT_EQ(xor8(sp), uint8_t{0x31});
    MF_EXPECT_EQ(sum16(sp), uint16_t{0x01DD});

    // RFC 1071 standard IPv4 header checksum example -> 0xB861
    const uint8_t ip_hdr[] = {
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11,
        0x00, 0x00, 0xC0, 0xA8, 0x00, 0x01, 0xC0, 0xA8, 0x00, 0xC7,
    };
    MF_EXPECT_EQ(inet_csum16(ip_hdr), uint16_t{0xB861});
}

MF_TEST(self_covered_checksum_and_tlv_length_field) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "self_csum_and_tlv",
      "fields": [
        { "name": "ver", "type": "u8", "min": 1, "max": 1 },
        { "name": "flags", "type": "u8", "min": 0, "max": 15 },
        { "name": "csum", "type": "checksum", "algo": "inet_csum16", "endian": "be", "from": "ver", "to": "tlvs" },
        { "name": "tlv_len", "type": "length_of", "width": 2, "endian": "be", "target": "tlvs" },
        { "name": "tlvs", "type": "tlv_list", "length_field": "tlv_len", "tag_width": 1, "len_width": 1, "min_items": 1, "max_items": 4 }
      ]
    })"));

    FrameInstance inst;
    inst.values.resize(spec.fields.size());
    inst.values[0].uint_val = 1;
    inst.values[1].uint_val = 3;
    inst.values[2].uint_val = 0xDEAD; // stale non-zero value must be zeroed before checksum
    inst.values[4].tlv_val = {{0x05, {0x11, 0x22}}};

    auto ser = serialize_frame(spec, inst, true);
    // Computing inet_csum16 over entire packet with valid checksum at even offset must yield 0x0000
    MF_EXPECT_EQ(inet_csum16(ser.bytes), uint16_t{0});

    FrameInstance parsed;
    MF_EXPECT(parse_frame(spec, ser.bytes, parsed));
    MF_EXPECT_EQ(parsed.values[4].tlv_val.size(), size_t{1});
}

MF_TEST(parse_frame_rejects_huge_u64_length_without_overflow) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "u64_len",
      "fields": [
        { "name": "len", "type": "length_of", "width": 8, "endian": "be", "target": "body" },
        { "name": "body", "type": "bytes", "length_field": "len", "min_len": 0, "max_len": 64 }
      ]
    })"));
    const uint8_t malicious[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x41, 0x42};
    FrameInstance out;
    MF_EXPECT(!parse_frame(spec, malicious, out));
}

MF_TEST(rejects_invalid_specs) {
    auto expect_throw = [](const char* json_str) {
        bool threw = false;
        try {
            (void)FrameSpec::from_json(Json::parse(json_str));
        } catch (const std::exception&) {
            threw = true;
        }
        MF_EXPECT(threw);
    };
    // Checksum from > to
    expect_throw(
        R"({"name":"bad1","fields":[{"name":"a","type":"u8"},{"name":"b","type":"u8"},{"name":"c","type":"checksum","algo":"xor8","from":"b","to":"a"}]})");
    // length_field refers to const_bytes
    expect_throw(
        R"({"name":"bad2","fields":[{"name":"m","type":"const_bytes","ascii":"AB"},{"name":"p","type":"bytes","length_field":"m"}]})");
    // tlv_list max_val_len > 255 with len_width=1
    expect_throw(R"({"name":"bad3","fields":[{"name":"t","type":"tlv_list","len_width":1,"max_val_len":300}]})");
    // Ambiguous two unbounded variable fields
    expect_throw(
        R"({"name":"bad4","fields":[{"name":"a","type":"bytes","min_len":0,"max_len":16},{"name":"b","type":"bytes","min_len":0,"max_len":16}]})");
    // BitField bits sum mismatch
    expect_throw(
        R"({"name":"bad5","fields":[{"name":"bf","type":"bitfield","width":1,"parts":[{"name":"a","bits":3},{"name":"b","bits":3}]}]})");
}

MF_TEST(bitfield_pack_unpack_and_length_of_part) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "coap_like_bitfield",
      "fields": [
        {
          "name": "hdr0",
          "type": "bitfield",
          "width": 1,
          "parts": [
            { "name": "ver", "bits": 2, "const": 1 },
            { "name": "type", "bits": 2, "enum": [0, 1, 2, 3] },
            { "name": "tkl", "bits": 4, "length_of": "token" }
          ]
        },
        { "name": "code", "type": "u8", "enum": [1, 2, 3, 4] },
        { "name": "msg_id", "type": "u16", "endian": "be" },
        { "name": "token", "type": "bytes", "length_field": "tkl", "min_len": 0, "max_len": 8 },
        { "name": "body", "type": "bytes", "min_len": 0, "max_len": 32 }
      ]
    })"));

    FrameInstance inst;
    inst.values.resize(spec.fields.size());
    inst.values[0].bit_parts = {0, 2, 0}; // ver=0 repaired to 1; tkl=0 repaired to 3
    inst.values[1].uint_val = 1;
    inst.values[2].uint_val = 0x1234;
    inst.values[3].bytes_val = {0xAA, 0xBB, 0xCC};
    inst.values[4].bytes_val = {0xFF, 0x41, 0x42};

    auto ser = serialize_frame(spec, inst, true);
    // hdr0 = (1 << 6) | (2 << 4) | 3 = 0x63
    MF_EXPECT_EQ(ser.bytes[0], uint8_t{0x63});
    MF_EXPECT_EQ(ser.bytes.size(), size_t{10});

    FrameInstance parsed;
    MF_EXPECT(parse_frame(spec, ser.bytes, parsed));
    MF_EXPECT_EQ(parsed.values[0].bit_parts[0], uint64_t{1});
    MF_EXPECT_EQ(parsed.values[0].bit_parts[1], uint64_t{2});
    MF_EXPECT_EQ(parsed.values[0].bit_parts[2], uint64_t{3});
    MF_EXPECT_EQ(parsed.values[3].bytes_val.size(), size_t{3});
    MF_EXPECT_EQ(parsed.values[4].bytes_val.size(), size_t{3});

    // Wrong const ver (ver=2 -> 0xA3) must fail parse_frame
    ser.bytes[0] = 0xA3;
    MF_EXPECT(!parse_frame(spec, ser.bytes, parsed));
}

MF_TEST(chunk_list_ltvc_png_style_crc_repair_and_parse) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "png_chunks_only",
      "fields": [
        { "name": "sig", "type": "const_bytes", "hex": "89504e470d0a1a0a" },
        {
          "name": "chunks",
          "type": "chunk_list",
          "layout": "ltvc",
          "tag_width": 4,
          "len_width": 4,
          "endian": "be",
          "checksum": "crc32_ieee",
          "checksum_scope": "tag_and_value",
          "tags_ascii": ["PLTE", "IDAT"],
          "min_items": 1,
          "max_items": 4,
          "min_val_len": 0,
          "max_val_len": 32
        },
        { "name": "iend", "type": "const_bytes", "hex": "0000000049454e44ae426082" }
      ]
    })"));

    FrameInstance inst;
    inst.values.resize(spec.fields.size());
    inst.values[1].tlv_val = {
        {0x504C5445ULL, {0x01, 0x02, 0x03}}, // PLTE (3 bytes)
        {0x49444154ULL, {0x78, 0x9C}},       // IDAT (2 bytes)
    };
    auto ser = serialize_frame(spec, inst, true);
    // 8 (sig) + (4+4+3+4) + (4+4+2+4) + 12 (IEND) = 49 bytes
    MF_EXPECT_EQ(ser.bytes.size(), size_t{49});
    const uint32_t expected_crc0 = crc32_ieee(std::span<const uint8_t>(ser.bytes.data() + 12, 7));
    MF_EXPECT_EQ(read_uint(ser.bytes, 19, 4, Endian::Big), static_cast<uint64_t>(expected_crc0));

    FrameInstance parsed;
    MF_EXPECT(parse_frame(spec, ser.bytes, parsed));
    MF_EXPECT_EQ(parsed.values[1].tlv_val.size(), size_t{2});
    MF_EXPECT_EQ(parsed.values[1].tlv_val[0].tag, uint64_t{0x504C5445ULL});
    MF_EXPECT_EQ(parsed.values[1].tlv_val[1].value.size(), size_t{2});
}

MF_TEST(frame_spec_serialize_repair_and_parse) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/targets/demo_proto/demo_proto.spec.json";
    auto spec = FrameSpec::load_file(spec_path);
    MF_EXPECT_EQ(spec.fields.size(), size_t{8});

    FrameInstance inst;
    inst.values.resize(spec.fields.size());
    inst.values[1].uint_val = 1; // version
    inst.values[2].uint_val = 3; // msg_type = DIAG
    inst.values[3].uint_val = 2; // flags
    inst.values[4].uint_val = 0; // reserved
    inst.values[6].tlv_val = {
        {0x10, {0xAA, 0x01}},
        {0x20, {0x01, 0x02, 0x03, 0x04}},
    };

    auto ser = serialize_frame(spec, inst, true);
    // 10-byte header + (2+2) + (2+4) TLVs + 4-byte CRC32 = 24 bytes
    MF_EXPECT_EQ(ser.bytes.size(), size_t{24});
    // payload_len at offset 8 must be repaired to 10
    MF_EXPECT_EQ(read_uint(ser.bytes, 8, 2, Endian::Big), uint64_t{10});
    // trailing CRC32 must match IEEE CRC32 of bytes [0..20)
    const uint32_t expected_crc = crc32_ieee(std::span<const uint8_t>(ser.bytes.data(), 20));
    MF_EXPECT_EQ(read_uint(ser.bytes, 20, 4, Endian::Big), static_cast<uint64_t>(expected_crc));

    FrameInstance parsed;
    MF_EXPECT(parse_frame(spec, ser.bytes, parsed));
    MF_EXPECT_EQ(parsed.values[2].uint_val, uint64_t{3});
    MF_EXPECT_EQ(parsed.values[6].tlv_val.size(), size_t{2});
    MF_EXPECT_EQ(parsed.values[6].tlv_val[0].tag, uint64_t{0x10});
    MF_EXPECT_EQ(parsed.values[6].tlv_val[1].value.size(), size_t{4});
}

int main() { return mutforge::test::run_all(); }
