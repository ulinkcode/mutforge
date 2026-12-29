#include "test_framework.hpp"
#include <mutforge/checksum.hpp>
#include <mutforge/frame_spec.hpp>
#include <mutforge/mutator.hpp>

using namespace mutforge;

MF_TEST(checksum_known_vectors) {
    const std::string s = "123456789";
    std::span<const uint8_t> sp(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    MF_EXPECT_EQ(crc32_ieee(sp), uint32_t{0xCBF43926U});
    MF_EXPECT_EQ(crc16_modbus(sp), uint16_t{0x4B37U});
    MF_EXPECT_EQ(adler32(sp), uint32_t{0x091E01DEU});
    MF_EXPECT_EQ(xor8(sp), uint8_t{0x31});
    MF_EXPECT_EQ(sum16(sp), uint16_t{0x01DD});

    const std::string wiki = "Wikipedia";
    std::span<const uint8_t> wsp(reinterpret_cast<const uint8_t*>(wiki.data()), wiki.size());
    MF_EXPECT_EQ(adler32(wsp), uint32_t{0x11E60398U});

    // RFC 1071 standard IPv4 header checksum example -> 0xB861
    const uint8_t ip_hdr[] = {
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11,
        0x00, 0x00, 0xC0, 0xA8, 0x00, 0x01, 0xC0, 0xA8, 0x00, 0xC7,
    };
    MF_EXPECT_EQ(inet_csum16(ip_hdr), uint16_t{0xB861});

    // NIST FIPS 180-4 SHA-256 vectors
    MF_EXPECT_EQ(sha256_hex({}), std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    const std::string abc = "abc";
    MF_EXPECT_EQ(sha256_hex(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(abc.data()), abc.size())),
                 std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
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
    // Switch duplicate `when` value
    expect_throw(
        R"({"name":"bad6","fields":[{"name":"op","type":"u8"},{"name":"p","type":"switch","discriminator":"op","cases":[{"when":[1],"fields":[]},{"when":[1],"fields":[]}]}]})");
    // Switch unknown discriminator
    expect_throw(
        R"({"name":"bad7","fields":[{"name":"p","type":"switch","discriminator":"missing","cases":[{"when":[1],"fields":[]}]}]})");
    // Out-of-range u8 enum (256 must NOT silently wrap to 0)
    expect_throw(R"({"name":"bad8","fields":[{"name":"x","type":"u8","enum":[256]}]})");
    // Out-of-range u8 max
    expect_throw(R"({"name":"bad9","fields":[{"name":"x","type":"u8","max":300}]})");
    // Out-of-range 2-bit bitfield part const (max is 3)
    expect_throw(
        R"({"name":"bad10","fields":[{"name":"bf","type":"bitfield","width":1,"parts":[{"name":"a","bits":2,"const":4},{"name":"b","bits":6}]}]})");
    // Out-of-range 1-byte tlv tag
    expect_throw(R"({"name":"bad11","fields":[{"name":"t","type":"tlv_list","tag_width":1,"tags":[256]}]})");
    // Out-of-range switch when value for u8 discriminator
    expect_throw(
        R"({"name":"bad12","fields":[{"name":"op","type":"u8"},{"name":"p","type":"switch","discriminator":"op","cases":[{"when":[256],"fields":[]}]}]})");
    // Zero max_frame_size
    expect_throw(R"({"name":"bad13","max_frame_size":0,"fields":[{"name":"x","type":"u8"}]})");
    // const_bytes with both hex and ascii
    expect_throw(R"({"name":"bad14","fields":[{"name":"m","type":"const_bytes","hex":"4142","ascii":"AB"}]})");
    // Minimum encoded size (8 bytes) exceeds max_frame_size (4 bytes)
    expect_throw(
        R"({"name":"bad15","max_frame_size":4,"fields":[{"name":"a","type":"const_bytes","ascii":"ABCD"},{"name":"b","type":"u32"}]})");
    // Empty root name
    expect_throw(R"({"name":"","fields":[{"name":"a","type":"u8"}]})");
    // Non-string description
    expect_throw(R"({"name":"bad16","description":123,"fields":[{"name":"a","type":"u8"}]})");
    // Non-string nested metadata must match the schema at every object level
    expect_throw(
        R"({"name":"bad17","fields":[{"name":"b","type":"bitfield","width":1,"parts":[{"name":"p","bits":8,"description":123}]}]})");
    expect_throw(
        R"({"name":"bad18","fields":[{"name":"d","type":"u8"},{"name":"s","type":"switch","discriminator":"d","cases":[{"when":1,"description":123,"fields":[]}]}]})");
}

MF_TEST(strict_sample_validation_rejects_bad_crc_enum_and_tags) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/targets/demo_proto/demo_proto.spec.json";
    auto spec = FrameSpec::load_file(spec_path);

    FrameInstance inst;
    inst.values.resize(spec.fields.size());
    inst.values[1].uint_val = 1; // version
    inst.values[2].uint_val = 3; // msg_type = DIAG (in enum [1,2,3])
    inst.values[3].uint_val = 2; // flags
    inst.values[4].uint_val = 0; // reserved
    inst.values[6].tlv_val = {{0x10, {0xAA, 0xBB}}};

    auto ser = serialize_frame(spec, inst, true);
    std::string reason;
    MF_EXPECT(validate_sample_strict(spec, ser.bytes, &reason));

    // Flip trailing CRC32 byte -> MUST fail strict validation even though parse_frame succeeds.
    auto bad_crc = ser.bytes;
    bad_crc.back() ^= 0xFF;
    FrameInstance permissive;
    MF_EXPECT(parse_frame(spec, bad_crc, permissive));
    MF_EXPECT(!validate_sample_strict(spec, bad_crc, &reason));
    MF_EXPECT(reason.find("crc32") != std::string::npos);

    // Out-of-enum msg_type (99) with repaired CRC32 -> MUST still fail strict validation.
    FrameInstance bad_enum_inst = inst;
    bad_enum_inst.values[2].uint_val = 99;
    auto bad_enum = serialize_frame(spec, bad_enum_inst, true);
    MF_EXPECT(!validate_sample_strict(spec, bad_enum.bytes, &reason));
    MF_EXPECT(reason.find("enum") != std::string::npos);

    // Disallowed TLV tag (0x99) with repaired CRC32 -> MUST fail strict validation.
    FrameInstance bad_tag_inst = inst;
    bad_tag_inst.values[6].tlv_val = {{0x99, {0x01}}};
    auto bad_tag = serialize_frame(spec, bad_tag_inst, true);
    MF_EXPECT(!validate_sample_strict(spec, bad_tag.bytes, &reason));
    MF_EXPECT(reason.find("tag") != std::string::npos);
}

MF_TEST(rejects_unknown_keys_with_typo_suggestions) {
    auto expect_error_contains = [](const char* json_str, const char* expected_substr) {
        std::string msg;
        try {
            (void)FrameSpec::from_json(Json::parse(json_str));
        } catch (const std::exception& e) {
            msg = e.what();
        }
        MF_EXPECT(!msg.empty());
        MF_EXPECT(msg.find(expected_substr) != std::string::npos);
    };

    // Root typo: max_frame_szie -> did you mean 'max_frame_size'?
    expect_error_contains(R"({"name":"typo1","max_frame_szie":1024,"fields":[{"name":"x","type":"u8"}]})",
                          "did you mean 'max_frame_size'");
    // Field typo: endain -> did you mean 'endian'?
    expect_error_contains(R"({"name":"typo2","fields":[{"name":"x","type":"u16","endain":"be"}]})",
                          "did you mean 'endian'");
    // Bitfield part unknown key
    expect_error_contains(
        R"({"name":"typo3","fields":[{"name":"bf","type":"bitfield","width":1,"parts":[{"name":"a","bits":8,"len_of":"x"}]}]})",
        "unknown key 'len_of'");
    // Switch case typo: whem -> did you mean 'when'?
    expect_error_contains(
        R"({"name":"typo4","fields":[{"name":"op","type":"u8"},{"name":"p","type":"switch","discriminator":"op","cases":[{"whem":[1],"fields":[]}]}]})",
        "did you mean 'when'");
}

MF_TEST(fixed_size_bytes_coexists_with_trailing_variable_payload) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "fixed_plus_var_bytes",
      "fields": [
        { "name": "nonce", "type": "bytes", "min_len": 4, "max_len": 4 },
        { "name": "kind", "type": "u8" },
        { "name": "payload", "type": "bytes", "min_len": 0, "max_len": 32 }
      ]
    })"));
    const uint8_t raw[] = {0xAA, 0xBB, 0xCC, 0xDD, 0x07, 0x01, 0x02, 0x03};
    FrameInstance parsed;
    MF_EXPECT(parse_frame(spec, raw, parsed));
    MF_EXPECT_EQ(parsed.values[0].bytes_val.size(), size_t{4});
    MF_EXPECT_EQ(parsed.values[1].uint_val, uint64_t{7});
    MF_EXPECT_EQ(parsed.values[2].bytes_val.size(), size_t{3});
}

MF_TEST(switch_modbus_rtu_roundtrip_and_crc16) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/specs/network/modbus_rtu.spec.json";
    auto spec = FrameSpec::load_file(spec_path);

    // Modbus RTU Read Holding Registers (fc=3): slave=0x01, fc=0x03, start=0x0000, qty=0x000A -> CRC16 LE 0xCDC5
    const uint8_t raw[] = {0x01, 0x03, 0x00, 0x00, 0x00, 0x0A, 0xC5, 0xCD};
    FrameInstance parsed;
    MF_EXPECT(parse_frame(spec, raw, parsed));
    MF_EXPECT_EQ(parsed.values[0].uint_val, uint64_t{1});
    MF_EXPECT_EQ(parsed.values[1].uint_val, uint64_t{3});
    MF_EXPECT_EQ(parsed.values[2].switch_case_idx, 0);
    MF_EXPECT_EQ(parsed.values[2].switch_values.size(), size_t{2});
    MF_EXPECT_EQ(parsed.values[2].switch_values[1].uint_val, uint64_t{10});

    auto reser = serialize_frame(spec, parsed, true);
    MF_EXPECT_EQ(reser.bytes.size(), sizeof(raw));
    for (size_t i = 0; i < sizeof(raw); ++i) {
        MF_EXPECT_EQ(reser.bytes[i], raw[i]);
    }
}

MF_TEST(le_endian_negative_bias_and_tlvc_value_scope) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "le_bias_tlvc",
      "fields": [
        { "name": "len_minus_1", "type": "length_of", "width": 2, "endian": "le", "target": "body", "bias": -1 },
        { "name": "body", "type": "bytes", "length_field": "len_minus_1", "min_len": 1, "max_len": 16 },
        {
          "name": "chunks",
          "type": "chunk_list",
          "layout": "tlvc",
          "endian": "le",
          "tag_width": 2,
          "len_width": 2,
          "checksum": "crc16_modbus",
          "checksum_scope": "value",
          "min_items": 1,
          "max_items": 2,
          "min_val_len": 1,
          "max_val_len": 16
        }
      ]
    })"));

    FrameInstance inst;
    inst.values.resize(spec.fields.size());
    inst.values[1].bytes_val = {0x11, 0x22, 0x33, 0x44}; // len=4 -> wire len_minus_1=3 (LE: 03 00)
    inst.values[2].tlv_val = {{0x1234, {0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39}}};

    auto ser = serialize_frame(spec, inst, true);
    MF_EXPECT_EQ(ser.bytes[0], uint8_t{3});
    MF_EXPECT_EQ(ser.bytes[1], uint8_t{0});
    // Trailing 2 bytes of chunk must equal crc16_modbus("123456789") = 0x4B37 in LE (0x37, 0x4B)
    MF_EXPECT_EQ(ser.bytes[ser.bytes.size() - 2], uint8_t{0x37});
    MF_EXPECT_EQ(ser.bytes[ser.bytes.size() - 1], uint8_t{0x4B});

    FrameInstance parsed;
    MF_EXPECT(parse_frame(spec, ser.bytes, parsed));
    MF_EXPECT_EQ(parsed.values[1].bytes_val.size(), size_t{4});
    MF_EXPECT_EQ(parsed.values[2].tlv_val[0].tag, uint64_t{0x1234});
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

MF_TEST(programmatically_constructed_specs_keep_name_reference_fallbacks) {
    FrameSpec length_spec;
    length_spec.name = "manual_length";
    length_spec.max_frame_size = 64;
    FieldSpec len;
    len.name = "len";
    len.kind = FieldKind::LengthOf;
    len.width = 1;
    len.targets = {"body"};
    FieldSpec body;
    body.name = "body";
    body.kind = FieldKind::Bytes;
    body.min_len = 0;
    body.max_len = 8;
    body.length_field = "len";
    length_spec.fields = {len, body};
    FrameInstance inst;
    inst.values.resize(2);
    inst.values[0].uint_val = 3;
    inst.values[1].bytes_val = {1, 2, 3};
    auto encoded = serialize_frame(length_spec, inst, true);
    FrameInstance parsed;
    MF_EXPECT(parse_frame(length_spec, encoded.bytes, parsed));
    MF_EXPECT_EQ(parsed.values[0].uint_val, uint64_t{3});

    FrameSpec switch_spec;
    switch_spec.name = "manual_switch";
    switch_spec.max_frame_size = 64;
    FieldSpec kind;
    kind.name = "kind";
    kind.kind = FieldKind::UInt;
    kind.width = 1;
    FieldSpec sw;
    sw.name = "payload";
    sw.kind = FieldKind::Switch;
    sw.switch_discriminator = "kind";
    SwitchCaseSpec sc;
    sc.when = {1};
    auto branch = std::make_shared<FrameSpec>();
    FieldSpec value;
    value.name = "value";
    value.kind = FieldKind::UInt;
    value.width = 2;
    branch->fields = {value};
    sc.branch_spec = branch;
    sw.switch_cases = {sc};
    switch_spec.fields = {kind, sw};
    FrameInstance sw_inst;
    sw_inst.values.resize(2);
    sw_inst.values[0].uint_val = 1;
    sw_inst.values[1].switch_case_idx = 0;
    sw_inst.values[1].switch_values.resize(1);
    sw_inst.values[1].switch_values[0].uint_val = 0x1234;
    auto sw_encoded = serialize_frame(switch_spec, sw_inst, true);
    FrameInstance sw_parsed;
    MF_EXPECT(parse_frame(switch_spec, sw_encoded.bytes, sw_parsed));
    MF_EXPECT_EQ(sw_parsed.values[1].switch_case_idx, 0);
    MF_EXPECT_EQ(sw_parsed.values[1].switch_values[0].uint_val, uint64_t{0x1234});
}

MF_TEST(parse_frame_leaves_output_unmodified_on_failure_and_inspect_reports_mismatch) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/targets/demo_proto/demo_proto.spec.json";
    auto spec = FrameSpec::load_file(spec_path);

    FrameInstance inst;
    inst.values.resize(spec.fields.size());
    inst.values[1].uint_val = 1;
    inst.values[2].uint_val = 2;
    inst.values[6].tlv_val = {{0x10, {0xAA, 0xBB}}};
    auto valid = serialize_frame(spec, inst, true);

    FrameInstance parsed;
    MF_EXPECT(parse_frame(spec, valid.bytes, parsed));
    const uint64_t saved_msg_type = parsed.values[2].uint_val;

    // Truncated input fails parse_frame and must NOT clobber `parsed`.
    std::vector<uint8_t> broken(valid.bytes.begin(), valid.bytes.begin() + 6);
    MF_EXPECT(!parse_frame(spec, broken, parsed));
    MF_EXPECT_EQ(parsed.values.size(), spec.fields.size());
    MF_EXPECT_EQ(parsed.values[2].uint_val, saved_msg_type);

    // inspect_frame passes on valid sample and pinpoints flipped CRC32 on corrupted sample.
    auto ok_rep = inspect_frame(spec, valid.bytes);
    MF_EXPECT(ok_rep.parsed);
    MF_EXPECT(ok_rep.strict_valid);
    MF_EXPECT_EQ(ok_rep.fields.size(), spec.fields.size());

    auto bad_crc = valid.bytes;
    bad_crc.back() ^= 0xFFU;
    auto bad_rep = inspect_frame(spec, bad_crc);
    MF_EXPECT(bad_rep.parsed);
    MF_EXPECT(!bad_rep.strict_valid);
    MF_EXPECT(!bad_rep.fields.back().matches_repaired);
    MF_EXPECT(!bad_rep.fields.back().repaired_hex.empty());

    // Verify deferred-modulo adler32 on >5552 bytes matches naive RFC 1950 calculation.
    std::vector<uint8_t> large(12000);
    for (size_t i = 0; i < large.size(); ++i) {
        large[i] = static_cast<uint8_t>((i * 131 + 17) & 0xFFU);
    }
    uint32_t a = 1, b = 0;
    for (uint8_t x : large) {
        a = (a + x) % 65521U;
        b = (b + a) % 65521U;
    }
    MF_EXPECT_EQ(adler32(large), (b << 16U) | a);
}

MF_TEST(v2_cstring_varint_count_of_repeat_defs_and_varint_length) {
    // 1. VarInt length_of (MQTT multi-byte boundary > 127 bytes) + cstring + count_of + repeat + $defs/ref
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "v2_all",
      "max_frame_size": 1024,
      "$defs": {
        "entry": [
          { "name": "key", "type": "cstring", "min_len": 1, "max_len": 16, "charset": "printable" },
          { "name": "val", "type": "varint", "encoding": "uleb128", "min": 0, "max": 2000000 }
        ]
      },
      "fields": [
        { "name": "hdr_len", "type": "length_of", "encoding": "mqtt", "target": "body" },
        {
          "name": "body",
          "type": "struct",
          "length_field": "hdr_len",
          "fields": [
            { "name": "cnt", "type": "count_of", "width": 1, "target": "entries" },
            { "name": "entries", "type": "repeat", "count_field": "cnt", "min_items": 1, "max_items": 32, "item_ref": "entry" }
          ]
        }
      ]
    })"));

    FrameInstance inst;
    inst.values.resize(2);
    inst.values[1].struct_values.resize(2);
    auto& entries = inst.values[1].struct_values[1].repeat_values;
    // Build 18 entries so body > 127 bytes (forcing 2-byte MQTT remaining length!)
    for (int i = 0; i < 18; ++i) {
        std::vector<FieldValue> item(2);
        std::string k = "key_" + std::to_string(i);
        item[0].bytes_val.assign(k.begin(), k.end());
        item[1].uint_val = static_cast<uint64_t>(i * 10000);
        entries.push_back(std::move(item));
    }
    auto ser = serialize_frame(spec, inst, true);
    MF_EXPECT(ser.bytes.size() > 130);
    // Byte 0 should have continuation bit set (MQTT 2-byte varint)
    MF_EXPECT((ser.bytes[0] & 0x80U) != 0);
    std::string reason;
    MF_EXPECT(validate_sample_strict(spec, ser.bytes, &reason));

    // Verify inspect_frame expands nested struct and repeat items
    auto rep = inspect_frame(spec, ser.bytes);
    MF_EXPECT(rep.parsed);
    MF_EXPECT(rep.strict_valid);
    MF_EXPECT_EQ(rep.fields[1].children[1].children.size(), size_t{18});

    // Reject non-printable cstring in strict validation
    auto bad_cs = ser.bytes;
    bad_cs[3] = 0x01; // inside first key
    MF_EXPECT(!validate_sample_strict(spec, bad_cs, &reason));

    // Reject bad count_of in strict validation
    auto bad_cnt = ser.bytes;
    bad_cnt[2] = 17;
    MF_EXPECT(!validate_sample_strict(spec, bad_cnt, &reason));

    // Reject cyclic $defs reference
    bool threw = false;
    try {
        (void)FrameSpec::from_json(Json::parse(R"({
          "name": "cyc",
          "$defs": { "a": [{ "name": "self", "type": "ref", "ref": "a" }] },
          "fields": [{ "name": "x", "type": "ref", "ref": "a" }]
        })"));
    } catch (const std::exception&) {
        threw = true;
    }
    MF_EXPECT(threw);

    // Reject unbounded repeat item without length_field / self-delimiting
    threw = false;
    try {
        (void)FrameSpec::from_json(Json::parse(R"({
          "name": "ambig_rep",
          "fields": [
            { "name": "cnt", "type": "u8" },
            { "name": "items", "type": "repeat", "count_field": "cnt", "item_fields": [{ "name": "b", "type": "bytes" }] }
          ]
        })"));
    } catch (const std::exception&) {
        threw = true;
    }
    MF_EXPECT(threw);

    // Validate upgraded dns, mqtt, and modbus_tcp specs load cleanly
    for (const char* name : {"dns.spec.json", "mqtt.spec.json", "modbus_tcp.spec.json"}) {
        auto s = FrameSpec::load_file(std::string(MUTFORGE_SOURCE_DIR) + "/specs/network/" + name);
        MF_EXPECT(!s.fields.empty());
    }
}

MF_TEST(bitfield_count_of_auto_repair) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "bf_count",
      "fields": [
        {
          "name": "hdr",
          "type": "bitfield",
          "width": 1,
          "parts": [
            { "name": "ver", "bits": 4, "const": 2 },
            { "name": "cnt", "bits": 4, "count_of": "items" }
          ]
        },
        {
          "name": "items",
          "type": "repeat",
          "count_field": "cnt",
          "min_items": 0,
          "max_items": 15,
          "item_fields": [{ "name": "v", "type": "u16", "endian": "be" }]
        }
      ]
    })"));
    FrameInstance inst;
    inst.values.resize(2);
    inst.values[0].bit_parts = {0, 0};
    inst.values[1].repeat_values.resize(3, std::vector<FieldValue>(1));
    inst.values[1].repeat_values[0][0].uint_val = 0x1111;
    inst.values[1].repeat_values[1][0].uint_val = 0x2222;
    inst.values[1].repeat_values[2][0].uint_val = 0x3333;
    auto ser = serialize_frame(spec, inst, true);
    MF_EXPECT_EQ(ser.bytes.size(), size_t{7});
    MF_EXPECT_EQ(ser.bytes[0], uint8_t{0x23});
    MF_EXPECT(validate_sample_strict(spec, ser.bytes));
}

MF_TEST(inspect_frame_preserves_wire_offsets_when_varint_length_width_changes) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "varint_shift",
      "max_frame_size": 1024,
      "fields": [
        { "name": "tag", "type": "u8" },
        { "name": "hdr_len", "type": "length_of", "encoding": "mqtt", "target": "body" },
        {
          "name": "body",
          "type": "struct",
          "fields": [
            { "name": "msg", "type": "cstring", "min_len": 1, "max_len": 256, "charset": "printable" },
            { "name": "code", "type": "u16", "endian": "be" }
          ]
        },
        { "name": "trailer", "type": "u16", "endian": "be" }
      ]
    })"));

    FrameInstance inst;
    inst.values.resize(4);
    inst.values[0].uint_val = 0x42;
    inst.values[2].struct_values.resize(2);
    inst.values[2].struct_values[0].bytes_val.assign(130, 'A');
    inst.values[2].struct_values[1].uint_val = 0x1234;
    inst.values[3].uint_val = 0xCAFE;

    auto valid = serialize_frame(spec, inst, true);
    MF_EXPECT((valid.bytes[1] & 0x80U) != 0); // 2-byte MQTT varint for body size 133

    // Corrupt 2-byte varint length_of into a 1-byte varint 0x05 while leaving body & trailer untouched.
    std::vector<uint8_t> bad_wire;
    bad_wire.push_back(valid.bytes[0]);
    bad_wire.push_back(0x05);
    bad_wire.insert(bad_wire.end(), valid.bytes.begin() + 3, valid.bytes.end());

    auto rep = inspect_frame(spec, bad_wire);
    MF_EXPECT(rep.parsed);
    MF_EXPECT(!rep.strict_valid);
    MF_EXPECT_EQ(rep.fields.size(), size_t{4});

    MF_EXPECT_EQ(rep.fields[1].offset, size_t{1});
    MF_EXPECT_EQ(rep.fields[1].size, size_t{1});
    MF_EXPECT_EQ(rep.fields[1].raw_hex, std::string("05"));
    MF_EXPECT(!rep.fields[1].matches_repaired);
    MF_EXPECT_EQ(rep.fields[1].repaired_hex.size(), size_t{4});

    MF_EXPECT_EQ(rep.fields[2].offset, size_t{2});
    MF_EXPECT(rep.fields[2].matches_repaired);

    MF_EXPECT_EQ(rep.fields[3].offset, bad_wire.size() - 2);
    MF_EXPECT_EQ(rep.fields[3].raw_hex, std::string("cafe"));
    MF_EXPECT(rep.fields[3].matches_repaired);
}

MF_TEST(bytes_native_charset_validation) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "bytes_charset_test",
      "max_frame_size": 128,
      "fields": [
        { "name": "label_len", "type": "length_of", "width": 1, "target": "label" },
        { "name": "label", "type": "bytes", "length_field": "label_len", "min_len": 1, "max_len": 16, "charset": "alnum" },
        { "name": "digest", "type": "bytes", "min_len": 4, "max_len": 4, "charset": "hex" }
      ]
    })"));

    const uint8_t good[] = {0x04, 'a', 'Z', '0', '9', 'a', 'B', '0', 'F'};
    std::string reason;
    MF_EXPECT(validate_sample_strict(spec, good, &reason));

    const uint8_t bad_alnum[] = {0x04, 'a', '-', '0', '9', 'a', 'B', '0', 'F'};
    MF_EXPECT(!validate_sample_strict(spec, bad_alnum, &reason));
    MF_EXPECT(reason.find("charset") != std::string::npos);

    const uint8_t bad_hex[] = {0x04, 'a', 'Z', '0', '9', 'g', 'B', '0', 'F'};
    MF_EXPECT(!validate_sample_strict(spec, bad_hex, &reason));
    MF_EXPECT(reason.find("charset") != std::string::npos);

    bool threw = false;
    try {
        (void)FrameSpec::from_json(Json::parse(R"({
          "name": "bad_cs",
          "fields": [{ "name": "x", "type": "bytes", "charset": "latin1" }]
        })"));
    } catch (const std::exception&) {
        threw = true;
    }
    MF_EXPECT(threw);
}

MF_TEST(defs_dag_bomb_rejected_within_field_budget) {
    // Valid nesting depth (<= 4), 80-way fanout across 2 levels = 6,481 fields if unbudgeted.
    std::string j = R"({"name":"dag_bomb","$defs":{)";
    j += R"("L1":[)";
    for (int k = 0; k < 80; ++k) {
        if (k > 0) {
            j += ",";
        }
        j += R"({"name":"f)" + std::to_string(k) + R"(","type":"u8"})";
    }
    j += R"(],"L0":[)";
    for (int k = 0; k < 80; ++k) {
        if (k > 0) {
            j += ",";
        }
        j += R"({"name":"r)" + std::to_string(k) + R"(","type":"repeat","min_items":0,"max_items":1,"item_ref":"L1"})";
    }
    j += R"(]},"fields":[{"name":"root","type":"repeat","min_items":0,"max_items":1,"item_ref":"L0"}]})";
    bool threw = false;
    try {
        (void)FrameSpec::from_json(Json::parse(j));
    } catch (const std::exception& e) {
        threw = true;
        MF_EXPECT(std::string(e.what()).find("4096") != std::string::npos ||
                  std::string(e.what()).find("budget") != std::string::npos);
    }
    MF_EXPECT(threw);
}

MF_TEST(repeat_zero_byte_item_amplification_rejected) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "zero_byte_repeat",
      "max_frame_size": 128,
      "fields": [
        { "name": "cnt", "type": "count_of", "width": 4, "endian": "be", "target": "items" },
        { "name": "items", "type": "repeat", "count_field": "cnt", "min_items": 0, "max_items": 100000,
          "item_fields": [{ "name": "pad", "type": "align", "alignment": 2, "fill": 0 }] }
      ]
    })"));
    const uint8_t wire[4] = {0x00, 0x01, 0x86, 0xA0}; // 100,000 items claimed in 4 bytes
    FrameInstance inst;
    MF_EXPECT(!parse_frame(spec, wire, inst));
    StructureMutator mut(spec);
    uint8_t buf[4] = {0x00, 0x01, 0x86, 0xA0};
    MF_EXPECT(!mut.mutate_in_place(buf, sizeof(buf), 1));
}

MF_TEST(bitfield_bias_out_of_range_rejected) {
    bool threw = false;
    try {
        (void)FrameSpec::from_json(Json::parse(R"({
          "name": "bad_bias",
          "fields": [
            {
              "name": "hdr",
              "type": "bitfield",
              "width": 1,
              "parts": [
                { "name": "len", "bits": 8, "length_of": "body", "bias": 9223372036854775807 }
              ]
            },
            { "name": "body", "type": "bytes", "length_field": "len", "min_len": 0, "max_len": 16 }
          ]
        })"));
    } catch (const std::exception&) {
        threw = true;
    }
    MF_EXPECT(threw);
}

MF_TEST(length_of_scale_div_and_mul_roundtrip) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "scaled_len",
      "max_frame_size": 128,
      "fields": [
        { "name": "word_cnt", "type": "length_of", "width": 1, "target": "regs", "scale_div": 2 },
        { "name": "regs", "type": "bytes", "length_field": "word_cnt", "min_len": 2, "max_len": 16 }
      ]
    })"));
    FrameInstance inst;
    inst.values.resize(2);
    inst.values[1].bytes_val = {0x00, 0x01, 0x00, 0x02, 0x00, 0x03};
    auto ser = serialize_frame(spec, inst, true);
    MF_EXPECT_EQ(ser.bytes.size(), size_t{7});
    MF_EXPECT_EQ(ser.bytes[0], uint8_t{3}); // 6 bytes / 2 = 3 words
    MF_EXPECT(validate_sample_strict(spec, ser.bytes));

    auto bad = ser.bytes;
    bad[0] = 2; // mismatch: 2*2=4 != 6
    MF_EXPECT(!validate_sample_strict(spec, bad));

    // Reject scale_mul == 0
    bool threw = false;
    try {
        (void)FrameSpec::from_json(Json::parse(R"({
          "name": "bad_scale",
          "fields": [
            { "name": "n", "type": "length_of", "width": 1, "target": "b", "scale_mul": 0 },
            { "name": "b", "type": "bytes", "length_field": "n" }
          ]
        })"));
    } catch (const std::exception&) {
        threw = true;
    }
    MF_EXPECT(threw);
}

MF_TEST(crc32c_and_sha256_checksum_roundtrip) {
    const uint8_t check_vec[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    MF_EXPECT_EQ(compute_checksum(ChecksumKind::Crc32c, check_vec), uint64_t{0xE3069283U});

    auto crc_spec = FrameSpec::from_json(Json::parse(R"({
      "name": "crc32c_frame",
      "max_frame_size": 128,
      "fields": [
        { "name": "payload", "type": "bytes", "min_len": 1, "max_len": 32 },
        { "name": "crc", "type": "checksum", "algo": "crc32c", "endian": "le", "from": "payload", "to": "payload" }
      ]
    })"));
    FrameInstance cinst;
    cinst.values.resize(2);
    cinst.values[0].bytes_val.assign(check_vec, check_vec + sizeof(check_vec));
    auto cser = serialize_frame(crc_spec, cinst, true);
    MF_EXPECT_EQ(cser.bytes.size(), size_t{13});
    MF_EXPECT(validate_sample_strict(crc_spec, cser.bytes));
    cser.bytes.back() ^= 1U;
    MF_EXPECT(!validate_sample_strict(crc_spec, cser.bytes));

    auto sha_spec = FrameSpec::from_json(Json::parse(R"({
      "name": "sha256_frame",
      "max_frame_size": 128,
      "fields": [
        { "name": "payload", "type": "bytes", "min_len": 1, "max_len": 32 },
        { "name": "digest", "type": "checksum", "algo": "sha256", "from": "payload", "to": "payload" }
      ]
    })"));
    FrameInstance sinst;
    sinst.values.resize(2);
    sinst.values[0].bytes_val = {'a', 'b', 'c'};
    auto sser = serialize_frame(sha_spec, sinst, true);
    MF_EXPECT_EQ(sser.bytes.size(), size_t{35});
    MF_EXPECT(validate_sample_strict(sha_spec, sser.bytes));
    auto rep = inspect_frame(sha_spec, sser.bytes);
    MF_EXPECT(rep.parsed);
    MF_EXPECT(rep.strict_valid);
    sser.bytes[10] ^= 0x40U;
    MF_EXPECT(!validate_sample_strict(sha_spec, sser.bytes));
}

int main() { return mutforge::test::run_all(); }
