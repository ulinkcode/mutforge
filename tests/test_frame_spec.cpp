#include "test_framework.hpp"
#include <mutforge/checksum.hpp>
#include <mutforge/frame_spec.hpp>

using namespace mutforge;

MF_TEST(checksum_known_vectors) {
    const std::string s = "123456789";
    std::span<const uint8_t> sp(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    MF_EXPECT_EQ(crc32_ieee(sp), uint32_t{0xCBF43926U});
    MF_EXPECT_EQ(xor8(sp), uint8_t{0x31});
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
