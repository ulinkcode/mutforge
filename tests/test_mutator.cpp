#include "test_framework.hpp"
#include <mutforge/checksum.hpp>
#include <mutforge/mutator.hpp>

#include <cstdlib>

using namespace mutforge;

MF_TEST(mutator_preserves_framing_and_crc) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/targets/demo_proto/demo_proto.spec.json";
    auto spec = FrameSpec::load_file(spec_path);
    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    StructureMutator mut(spec, cfg);

    std::vector<uint8_t> buf(1024, 0);
    size_t sz = 0;
    for (uint32_t seed = 1; seed <= 200; ++seed) {
        sz = mut.mutate(buf.data(), sz, buf.size(), seed);
        MF_EXPECT(sz >= 14 && sz <= buf.size());
        // Magic bytes always intact
        MF_EXPECT_EQ(buf[0], uint8_t{'M'});
        MF_EXPECT_EQ(buf[1], uint8_t{'F'});
        MF_EXPECT_EQ(buf[2], uint8_t{'P'});
        MF_EXPECT_EQ(buf[3], uint8_t{'1'});
        // Length field always matches TLV bytes
        const uint64_t plen = read_uint(buf, 8, 2, Endian::Big);
        MF_EXPECT_EQ(plen + 14U, static_cast<uint64_t>(sz));
        // CRC32 always matches
        const uint32_t calc = crc32_ieee(std::span<const uint8_t>(buf.data(), sz - 4));
        const uint64_t wire = read_uint(buf, sz - 4, 4, Endian::Big);
        MF_EXPECT_EQ(wire, static_cast<uint64_t>(calc));
    }
}

MF_TEST(crossover_produces_valid_child) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/targets/demo_proto/demo_proto.spec.json";
    auto spec = FrameSpec::load_file(spec_path);
    StructureMutator mut(spec);

    auto p1 = mut.generate_bytes(42, 1024);
    auto p2 = mut.generate_bytes(99, 1024);
    std::vector<uint8_t> child(1024, 0);
    size_t csz = mut.crossover(p1, p2, child.data(), child.size(), 7);
    MF_EXPECT(csz >= 14);
    FrameInstance parsed;
    MF_EXPECT(parse_frame(spec, std::span<const uint8_t>(child.data(), csz), parsed));
    MF_EXPECT(parsed.values[6].tlv_val.size() >= 1);
}

MF_TEST(u64_max_mutation_and_tight_max_size_no_ub) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "u64_edge",
      "max_frame_size": 64,
      "fields": [
        { "name": "big", "type": "u64", "endian": "be", "min": 18446744073709551610, "max": 18446744073709551615 },
        { "name": "tlvs", "type": "tlv_list", "tag_width": 1, "len_width": 1, "min_items": 1, "max_items": 4, "min_val_len": 1, "max_val_len": 64 },
        { "name": "crc", "type": "checksum", "algo": "crc32_ieee", "endian": "be", "from": "big", "to": "tlvs" }
      ]
    })"));
    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    StructureMutator mut(spec, cfg);

    // Tight buffer (24 bytes): mutator must trim TLV value lengths cleanly and preserve valid CRC.
    std::vector<uint8_t> buf(24, 0);
    size_t sz = 0;
    for (uint32_t seed = 1; seed <= 100; ++seed) {
        sz = mut.mutate(buf.data(), sz, buf.size(), seed);
        MF_EXPECT(sz >= 15 && sz <= 24);
        const uint32_t calc = crc32_ieee(std::span<const uint8_t>(buf.data(), sz - 4));
        const uint64_t wire = read_uint(buf, sz - 4, 4, Endian::Big);
        MF_EXPECT_EQ(wire, static_cast<uint64_t>(calc));
    }
}

MF_TEST(mutator_config_env_overrides_clamp_safely) {
    setenv("MUTFORGE_BAD_LENGTH_PCT", "12", 1);
    setenv("MUTFORGE_BAD_CHECKSUM_PCT", "250", 1);
    setenv("MUTFORGE_RAW_FALLBACK_PCT", "not_a_number", 1);
    auto cfg = mutator_config_from_env();
    MF_EXPECT_EQ(cfg.bad_length_percent, uint32_t{12});
    MF_EXPECT_EQ(cfg.bad_checksum_percent, uint32_t{100});
    MF_EXPECT_EQ(cfg.raw_fallback_percent, uint32_t{5});
    unsetenv("MUTFORGE_BAD_LENGTH_PCT");
    unsetenv("MUTFORGE_BAD_CHECKSUM_PCT");
    unsetenv("MUTFORGE_RAW_FALLBACK_PCT");
}

MF_TEST(switch_mutator_explores_cases_and_preserves_crc16) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/examples/modbus_rtu.spec.json";
    auto spec = FrameSpec::load_file(spec_path);
    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    StructureMutator mut(spec, cfg);

    std::vector<uint8_t> buf(256, 0);
    size_t sz = 0;
    bool saw_fc3 = false;
    bool saw_fc16 = false;
    for (uint32_t seed = 1; seed <= 200; ++seed) {
        sz = mut.mutate(buf.data(), sz, buf.size(), seed);
        MF_EXPECT(sz >= 4 && sz <= buf.size());
        const uint16_t calc = crc16_modbus(std::span<const uint8_t>(buf.data(), sz - 2));
        const uint64_t wire = read_uint(buf, sz - 2, 2, Endian::Little);
        MF_EXPECT_EQ(wire, static_cast<uint64_t>(calc));
        if (buf[1] == 3)
            saw_fc3 = true;
        if (buf[1] == 16)
            saw_fc16 = true;
    }
    MF_EXPECT(saw_fc3);
    MF_EXPECT(saw_fc16);
}

int main() { return mutforge::test::run_all(); }
