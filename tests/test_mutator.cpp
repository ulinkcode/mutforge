#include "test_framework.hpp"
#include <mutforge/checksum.hpp>
#include <mutforge/mutator.hpp>

using namespace mutforge;

MF_TEST(mutator_preserves_framing_and_crc) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/targets/demo_proto/demo_proto.spec.json";
    auto spec = FrameSpec::load_file(spec_path);
    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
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
}

int main() { return mutforge::test::run_all(); }
