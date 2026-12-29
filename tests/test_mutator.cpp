#include "test_framework.hpp"
#include <mutforge/checksum.hpp>
#include <mutforge/mutator.hpp>

#include <cstdlib>
#include <thread>

using namespace mutforge;

namespace {

uint32_t golden_raw_state = 0x9e3779b9U;

size_t golden_raw_mutate(uint8_t* data, size_t size, size_t max_size) {
    golden_raw_state ^= golden_raw_state << 13U;
    golden_raw_state ^= golden_raw_state >> 17U;
    golden_raw_state ^= golden_raw_state << 5U;
    if (max_size == 0)
        return 0;
    if (size == 0 || (golden_raw_state & 3U) == 0U) {
        if (size < max_size)
            data[size++] = static_cast<uint8_t>(golden_raw_state >> 24U);
        return size;
    }
    data[golden_raw_state % size] ^= static_cast<uint8_t>(1U << ((golden_raw_state >> 8U) & 7U));
    return size;
}

uint64_t golden_update(uint64_t hash, const uint8_t* data, size_t size) {
    for (size_t i = 0; i < size; ++i) {
        hash ^= data[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

} // namespace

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

MF_TEST(mutator_semantic_golden_trajectory) {
    struct GoldenCase {
        const char* relative_path;
        uint64_t expected;
    };
    const GoldenCase cases[] = {
        {"specs/network/modbus_rtu.spec.json", 0xcb79e900d1b2229bULL},
        {"specs/files/png.spec.json", 0x0c9c0da6021c1d1eULL},
        {"targets/demo_proto/demo_proto.spec.json", 0xdc668b81d4315ed9ULL},
    };
    for (const auto& c : cases) {
        const FrameSpec spec = FrameSpec::load_file(std::string(MUTFORGE_SOURCE_DIR) + "/" + c.relative_path);
        MutatorConfig golden_cfg;
        golden_cfg.in_place_fast_path = false;
        const StructureMutator mut(spec, golden_cfg);
        const std::vector<uint8_t> initial = mut.generate_bytes(0x12345678ULL, spec.max_frame_size);
        std::vector<uint8_t> data = initial;
        data.resize(std::max<size_t>(spec.max_frame_size, 1));
        size_t size = initial.size();
        golden_raw_state = 0x9e3779b9U;
        uint64_t hash = 14695981039346656037ULL;
        for (size_t i = 0; i < 256; ++i) {
            size = mut.mutate(data.data(), size, spec.max_frame_size, static_cast<uint32_t>(i + 1), &golden_raw_mutate);
            hash = golden_update(hash, data.data(), size);
        }
        MF_EXPECT_EQ(hash, c.expected);
    }
}

MF_TEST(switch_mutator_explores_cases_and_preserves_crc16) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/specs/network/modbus_rtu.spec.json";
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

MF_TEST(sibling_switches_sharing_discriminator_stay_synchronized) {
    // Regression test: two Switch fields sharing the same discriminator must stay in sync
    // even when mutating Switch #1 jumps cases and updates the discriminator.
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "dual_switch",
      "max_frame_size": 128,
      "fields": [
        { "name": "kind", "type": "u8", "min": 1, "max": 2, "enum": [1, 2] },
        { "name": "len1", "type": "length_of", "width": 1, "target": "body1" },
        {
          "name": "body1",
          "type": "switch",
          "discriminator": "kind",
          "length_field": "len1",
          "cases": [
            { "when": 1, "fields": [{ "name": "a1", "type": "u8", "min": 10, "max": 20 }] },
            { "when": 2, "fields": [{ "name": "b1", "type": "u16", "endian": "be" }] }
          ]
        },
        {
          "name": "body2",
          "type": "switch",
          "discriminator": "kind",
          "cases": [
            { "when": 1, "fields": [{ "name": "a2", "type": "const_bytes", "hex": "aa" }] },
            { "when": 2, "fields": [{ "name": "b2", "type": "const_bytes", "hex": "bbbb" }] }
          ]
        }
      ]
    })"));
    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    StructureMutator mut(spec, cfg);

    std::vector<uint8_t> buf(128, 0);
    size_t sz = 0;
    for (uint32_t seed = 1; seed <= 300; ++seed) {
        sz = mut.mutate(buf.data(), sz, buf.size(), seed);
        MF_EXPECT(sz >= 4);
        const uint8_t kind = buf[0];
        if (kind == 1) {
            MF_EXPECT_EQ(buf[1], uint8_t{1}); // len1 == 1
            MF_EXPECT_EQ(sz, size_t{4});      // kind(1) + len1(1) + a1(1) + a2(1)
            MF_EXPECT_EQ(buf[3], uint8_t{0xaa});
        } else if (kind == 2) {
            MF_EXPECT_EQ(buf[1], uint8_t{2}); // len1 == 2
            MF_EXPECT_EQ(sz, size_t{6});      // kind(1) + len1(1) + b1(2) + b2(2)
            MF_EXPECT_EQ(buf[4], uint8_t{0xbb});
            MF_EXPECT_EQ(buf[5], uint8_t{0xbb});
        }
    }
}

MF_TEST(shared_const_mutator_is_thread_safe) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/specs/network/modbus_rtu.spec.json";
    auto spec = FrameSpec::load_file(spec_path);
    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    const StructureMutator mut(spec, cfg);

    bool ok1 = true;
    bool ok2 = true;
    auto worker = [&](uint32_t base_seed, bool& ok_flag) {
        std::vector<uint8_t> buf(256, 0);
        size_t sz = 0;
        for (uint32_t i = 0; i < 200; ++i) {
            sz = mut.mutate(buf.data(), sz, buf.size(), base_seed + i);
            if (sz < 4 || sz > buf.size()) {
                ok_flag = false;
                return;
            }
            const uint16_t calc = crc16_modbus(std::span<const uint8_t>(buf.data(), sz - 2));
            const uint64_t wire = read_uint(buf, sz - 2, 2, Endian::Little);
            if (wire != calc) {
                ok_flag = false;
                return;
            }
        }
    };
    std::thread t1(worker, 1000U, std::ref(ok1));
    std::thread t2(worker, 5000U, std::ref(ok2));
    t1.join();
    t2.join();
    MF_EXPECT(ok1);
    MF_EXPECT(ok2);
}

MF_TEST(v2_dns_mqtt_modbus_tcp_mutate_crossover_and_repair) {
    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;

    for (const char* name : {"dns.spec.json", "mqtt.spec.json", "modbus_tcp.spec.json"}) {
        auto spec = FrameSpec::load_file(std::string(MUTFORGE_SOURCE_DIR) + "/specs/network/" + name);
        StructureMutator mut(spec, cfg);
        std::vector<uint8_t> buf(spec.max_frame_size, 0);
        std::vector<uint8_t> other = mut.generate_bytes(99, spec.max_frame_size);
        std::vector<uint8_t> child(spec.max_frame_size, 0);
        size_t sz = 0;
        for (uint32_t seed = 1; seed <= 80; ++seed) {
            sz = mut.mutate(buf.data(), sz, buf.size(), seed);
            MF_EXPECT(sz > 0 && sz <= buf.size());
            std::string reason;
            if (!validate_sample_strict(spec, {buf.data(), sz}, &reason)) {
                // Non-enum exploration (20% chance when strict_valid=false) may emit out-of-enum values;
                // structural framing, lengths, counts, and checksums must still parse cleanly!
                if (reason.find("not in allowed enum") == std::string::npos) {
                    std::fprintf(stderr, "spec=%s seed=%u failed: %s\n", name, seed, reason.c_str());
                    MF_EXPECT(false);
                }
            }
            if (seed % 5 == 0) {
                const size_t csz = mut.crossover({buf.data(), sz}, other, child.data(), child.size(), seed + 1000);
                if (csz > 0) {
                    if (!validate_sample_strict(spec, {child.data(), csz}, &reason)) {
                        if (reason.find("not in allowed enum") == std::string::npos) {
                            std::fprintf(stderr, "spec=%s crossover seed=%u failed: %s\n", name, seed, reason.c_str());
                            MF_EXPECT(false);
                        }
                    }
                    other.assign(child.data(), child.data() + csz);
                }
            }
        }
    }

    // Verify fast StructureMutator::repair restores corrupted demo_proto CRC32 + length_of.
    auto demo_spec =
        FrameSpec::load_file(std::string(MUTFORGE_SOURCE_DIR) + "/targets/demo_proto/demo_proto.spec.json");
    StructureMutator demo_mut(demo_spec, cfg);
    auto sample = demo_mut.generate_bytes(42, demo_spec.max_frame_size);
    auto broken = sample;
    broken.back() ^= 0xFFU;
    MF_EXPECT(!validate_sample_strict(demo_spec, broken));
    std::vector<uint8_t> repaired;
    MF_EXPECT(demo_mut.repair(broken, repaired));
    MF_EXPECT(validate_sample_strict(demo_spec, repaired));
}

MF_TEST(dict_loader_parses_escapes_and_mutator_injects_tokens) {
    const std::string dict_path = "/tmp/mutforge_test_dict.dict";
    {
        FILE* fp = std::fopen(dict_path.c_str(), "w");
        MF_EXPECT(fp != nullptr);
        std::fputs("# comment line\n\nmagic=\"\\xde\\xad\\xbe\\xef\"\n\"HELLO\"\n", fp);
        std::fclose(fp);
    }
    auto tokens = load_dict_file(dict_path);
    std::remove(dict_path.c_str());
    MF_EXPECT_EQ(tokens.size(), size_t{2});
    MF_EXPECT_EQ(tokens[0].size(), size_t{4});
    MF_EXPECT_EQ(tokens[0][0], uint8_t{0xde});
    MF_EXPECT_EQ(tokens[1].size(), size_t{5});

    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "dict_test",
      "fields": [{ "name": "body", "type": "bytes", "min_len": 4, "max_len": 16 }]
    })"));
    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    cfg.dict_tokens = {tokens[1]};
    StructureMutator mut(spec, cfg);
    std::vector<uint8_t> buf(32, 0);
    size_t sz = 0;
    bool saw_hello = false;
    for (uint32_t seed = 1; seed <= 80; ++seed) {
        sz = mut.mutate(buf.data(), sz, buf.size(), seed);
        std::string_view sv(reinterpret_cast<const char*>(buf.data()), sz);
        if (sv.find("HELLO") != std::string_view::npos) {
            saw_hello = true;
            break;
        }
    }
    MF_EXPECT(saw_hello);
}

MF_TEST(switch_same_field_count_mixed_kinds_clears_stale_values) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "mixed_same_count",
      "max_frame_size": 128,
      "fields": [
        { "name": "kind", "type": "u8", "min": 1, "max": 2, "enum": [1, 2] },
        {
          "name": "body",
          "type": "switch",
          "discriminator": "kind",
          "cases": [
            {
              "when": 1,
              "fields": [
                { "name": "tag1", "type": "u8" },
                { "name": "data1", "type": "bytes", "min_len": 1, "max_len": 8 }
              ]
            },
            {
              "when": 2,
              "fields": [
                { "name": "cnt2", "type": "count_of", "width": 1, "target": "items2" },
                {
                  "name": "items2",
                  "type": "repeat",
                  "count_field": "cnt2",
                  "min_items": 1,
                  "max_items": 4,
                  "item_fields": [{ "name": "v", "type": "u16", "endian": "be" }]
                }
              ]
            }
          ]
        }
      ]
    })"));
    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    StructureMutator mut(spec, cfg);
    std::vector<uint8_t> buf(128, 0);
    size_t sz = 0;
    for (uint32_t seed = 1; seed <= 200; ++seed) {
        sz = mut.mutate(buf.data(), sz, buf.size(), seed);
        MF_EXPECT(sz >= 2 && sz <= buf.size());
        std::string reason;
        if (!validate_sample_strict(spec, {buf.data(), sz}, &reason)) {
            MF_EXPECT(reason.find("not in allowed enum") != std::string::npos);
        }
    }
}

MF_TEST(mutator_config_from_env_strict_rejects_bad_dict) {
    setenv("MUTFORGE_DICT", "/definitely/missing_mutforge_dict.dict", 1);
    bool threw = false;
    try {
        (void)mutator_config_from_env_strict();
    } catch (const std::exception&) {
        threw = true;
    }
    MF_EXPECT(threw);
    // Legacy non-strict helper remains noexcept and returns empty dict tokens.
    const auto fallback = mutator_config_from_env();
    MF_EXPECT(fallback.dict_tokens.empty());
    unsetenv("MUTFORGE_DICT");
}

MF_TEST(bytes_charset_preserved_during_generate_and_mutate) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "bytes_charset_mut",
      "max_frame_size": 128,
      "fields": [
        { "name": "label_len", "type": "length_of", "width": 1, "target": "label" },
        { "name": "label", "type": "bytes", "length_field": "label_len", "min_len": 1, "max_len": 16, "charset": "alnum" },
        { "name": "hex_id", "type": "bytes", "min_len": 4, "max_len": 4, "charset": "hex" }
      ]
    })"));
    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    StructureMutator mut(spec, cfg);

    for (uint32_t seed = 1; seed <= 100; ++seed) {
        auto gen = mut.generate_bytes(seed, 128);
        std::string reason;
        MF_EXPECT(validate_sample_strict(spec, gen, &reason));
    }

    std::vector<uint8_t> buf(128, 0);
    size_t sz = 0;
    for (uint32_t seed = 1; seed <= 200; ++seed) {
        sz = mut.mutate(buf.data(), sz, buf.size(), seed);
        std::string reason;
        MF_EXPECT(validate_sample_strict(spec, {buf.data(), sz}, &reason));
    }
}

MF_TEST(moved_from_mutator_does_not_crash) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/specs/network/modbus_rtu.spec.json";
    auto spec = FrameSpec::load_file(spec_path);
    StructureMutator orig(spec);
    StructureMutator moved(std::move(orig));
    (void)moved;

    // All operations on moved-from object must fail safely without SEGV/UB.
    uint8_t buf[64] = {0x01, 0x03, 0x00, 0x00};
    MF_EXPECT_EQ(orig.mutate(buf, 4, sizeof(buf), 1), size_t{0});
    MF_EXPECT(!orig.mutate_in_place(buf, 4, 1));
    std::vector<uint8_t> out;
    MF_EXPECT(!orig.repair(std::span<const uint8_t>(buf, 4), out));
    MF_EXPECT_EQ(
        orig.crossover(std::span<const uint8_t>(buf, 4), std::span<const uint8_t>(buf, 4), buf, sizeof(buf), 1),
        size_t{0});
    MF_EXPECT_EQ(orig.stats_snapshot().total_calls, uint64_t{0});
    StructureMutator copied_from_moved(orig);
    MF_EXPECT_EQ(copied_from_moved.mutate(buf, 4, sizeof(buf), 2), size_t{0});
}

MF_TEST(session_empty_serialization_no_ubsan_memcpy) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "empty_session",
      "mode": "session",
      "session_framing": "raw",
      "max_frame_size": 128,
      "frames": {
        "a": [{ "name": "x", "type": "bytes", "min_len": 0, "max_len": 4 }]
      },
      "sequence": { "min_frames": 1, "max_frames": 2, "initial": ["a"] }
    })"));
    StructureMutator mut(spec);
    uint8_t buf[64] = {};
    for (uint32_t seed = 1; seed <= 64; ++seed) {
        const size_t n = mut.mutate(buf, 0, sizeof(buf), seed);
        MF_EXPECT(n <= sizeof(buf));
    }
}

MF_TEST(varint_full_u64_range_not_stuck_at_zero) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "varint_range",
      "max_frame_size": 64,
      "fields": [
        { "name": "v", "type": "varint", "encoding": "uleb128" }
      ]
    })"));
    StructureMutator mut(spec);
    size_t nonzero = 0;
    for (uint32_t seed = 1; seed <= 100; ++seed) {
        auto gen = mut.generate_bytes(seed, 64);
        if (!gen.empty() && !(gen.size() == 1 && gen[0] == 0)) {
            ++nonzero;
        }
    }
    MF_EXPECT(nonzero >= 80);
}

MF_TEST(zlib_real_compressed_seed_not_double_wrapped) {
    const std::string spec_path = std::string(MUTFORGE_SOURCE_DIR) + "/specs/files/zlib.spec.json";
    auto spec = FrameSpec::load_file(spec_path);
    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    cfg.adaptive_scheduler = false;
    StructureMutator mut(spec, cfg);

    // Real zlib deflate stream (BTYPE=01 fixed Huffman, CMF=0x78 FLG=0x9c) for "hello hello hello".
    const std::vector<uint8_t> real_zlib = {0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57,
                                            0xc8, 0x40, 0x90, 0x00, 0x3b, 0x01, 0x06, 0x99};
    std::vector<uint8_t> buf(128, 0);
    std::copy(real_zlib.begin(), real_zlib.end(), buf.begin());
    size_t sz = real_zlib.size();
    bool saw_double_wrap = false;
    for (uint32_t seed = 1; seed <= 32; ++seed) {
        sz = mut.mutate(buf.data(), sz, buf.size(), seed);
        if (sz >= 4 && buf[0] == 0x78 && buf[1] == 0x01 && buf[2] == 0x01) {
            saw_double_wrap = true;
        }
    }
    MF_EXPECT(!saw_double_wrap);
}

int main() { return mutforge::test::run_all(); }
