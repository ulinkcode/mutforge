#include "test_framework.hpp"

#include <mutforge/cov_frontier.hpp>
#include <mutforge/frame_spec.hpp>
#include <mutforge/mutator.hpp>

#include "../src/evolve.hpp"

#include <cstdint>
#include <filesystem>
#include <thread>
#include <vector>

namespace {

using namespace mutforge;

MF_TEST(inplace_differential_validity_10000_ops) {
    const std::string root = MUTFORGE_SOURCE_DIR;
    const std::vector<std::string> specs = {
        root + "/specs/network/modbus_rtu.spec.json",
        root + "/specs/files/png.spec.json",
        root + "/specs/network/dns.spec.json",
        root + "/targets/demo_proto/demo_proto.spec.json",
    };

    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    cfg.in_place_fast_path = true;

    for (const auto& sp : specs) {
        auto spec = FrameSpec::load_file(sp);
        StructureMutator mut(spec, cfg);
        auto buf = mut.generate_bytes(42, spec.max_frame_size);
        MF_EXPECT(validate_sample_strict(spec, buf));
        for (uint32_t i = 1; i <= 2500; ++i) {
            const bool ok = mut.mutate_in_place(buf.data(), buf.size(), i);
            if (ok) {
                std::string reason;
                const bool valid = validate_sample_strict(spec, buf, &reason);
                if (!valid) {
                    throw std::runtime_error("spec " + sp + " step " + std::to_string(i) + " failed: " + reason);
                }
            }
        }
    }
}

MF_TEST(ohcra_attributes_new_corpus_gain) {
    const std::string root = MUTFORGE_SOURCE_DIR;
    auto spec = FrameSpec::load_file(root + "/specs/network/modbus_rtu.spec.json");
    MutatorConfig cfg;
    cfg.adaptive_scheduler = true;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    StructureMutator mut(spec, cfg);

    auto seed = mut.generate_bytes(7, spec.max_frame_size);
    std::vector<uint8_t> work = seed;
    work.resize(spec.max_frame_size);
    const size_t n1 = mut.mutate(work.data(), seed.size(), spec.max_frame_size, 11);
    MF_EXPECT(n1 > 0);

    // Feed the mutated output back as a brand-new unseen corpus entry (simulates LibFuzzer keeping it).
    std::vector<uint8_t> new_seed(work.begin(), work.begin() + static_cast<ptrdiff_t>(n1));
    std::vector<uint8_t> work2 = new_seed;
    work2.resize(spec.max_frame_size);
    // Use a distinct dummy intermediate call so new_seed != last_out_hash.
    auto dummy = mut.generate_bytes(99, spec.max_frame_size);
    dummy.resize(spec.max_frame_size);
    (void)mut.mutate(dummy.data(), mut.generate_bytes(99, spec.max_frame_size).size(), spec.max_frame_size, 12);
    (void)mut.mutate(work2.data(), new_seed.size(), spec.max_frame_size, 13);

    const auto snap = mut.stats_snapshot();
    MF_EXPECT(snap.total_calls >= 3);
    MF_EXPECT(snap.corpus_gains_attributed >= 1);
}

MF_TEST(overlay_synthesize_and_load_roundtrip) {
    const std::string root = MUTFORGE_SOURCE_DIR;
    auto spec = FrameSpec::load_file(root + "/specs/network/modbus_rtu.spec.json");
    FrontierReport rep;
    FrontierBranch b;
    b.file = "modbus.c";
    b.line_start = 100;
    b.blocker_hint = "enum_or_switch";
    b.snippet = "if (function == 0x2b)";
    b.extracted_literals = {"MODB"};
    b.extracted_numbers = {0x2b};
    rep.branches.push_back(b);

    const std::string tmp = (std::filesystem::temp_directory_path() / "mf_test_evolve").string();
    MutatorOverlay prev;
    const auto art = synthesize_overlay(spec, rep, prev, 2, tmp);
    MF_EXPECT(art.added_tokens >= 1);
    MF_EXPECT(art.added_numbers >= 1);
    const auto loaded = load_overlay_file(art.overlay_json_path);
    MF_EXPECT(loaded.wave == 2);
    MF_EXPECT(!loaded.boundary_values.empty());
    MF_EXPECT(!loaded.extra_dict_tokens.empty());
    std::filesystem::remove_all(tmp);
}

MF_TEST(ohcra_multithreaded_adaptive_is_race_free) {
    const std::string root = MUTFORGE_SOURCE_DIR;
    auto spec = FrameSpec::load_file(root + "/specs/network/dns.spec.json");
    MutatorConfig cfg;
    cfg.adaptive_scheduler = true;
    cfg.in_place_fast_path = true;
    const StructureMutator mut(spec, cfg);

    auto worker = [&](uint32_t base_seed) {
        std::vector<uint8_t> buf = mut.generate_bytes(base_seed, spec.max_frame_size);
        size_t sz = buf.size();
        buf.resize(spec.max_frame_size);
        for (uint32_t i = 0; i < 400; ++i) {
            sz = mut.mutate(buf.data(), sz, spec.max_frame_size, base_seed + i);
            if (i % 50 == 0) {
                mut.record_external_corpus_gain();
            }
        }
    };
    std::thread t1(worker, 100U);
    std::thread t2(worker, 200U);
    std::thread t3(worker, 300U);
    t1.join();
    t2.join();
    t3.join();

    const auto snap = mut.stats_snapshot();
    MF_EXPECT(snap.total_calls >= 1200);
}

MF_TEST(inplace_never_corrupts_length_or_count_source_fields) {
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "constrained_src",
      "max_frame_size": 128,
      "fields": [
        { "name": "len", "type": "u8", "min": 0, "max": 255 },
        { "name": "cnt", "type": "u8", "min": 0, "max": 10 },
        { "name": "data", "type": "bytes", "length_field": "len", "min_len": 2, "max_len": 8 },
        { "name": "items", "type": "repeat", "count_field": "cnt", "min_items": 1, "max_items": 3,
          "item_fields": [{ "name": "v", "type": "u8" }] }
      ]
    })"));
    MutatorConfig cfg;
    cfg.bad_length_percent = 0;
    cfg.bad_checksum_percent = 0;
    cfg.raw_fallback_percent = 0;
    cfg.in_place_fast_path = true;
    StructureMutator mut(spec, cfg);

    auto buf = mut.generate_bytes(5, spec.max_frame_size);
    const uint8_t orig_len = buf[0];
    const uint8_t orig_cnt = buf[1];
    for (uint32_t i = 1; i <= 200; ++i) {
        if (mut.mutate_in_place(buf.data(), buf.size(), i)) {
            MF_EXPECT_EQ(buf[0], orig_len);
            MF_EXPECT_EQ(buf[1], orig_cnt);
        }
    }
}

MF_TEST(ducb_does_not_lock_on_failing_inplace) {
    // Feed un-scannable bytes repeatedly alongside a json_block spec that has an inplace-safe trailing field;
    // D-UCB must record failed Arm 0 pulls instead of permanently locking onto Arm 0.
    auto spec = FrameSpec::from_json(Json::parse(R"({
      "name": "json_plus_tail",
      "max_frame_size": 256,
      "fields": [
        { "name": "magic", "type": "const_bytes", "hex": "cafebabe" },
        { "name": "hlen", "type": "length_of", "width": 2, "endian": "be", "target": "header" },
        { "name": "header", "type": "json_block", "length_field": "hlen", "min_len": 2, "max_len": 64, "template": {"k": 1} },
        { "name": "tail", "type": "bytes", "min_len": 1, "max_len": 16 }
      ]
    })"));
    MutatorConfig cfg;
    cfg.adaptive_scheduler = true;
    cfg.in_place_fast_path = true;
    StructureMutator mut(spec, cfg);

    std::vector<uint8_t> bad(16, 0xFF);
    bad.resize(spec.max_frame_size);
    for (uint32_t i = 1; i <= 200; ++i) {
        (void)mut.mutate(bad.data(), 16, spec.max_frame_size, i);
    }
    const auto snap = mut.stats_snapshot();
    // Arm 0 fails every time on bad magic -> pulls increment -> D-UCB shifts heavily to Arm 1.
    MF_EXPECT(snap.structural_calls >= 120);
    MF_EXPECT(snap.inplace_hits == 0);
}

MF_TEST(evolve_hex_literal_roundtrip_into_overlay) {
    const std::string root = MUTFORGE_SOURCE_DIR;
    auto spec = FrameSpec::load_file(root + "/specs/network/modbus_rtu.spec.json");
    FrontierReport rep;
    FrontierBranch b;
    b.file = "parser.c";
    b.line_start = 42;
    b.blocker_hint = "magic_or_string_cmp";
    b.snippet = "if (magic == 0xdeadbeef)";
    b.extracted_literals = {"0xdeadbeef"};
    rep.branches.push_back(b);

    const std::string tmp = (std::filesystem::temp_directory_path() / "mf_test_evolve_hex").string();
    const auto art = synthesize_overlay(spec, rep, MutatorOverlay{}, 2, tmp);
    const auto loaded = load_overlay_file(art.overlay_json_path);
    const std::vector<uint8_t> expected_be = {0xde, 0xad, 0xbe, 0xef};
    bool found_be = false;
    for (const auto& t : loaded.extra_dict_tokens) {
        if (t == expected_be) {
            found_be = true;
            break;
        }
    }
    MF_EXPECT(found_be);
    std::filesystem::remove_all(tmp);
}

MF_TEST(ducb_respects_raw_fallback_percent_on_zero_gain_plateau) {
    const std::string root = MUTFORGE_SOURCE_DIR;
    auto spec = FrameSpec::load_file(root + "/specs/network/dns.spec.json");

    auto dummy_raw = [](uint8_t* data, size_t size, size_t max_size) -> size_t {
        if (size > 0 && size <= max_size) {
            data[0] ^= 0x01U;
        }
        return size;
    };

    // raw_fallback_percent = 0 with adaptive_scheduler = true MUST emit 0 raw calls.
    {
        MutatorConfig cfg;
        cfg.adaptive_scheduler = true;
        cfg.in_place_fast_path = true;
        cfg.raw_fallback_percent = 0;
        StructureMutator mut(spec, cfg);
        auto buf = mut.generate_bytes(42, spec.max_frame_size);
        size_t sz = buf.size();
        buf.resize(spec.max_frame_size);
        for (uint32_t i = 1; i <= 10000; ++i) {
            sz = mut.mutate(buf.data(), sz, spec.max_frame_size, i, dummy_raw);
        }
        const auto snap = mut.stats_snapshot();
        MF_EXPECT_EQ(snap.raw_calls, uint64_t{0});
    }

    // raw_fallback_percent = 5 with zero coverage gains MUST keep raw calls tightly bounded (<= 12%).
    {
        MutatorConfig cfg;
        cfg.adaptive_scheduler = true;
        cfg.in_place_fast_path = true;
        cfg.raw_fallback_percent = 5;
        StructureMutator mut(spec, cfg);
        auto buf = mut.generate_bytes(42, spec.max_frame_size);
        size_t sz = buf.size();
        buf.resize(spec.max_frame_size);
        for (uint32_t i = 1; i <= 10000; ++i) {
            sz = mut.mutate(buf.data(), sz, spec.max_frame_size, i, dummy_raw);
        }
        const auto snap = mut.stats_snapshot();
        MF_EXPECT(snap.raw_calls <= 1200);
    }
}

} // namespace

int main() { return mutforge::test::run_all(); }
