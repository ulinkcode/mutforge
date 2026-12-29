#pragma once

#include <mutforge/frame_spec.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace mutforge {

using RawMutateFn = size_t (*)(uint8_t* data, size_t size, size_t max_size);

struct MutatorOverlay {
    int wave = 0;
    std::vector<std::vector<uint8_t>> extra_dict_tokens;
    std::unordered_map<std::string, double> field_weight_boost;
    std::unordered_map<std::string, std::vector<uint64_t>> injected_enums;
    std::vector<uint64_t> boundary_values;
};

struct MutatorConfig {
    uint32_t bad_length_percent = 3;   // small chance to keep corrupted length to exercise error paths
    uint32_t bad_checksum_percent = 3; // small chance to flip checksum bit to exercise reject paths
    uint32_t raw_fallback_percent = 5; // small chance to delegate directly to raw LibFuzzer havoc for reject/edge paths
    bool in_place_fast_path = true;    // zero-alloc SpanTape in-place leaf mutation fast path
    bool adaptive_scheduler = false;   // OH-CRA + 3-arm D-UCB online scheduler (true in fuzzer_rt / afl_bridge)
    bool external_credit_only = false; // disable internal hash-ring credit when host provides explicit callbacks
    std::string stats_out_path;        // optional JSON telemetry path written on exit/deinit
    std::vector<std::vector<uint8_t>> dict_tokens; // optional dictionary tokens injected into bytes/cstring/TLV fields
    MutatorOverlay overlay;                        // optional frontier-driven overlay (MUTFORGE_OVERLAY)
};

// Parses a LibFuzzer / AFL++ .dict file into raw byte tokens (throws on unreadable file or malformed line).
[[nodiscard]] std::vector<std::vector<uint8_t>> load_dict_file(const std::string& path);

// Loads a MutatorOverlay JSON file emitted by `mutforge fuzz --evolve` (throws on invalid JSON/file).
[[nodiscard]] MutatorOverlay load_overlay_file(const std::string& path);

// Reads optional MUTFORGE_* environment variables (dict, overlay, scheduler, stats out, mutation rates).
[[nodiscard]] MutatorConfig mutator_config_from_env() noexcept;

// Same as mutator_config_from_env(), except throws std::runtime_error if MUTFORGE_DICT / MUTFORGE_OVERLAY is invalid.
[[nodiscard]] MutatorConfig mutator_config_from_env_strict();

// Register an embedded FrameSpec JSON string for zero-env LibFuzzer integration (e.g. OSS-Fuzz).
void register_embedded_spec(std::string_view spec_json);

struct MutatorStatsSnapshot {
    uint64_t total_calls = 0;
    uint64_t inplace_calls = 0;
    uint64_t structural_calls = 0;
    uint64_t raw_calls = 0;
    uint64_t inplace_hits = 0;
    uint64_t corpus_gains_attributed = 0;
    std::array<uint64_t, 3> arm_gains{};
    std::vector<std::pair<std::string, uint64_t>> top_fields;

    [[nodiscard]] Json to_json() const;
};

class StructureMutator {
  public:
    explicit StructureMutator(FrameSpec spec, MutatorConfig cfg = {});
    ~StructureMutator();
    StructureMutator(const StructureMutator& other);
    StructureMutator& operator=(const StructureMutator& other);
    StructureMutator(StructureMutator&& other) noexcept;
    StructureMutator& operator=(StructureMutator&& other) noexcept;

    [[nodiscard]] FrameInstance generate(uint64_t seed) const;
    [[nodiscard]] std::vector<uint8_t> generate_bytes(uint64_t seed, size_t max_size) const;

    // Fast compiled parse + auto-repair re-serialization (reuses CompiledSpec & workspace).
    [[nodiscard]] bool repair(std::span<const uint8_t> input, std::vector<uint8_t>& out) const;

    // Direct zero-allocation SpanTape in-place leaf mutation (returns false if input cannot be scanned in place).
    [[nodiscard]] bool mutate_in_place(uint8_t* data, size_t size, uint32_t seed) const;

    // Record an external coverage gain (e.g. AFL++ afl_custom_queue_new_entry callback).
    void record_external_corpus_gain() const noexcept;

    // Snapshot OH-CRA / arm telemetry counters.
    [[nodiscard]] MutatorStatsSnapshot stats_snapshot() const;

    // Native-speed LibFuzzer-compatible mutate & crossover entry points (thread-safe).
    size_t mutate(uint8_t* data, size_t size, size_t max_size, uint32_t seed, RawMutateFn raw_mutator = nullptr) const;

    size_t crossover(std::span<const uint8_t> data1, std::span<const uint8_t> data2, uint8_t* out, size_t max_out_size,
                     uint32_t seed) const;

    [[nodiscard]] const FrameSpec& spec() const noexcept;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace mutforge
