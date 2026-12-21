#pragma once

#include <mutforge/frame_spec.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace mutforge {

using RawMutateFn = size_t (*)(uint8_t* data, size_t size, size_t max_size);

struct MutatorConfig {
    uint32_t bad_length_percent = 3;   // small chance to keep corrupted length to exercise error paths
    uint32_t bad_checksum_percent = 3; // small chance to flip checksum bit to exercise reject paths
    uint32_t raw_fallback_percent = 5; // small chance to delegate directly to raw LibFuzzer havoc for reject/edge paths
};

// Reads optional MUTFORGE_BAD_LENGTH_PCT / MUTFORGE_BAD_CHECKSUM_PCT / MUTFORGE_RAW_FALLBACK_PCT overrides.
[[nodiscard]] MutatorConfig mutator_config_from_env() noexcept;

class StructureMutator {
  public:
    explicit StructureMutator(FrameSpec spec, MutatorConfig cfg = {});

    [[nodiscard]] FrameInstance generate(uint64_t seed) const;
    [[nodiscard]] std::vector<uint8_t> generate_bytes(uint64_t seed, size_t max_size) const;

    // Native-speed LibFuzzer-compatible mutate & crossover entry points.
    size_t mutate(uint8_t* data, size_t size, size_t max_size, uint32_t seed, RawMutateFn raw_mutator = nullptr) const;

    size_t crossover(std::span<const uint8_t> data1, std::span<const uint8_t> data2, uint8_t* out, size_t max_out_size,
                     uint32_t seed) const;

    [[nodiscard]] const FrameSpec& spec() const noexcept { return spec_; }

  private:
    FrameSpec spec_;
    MutatorConfig cfg_;
    std::vector<size_t> mutable_fields_;
    std::vector<std::vector<size_t>> mutable_bit_parts_;
    std::vector<uint8_t> discriminator_fields_;
};

} // namespace mutforge
