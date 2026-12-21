#pragma once

#include <mutforge/frame_spec.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace mutforge {

using RawMutateFn = size_t (*)(uint8_t* data, size_t size, size_t max_size);

struct MutatorConfig {
    uint32_t bad_length_percent = 3;   // small chance to keep corrupted length to exercise error paths
    uint32_t bad_checksum_percent = 3; // small chance to flip checksum bit to exercise reject paths
    uint32_t raw_fallback_percent = 5; // small chance to delegate directly to raw LibFuzzer havoc for reject/edge paths
    std::vector<std::vector<uint8_t>> dict_tokens; // optional dictionary tokens injected into bytes/cstring/TLV fields
};

// Parses a LibFuzzer / AFL++ .dict file into raw byte tokens (throws on unreadable file or malformed line).
[[nodiscard]] std::vector<std::vector<uint8_t>> load_dict_file(const std::string& path);

// Reads optional MUTFORGE_BAD_LENGTH_PCT / MUTFORGE_BAD_CHECKSUM_PCT / MUTFORGE_RAW_FALLBACK_PCT / MUTFORGE_DICT.
[[nodiscard]] MutatorConfig mutator_config_from_env() noexcept;

// Same as mutator_config_from_env(), except throws std::runtime_error if MUTFORGE_DICT is set and invalid/unreadable.
[[nodiscard]] MutatorConfig mutator_config_from_env_strict();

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
