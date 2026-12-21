#pragma once

#include <mutforge/frame_spec.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace mutforge::internal {

constexpr int kMaxSwitchDepth = 4;

inline uint64_t width_mask(size_t w) noexcept {
    if (w >= 8) {
        return UINT64_MAX;
    }
    return (uint64_t{1} << (w * 8)) - 1;
}

inline uint64_t bit_mask(size_t bits) noexcept {
    if (bits >= 64) {
        return UINT64_MAX;
    }
    return (uint64_t{1} << bits) - 1;
}

inline std::optional<size_t> fixed_field_size(const FieldSpec& f) noexcept {
    switch (f.kind) {
    case FieldKind::ConstBytes:
        return f.const_bytes.size();
    case FieldKind::UInt:
    case FieldKind::LengthOf:
    case FieldKind::Checksum:
    case FieldKind::BitField:
        return f.width;
    case FieldKind::Bytes:
        if (f.min_len == f.max_len && f.length_field.empty()) {
            return f.min_len;
        }
        return std::nullopt;
    case FieldKind::TlvList:
    case FieldKind::ChunkList:
    case FieldKind::Switch:
        return std::nullopt;
    }
    return std::nullopt;
}

struct CompiledSpec;

struct CompiledField {
    int length_source_field = -1;
    int length_source_bit_part = -1;
    int switch_source_field = -1;
    int switch_source_bit_part = -1;
    size_t trailing_fixed_bytes = 0;

    // Pre-resolved indices for Pass 2 (LengthOf / BitField length_of) and Pass 3 (Checksum).
    std::vector<size_t> length_targets;
    bool has_bit_length_parts = false;
    std::vector<int> bit_part_length_targets; // -1 if part is not a length_of
    std::vector<size_t> mutable_bit_parts;
    int checksum_start_idx = -1;
    int checksum_end_idx = -1;

    // Pre-compiled Switch dispatch
    std::vector<int16_t> switch_lookup; // O(1) table for discriminator capacity <= 255
    std::vector<std::shared_ptr<const CompiledSpec>> switch_case_plans;
    std::shared_ptr<const CompiledSpec> switch_default_plan;
};

struct CompiledSpec {
    FrameSpec spec;
    std::vector<CompiledField> fields;
    std::vector<size_t> mutable_fields;
    std::vector<uint8_t> is_discriminator_field; // 1 if any Switch uses this field as discriminator
    std::vector<size_t> switch_fields;

    static std::shared_ptr<const CompiledSpec> compile(FrameSpec spec);
};

struct SerializeWorkspace {
    std::array<SerializeResult, kMaxSwitchDepth + 2> nested;
    std::vector<uint8_t> chunk_csum_scratch;
    std::vector<FieldValue> switch_defaults_scratch;

    void shrink_if_oversized(size_t max_frame_size, size_t field_count);
};

// Low-level compiled wire routines operating directly on std::vector<FieldValue> (zero wrapper copies).
bool parse_values_compiled(const CompiledSpec& plan, std::span<const uint8_t> input, std::vector<FieldValue>& out);
void serialize_values_compiled(const CompiledSpec& plan, std::span<const FieldValue> values, bool auto_repair,
                               SerializeResult& res, SerializeWorkspace& ws, size_t depth = 0);

std::pair<int, const CompiledSpec*> resolve_compiled_switch(const FieldSpec& f, const CompiledField& cf,
                                                            uint64_t disc_val) noexcept;

bool read_scalar_compiled(const CompiledSpec& plan, std::span<const FieldValue> values, size_t cur_field_idx,
                          int source_field, int source_bit_part, uint64_t& out_val, int64_t& out_bias) noexcept;

} // namespace mutforge::internal
