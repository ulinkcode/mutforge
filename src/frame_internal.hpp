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

constexpr int kMaxNestDepth = 4;
constexpr int kMaxSwitchDepth = kMaxNestDepth;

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

inline uint64_t varint_max_value(VarIntEncoding enc) noexcept {
    return (enc == VarIntEncoding::Mqtt) ? uint64_t{268435455ULL} : UINT64_MAX;
}

inline bool is_fixed_length_of(const FieldSpec& f) noexcept {
    return f.kind == FieldKind::LengthOf && f.varint_encoding == VarIntEncoding::Fixed;
}

inline std::optional<size_t> fixed_field_size(const FieldSpec& f) noexcept {
    switch (f.kind) {
    case FieldKind::ConstBytes:
        return f.const_bytes.size();
    case FieldKind::UInt:
    case FieldKind::CountOf:
    case FieldKind::Checksum:
    case FieldKind::BitField:
        return f.width;
    case FieldKind::LengthOf:
        if (f.varint_encoding == VarIntEncoding::Fixed) {
            return f.width;
        }
        return std::nullopt;
    case FieldKind::Bytes:
        if (f.min_len == f.max_len && f.length_field.empty()) {
            return f.min_len;
        }
        return std::nullopt;
    case FieldKind::TlvList:
    case FieldKind::ChunkList:
    case FieldKind::Switch:
    case FieldKind::CString:
    case FieldKind::VarInt:
    case FieldKind::Repeat:
    case FieldKind::Struct:
    case FieldKind::Align:
    case FieldKind::JsonBlock:
        return std::nullopt;
    case FieldKind::OffsetOf:
        return f.width;
    }
    return std::nullopt;
}

bool is_self_delimited_field(const FieldSpec& f) noexcept;
bool is_prefix_self_delimited_spec(const FrameSpec& spec) noexcept;

size_t encode_varint(uint64_t val, VarIntEncoding enc, uint8_t out[10]) noexcept;
bool decode_varint(std::span<const uint8_t> in, size_t pos, VarIntEncoding enc, uint64_t& val_out,
                   size_t& consumed_out) noexcept;

struct CompiledSpec;

constexpr uint8_t kSpanInPlaceSafe = 1U << 0U;
constexpr uint8_t kSpanIsChunkVal = 1U << 1U;
constexpr uint8_t kSpanHasChunkCsum = 1U << 2U;

struct SpanEntry {
    uint32_t off = 0;
    uint32_t len = 0;
    uint16_t global_field_id = 0;
    uint16_t local_idx = 0;
    uint16_t top_field_idx = 0;
    uint16_t chunk_csum_idx = 0xFFFFU;
    const CompiledSpec* owner = nullptr;
    uint8_t flags = 0;
};

struct ChunkCsumSpan {
    uint32_t start_off = 0; // start of chunk
    uint32_t tag_off = 0;
    uint32_t val_off = 0;
    uint32_t val_end = 0;
    uint32_t csum_off = 0;
    uint8_t tag_width = 0;
    uint8_t csum_width = 0;
    ChecksumKind kind = ChecksumKind::Crc32Ieee;
    Endian endian = Endian::Big;
    ChunkLayout layout = ChunkLayout::Ltvc;
    ChunkChecksumScope scope = ChunkChecksumScope::TagAndValue;
};

struct SpanTapeWorkspace {
    std::vector<SpanEntry> entries;
    std::vector<uint16_t> safe_indices;
    std::vector<ChunkCsumSpan> chunk_csums;
    std::vector<std::pair<uint32_t, uint32_t>> top_spans; // [off, len) per top-level field
    std::vector<uint8_t> chunk_csum_scratch;
    // Small fixed stack for scalar reads during linear scan (up to nesting depth 6)
    std::array<std::vector<uint64_t>, kMaxNestDepth + 2> scalars;
    std::array<std::vector<uint8_t>, kMaxNestDepth + 2> scalar_valid;
    std::array<std::vector<std::array<uint64_t, 64>>, kMaxNestDepth + 2> bit_scalars;
    std::array<std::vector<uint8_t>, kMaxNestDepth + 2> bit_count;

    void clear_fast() noexcept {
        entries.clear();
        safe_indices.clear();
        chunk_csums.clear();
        top_spans.clear();
    }

    void shrink_if_oversized(size_t max_frame_size, size_t field_count) {
        const size_t entry_limit = std::max<size_t>(field_count * 16, 256);
        if (entries.capacity() > entry_limit) {
            std::vector<SpanEntry>().swap(entries);
        }
        if (safe_indices.capacity() > entry_limit) {
            std::vector<uint16_t>().swap(safe_indices);
        }
        if (chunk_csums.capacity() > entry_limit) {
            std::vector<ChunkCsumSpan>().swap(chunk_csums);
        }
        if (chunk_csum_scratch.capacity() > std::max<size_t>(max_frame_size * 2, 1024)) {
            std::vector<uint8_t>().swap(chunk_csum_scratch);
        }
    }
};

struct CompiledField {
    int length_source_field = -1;
    int length_source_bit_part = -1;
    int count_source_field = -1;
    int count_source_bit_part = -1;
    int count_target_field = -1;
    int switch_source_field = -1;
    int switch_source_bit_part = -1;
    size_t trailing_fixed_bytes = 0;
    uint16_t global_field_id = 0;
    uint32_t length_align_step = 1;   // LCM of scale_div across single-target LengthOf references
    uint64_t checksum_cover_mask = 0; // bit k set if pass3_checksum_fields[k] covers this top-level field
    bool is_inplace_safe = false;

    // Pre-resolved indices for Pass 2 (LengthOf / CountOf / BitField) and Pass 3 (Checksum).
    std::vector<size_t> length_targets;
    bool has_bit_length_parts = false;
    bool has_bit_count_parts = false;
    std::vector<int> bit_part_length_targets; // -1 if part is not a length_of
    std::vector<int> bit_part_count_targets;  // -1 if part is not a count_of
    std::vector<size_t> mutable_bit_parts;
    int checksum_start_idx = -1;
    int checksum_end_idx = -1;

    // Pre-compiled Switch dispatch
    std::vector<int16_t> switch_lookup; // O(1) table for discriminator capacity <= 255
    std::vector<std::shared_ptr<const CompiledSpec>> switch_case_plans;
    std::shared_ptr<const CompiledSpec> switch_default_plan;

    // Pre-compiled Repeat item / Struct plan
    std::shared_ptr<const CompiledSpec> sub_plan;

    // FrameSpec v3 OffsetOf pre-resolved indices
    int offset_target_idx = -1;
    int offset_base_idx = -1;
};

struct CompiledSessionBinding {
    size_t to_frame_idx = 0;
    size_t to_field_idx = 0;
    size_t from_frame_idx = 0;
    size_t from_field_idx = 0;
};

struct CompiledSpec {
    FrameSpec spec;
    std::vector<CompiledField> fields;
    std::vector<size_t> mutable_fields;
    std::vector<uint8_t> is_discriminator_field; // 1 if any Switch uses this field as discriminator
    std::vector<size_t> switch_fields;
    std::vector<size_t> pass2_fields;          // CountOf, LengthOf, OffsetOf, and BitField length_of/count_of
    std::vector<size_t> pass3_checksum_fields; // Checksum fields (ascending order)
    std::vector<std::string> global_field_names;
    bool has_varint_length_of = false;
    bool has_inplace_safe = false;

    // Session mode compiled plans
    std::vector<std::shared_ptr<const CompiledSpec>> session_frame_plans;
    std::vector<size_t> session_initial_indices;
    std::vector<CompiledSessionBinding> session_compiled_bindings;

    static std::shared_ptr<const CompiledSpec> compile(FrameSpec spec);
};

struct SerializeWorkspace {
    std::array<SerializeResult, kMaxNestDepth + 2> nested;
    std::vector<uint8_t> chunk_csum_scratch;
    std::vector<FieldValue> switch_defaults_scratch;

    void shrink_if_oversized(size_t max_frame_size, size_t field_count);
};

// Low-level compiled wire routines operating directly on std::vector<FieldValue> (zero wrapper copies).
bool parse_values_prefix_compiled(const CompiledSpec& plan, std::span<const uint8_t> input,
                                  std::vector<FieldValue>& out, size_t& consumed_out);
bool parse_values_compiled(const CompiledSpec& plan, std::span<const uint8_t> input, std::vector<FieldValue>& out);
bool scan_span_tape_compiled(const CompiledSpec& root, std::span<const uint8_t> input, SpanTapeWorkspace& tape);
void serialize_values_compiled(const CompiledSpec& plan, std::span<const FieldValue> values, bool auto_repair,
                               SerializeResult& res, SerializeWorkspace& ws, size_t depth = 0);

std::pair<int, const CompiledSpec*> resolve_compiled_switch(const FieldSpec& f, const CompiledField& cf,
                                                            uint64_t disc_val) noexcept;

bool read_scalar_compiled(const CompiledSpec& plan, std::span<const FieldValue> values, size_t cur_field_idx,
                          int source_field, int source_bit_part, uint64_t& out_val, int64_t& out_bias) noexcept;

// Embedded spec registry and built-in short-name resolution (compiled into mutforge::engine).
std::string get_embedded_spec_json();
std::string resolve_builtin_spec_path(std::string_view name_or_path);

} // namespace mutforge::internal
