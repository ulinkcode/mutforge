#pragma once

#include <mutforge/checksum.hpp>
#include <mutforge/json.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace mutforge {

enum class Endian { Little, Big };

enum class FieldKind {
    ConstBytes,
    UInt,
    Bytes,
    LengthOf,
    Checksum,
    TlvList,
};

struct FieldSpec {
    std::string name;
    FieldKind kind = FieldKind::Bytes;

    // ConstBytes
    std::vector<uint8_t> const_bytes;

    // UInt / LengthOf / Checksum width (1, 2, 4, 8) and byte order
    size_t width = 1;
    Endian endian = Endian::Big;

    // UInt constraints
    std::vector<uint64_t> enum_values;
    uint64_t min_val = 0;
    uint64_t max_val = UINT64_MAX;

    // Bytes constraints
    size_t min_len = 0;
    size_t max_len = 256;
    std::string length_field; // optional: name of an earlier LengthOf/UInt field determining byte length

    // LengthOf target
    std::vector<std::string> targets; // field names, or empty -> remaining bytes after this field
    int64_t length_bias = 0;          // added to computed byte length (e.g. header-inclusive length)

    // Checksum
    ChecksumKind checksum_kind = ChecksumKind::Crc32Ieee;
    std::string range_from; // inclusive start field name (empty -> first field)
    std::string range_to;   // inclusive end field name (empty -> field immediately before checksum)

    // TlvList
    size_t tag_width = 1;
    size_t len_width = 1;
    Endian tlv_endian = Endian::Big;
    std::vector<uint64_t> allowed_tags;
    size_t min_items = 0;
    size_t max_items = 8;
    size_t min_val_len = 0;
    size_t max_val_len = 64;
};

struct FrameSpec {
    std::string name;
    size_t max_frame_size = 4096;
    std::vector<FieldSpec> fields;

    [[nodiscard]] static FrameSpec from_json(const Json& j);
    [[nodiscard]] static FrameSpec load_file(const std::string& path);
    [[nodiscard]] std::optional<size_t> find_field(std::string_view field_name) const noexcept;
};

struct TlvItem {
    uint64_t tag = 0;
    std::vector<uint8_t> value;
};

struct FieldValue {
    uint64_t uint_val = 0;
    std::vector<uint8_t> bytes_val;
    std::vector<TlvItem> tlv_val;
    bool preserve_raw_override = false; // used sparingly when intentionally fuzzing bad len/checksum
};

struct FrameInstance {
    std::vector<FieldValue> values;
};

struct SerializeResult {
    std::vector<uint8_t> bytes;
    std::vector<std::pair<size_t, size_t>> field_spans; // [offset, size) per field
};

[[nodiscard]] bool parse_frame(const FrameSpec& spec, std::span<const uint8_t> input, FrameInstance& out);
[[nodiscard]] SerializeResult serialize_frame(const FrameSpec& spec, const FrameInstance& inst,
                                              bool auto_repair = true);

[[nodiscard]] uint64_t read_uint(std::span<const uint8_t> buf, size_t offset, size_t width, Endian endian) noexcept;
void write_uint(std::vector<uint8_t>& buf, size_t offset, uint64_t val, size_t width, Endian endian);

} // namespace mutforge
