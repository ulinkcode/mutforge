#pragma once

#include <mutforge/checksum.hpp>
#include <mutforge/json.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace mutforge {

struct FrameSpec;

enum class Endian { Little, Big };

enum class VarIntEncoding {
    Fixed,   // Standard fixed-width integer (used for LengthOf default)
    Uleb128, // Unsigned LEB128 (7 bits/byte, LSB first, max 10 bytes / uint64)
    Mqtt,    // MQTT v3.1.1/v5 Variable Byte Integer (max 4 bytes / 268435455)
    Vlq,     // Big-endian Variable Length Quantity (7 bits/byte, MSB first, max 10 bytes / uint64)
};

enum class StringCharset {
    Any,       // Any byte (for cstring: excluding terminator)
    Ascii,     // 0x01..0x7F (for cstring: excluding terminator)
    Printable, // 0x20..0x7E (for cstring: excluding terminator)
    Alnum,     // [0-9A-Za-z]
    Hex,       // [0-9a-fA-F]
};

enum class FieldKind {
    ConstBytes,
    UInt,
    Bytes,
    LengthOf,
    Checksum,
    TlvList,
    BitField,
    ChunkList,
    Switch,
    CString,
    VarInt,
    CountOf,
    Repeat,
    Struct,
    Align,
    OffsetOf,
    JsonBlock,
};

enum class TransformKind {
    None,
    Zlib,
};

enum class FrameMode {
    Frame,
    Session,
};

enum class SessionFraming {
    Raw,
    U16Be,
    U32Be,
    U32Le,
};

struct SessionBinding {
    std::string to_frame;
    std::string to_field;
    std::string from_frame;
    std::string from_field;
};

enum class ChunkLayout {
    Tlv,  // [tag][len][value]
    Tlvc, // [tag][len][value][checksum]
    Ltv,  // [len][tag][value]
    Ltvc, // [len][tag][value][checksum] (PNG-style)
};

enum class ChunkChecksumScope {
    TagAndValue, // e.g. PNG IEEE CRC32 over [type || data]
    ValueOnly,   // checksum over [value]
    HeaderAndValue,
};

struct BitPartSpec {
    std::string name;
    size_t bits = 1; // 1..64; sum of parts in a BitField must equal width * 8
    bool has_const = false;
    uint64_t const_val = 0;
    std::vector<uint64_t> enum_values;
    uint64_t min_val = 0;
    uint64_t max_val = UINT64_MAX;
    std::string length_of_target; // optional: auto-repaired byte length of target field
    std::string count_of_target;  // optional: auto-repaired item count of target Repeat/TlvList/ChunkList
    int64_t length_bias = 0;
};

struct SwitchCaseSpec {
    std::vector<uint64_t> when; // matching discriminator values
    std::shared_ptr<FrameSpec> branch_spec;
};

struct FieldSpec {
    std::string name;
    FieldKind kind = FieldKind::Bytes;

    // ConstBytes
    std::vector<uint8_t> const_bytes;

    // UInt / LengthOf / Checksum / BitField width (1, 2, 4, 8) and byte order
    size_t width = 1;
    Endian endian = Endian::Big;

    // UInt constraints
    std::vector<uint64_t> enum_values;
    uint64_t min_val = 0;
    uint64_t max_val = UINT64_MAX;

    // Bytes / TlvList / ChunkList / Switch constraints
    size_t min_len = 0;
    size_t max_len = 256;
    std::string length_field; // optional: earlier UInt/LengthOf field or BitField sub-part name

    // LengthOf / CountOf target & scaling
    std::vector<std::string> targets; // field names, or empty -> remaining bytes after this field
    int64_t length_bias = 0;          // added to computed byte length/count (e.g. header-inclusive length)
    uint32_t scale_mul = 1;           // wire = (raw * scale_mul) / scale_div + bias
    uint32_t scale_div = 1;           // default 1 (1..64)

    // Checksum
    ChecksumKind checksum_kind = ChecksumKind::Crc32Ieee;
    std::string range_from; // inclusive start field name (empty -> first field)
    std::string range_to;   // inclusive end field name (empty -> field immediately before checksum)

    // TlvList / ChunkList
    size_t tag_width = 1;
    size_t len_width = 1;
    Endian tlv_endian = Endian::Big;
    std::vector<uint64_t> allowed_tags;
    size_t min_items = 0;
    size_t max_items = 8;
    size_t min_val_len = 0;
    size_t max_val_len = 64;

    // ChunkList extensions
    ChunkLayout chunk_layout = ChunkLayout::Ltvc;
    bool chunk_has_checksum = false;
    ChecksumKind chunk_checksum_kind = ChecksumKind::Crc32Ieee;
    ChunkChecksumScope chunk_checksum_scope = ChunkChecksumScope::TagAndValue;

    // BitField sub-parts (MSB to LSB)
    std::vector<BitPartSpec> bit_parts;

    // Switch (conditional tagged-union)
    std::string switch_discriminator; // earlier UInt/LengthOf field or BitField sub-part name
    std::vector<SwitchCaseSpec> switch_cases;
    std::shared_ptr<FrameSpec> switch_default;

    // VarInt & optional varint LengthOf
    VarIntEncoding varint_encoding = VarIntEncoding::Fixed;

    // CString
    uint8_t terminator = 0;
    StringCharset charset = StringCharset::Printable;

    // Repeat (struct array) & Struct ($defs / ref expansion)
    std::string count_field; // optional: earlier scalar field giving item count for Repeat
    std::shared_ptr<FrameSpec> sub_spec;
    std::string ref_name; // diagnostic name if expanded from $defs ref

    // FrameSpec v3 extensions
    size_t alignment = 1;                          // Align: power of 2 in [2..4096]
    uint8_t align_fill = 0;                        // Align: pad byte value
    std::string offset_target;                     // OffsetOf: target field name
    std::string offset_relative_to;                // OffsetOf: optional base field name (empty -> offset 0)
    Json json_template;                            // JsonBlock: starter valid JSON object/array
    TransformKind transform = TransformKind::None; // optional wrapper (e.g. zlib) on Bytes / ChunkList values
};

struct LengthSourceRef {
    size_t field_idx = 0;
    std::optional<size_t> bit_part_idx; // set when referencing a BitField sub-part
};

struct FrameSpec {
    std::string name;
    size_t max_frame_size = 4096;
    std::vector<FieldSpec> fields;

    // FrameSpec v3 lightweight stateful session mode
    FrameMode mode = FrameMode::Frame;
    SessionFraming session_framing = SessionFraming::Raw;
    std::vector<std::pair<std::string, std::shared_ptr<FrameSpec>>> session_frames;
    size_t session_min_frames = 1;
    size_t session_max_frames = 8;
    std::vector<std::string> session_initial;
    std::vector<SessionBinding> session_bindings;

    [[nodiscard]] static FrameSpec from_json(const Json& j);
    [[nodiscard]] static FrameSpec load_file(const std::string& path);
    [[nodiscard]] std::optional<size_t> find_field(std::string_view field_name) const noexcept;
    [[nodiscard]] std::optional<LengthSourceRef> find_length_source(std::string_view name) const noexcept;
};

struct TlvItem {
    uint64_t tag = 0;
    std::vector<uint8_t> value;
};

struct FieldValue {
    uint64_t uint_val = 0;
    std::vector<uint8_t> bytes_val;
    std::vector<TlvItem> tlv_val;    // used by both TlvList and ChunkList
    std::vector<uint64_t> bit_parts; // used by BitField (one value per BitPartSpec)
    int switch_case_idx = -2;        // >=0: switch_cases[idx], -1: switch_default, -2: empty/none
    std::vector<FieldValue> switch_values;
    std::vector<std::vector<FieldValue>> repeat_values; // used by Repeat
    std::vector<FieldValue> struct_values;              // used by Struct
    bool preserve_raw_override = false;
    bool raw_transform_passthrough = false; // opaque Huffman zlib bytes preserved when unmutated
};

struct FrameInstance {
    std::vector<FieldValue> values;
    std::vector<std::pair<size_t, std::vector<FieldValue>>> session_messages; // used when mode == Session
};

struct SerializeResult {
    std::vector<uint8_t> bytes;
    std::vector<std::pair<size_t, size_t>> field_spans; // [offset, size) per field
};

struct InspectedField {
    std::string name;
    std::string kind;
    size_t offset = 0;
    size_t size = 0;
    std::string raw_hex;
    std::string summary;
    bool matches_repaired = true;
    std::string repaired_hex;
    std::vector<InspectedField> children;
};

struct FrameInspectReport {
    bool parsed = false;
    bool strict_valid = false;
    std::string error;
    std::string spec_name;
    size_t input_bytes = 0;
    std::vector<InspectedField> fields;

    [[nodiscard]] Json to_json() const;
};

// Resolve active switch branch for discriminator value `disc_val`.
// Returns {case_idx, branch_spec_ptr} where case_idx is >=0 (case), -1 (default), or -2 (none).
[[nodiscard]] std::pair<int, const FrameSpec*> resolve_switch_branch(const FieldSpec& f, uint64_t disc_val) noexcept;

[[nodiscard]] size_t min_encoded_size(const FrameSpec& spec) noexcept;

// Permissive wire parser (does not reject out-of-range values or bad checksums).
// On failure, `out` is left unmodified.
[[nodiscard]] bool parse_frame(const FrameSpec& spec, std::span<const uint8_t> input, FrameInstance& out);

// Strict sample validator: verifies wire parsing, all field min/max/enum/tag/length constraints, and exact round-trip
// equality against auto-repaired length_of and checksum values.
[[nodiscard]] bool validate_sample_strict(const FrameSpec& spec, std::span<const uint8_t> input,
                                          std::string* reason = nullptr);

// Decode a binary sample field-by-field and compare against auto-repaired lengths/checksums for debugging specs.
[[nodiscard]] FrameInspectReport inspect_frame(const FrameSpec& spec, std::span<const uint8_t> input);

[[nodiscard]] SerializeResult serialize_frame(const FrameSpec& spec, const FrameInstance& inst,
                                              bool auto_repair = true);

[[nodiscard]] uint64_t read_uint(std::span<const uint8_t> buf, size_t offset, size_t width, Endian endian) noexcept;
void write_uint(std::vector<uint8_t>& buf, size_t offset, uint64_t val, size_t width, Endian endian);

} // namespace mutforge
