#include <mutforge/frame_spec.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <initializer_list>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <unordered_set>

namespace mutforge {

namespace {

constexpr int kMaxSwitchDepth = 4;

Endian parse_endian(std::string_view s) {
    if (s == "le" || s == "little")
        return Endian::Little;
    if (s == "be" || s == "big")
        return Endian::Big;
    throw std::runtime_error("invalid endian: " + std::string(s));
}

size_t parse_width(size_t w) {
    if (w == 1 || w == 2 || w == 4 || w == 8)
        return w;
    throw std::runtime_error("unsupported integer width: " + std::to_string(w));
}

uint64_t width_mask(size_t w) noexcept {
    if (w >= 8)
        return UINT64_MAX;
    return (uint64_t{1} << (w * 8)) - 1;
}

uint64_t bit_mask(size_t bits) noexcept {
    if (bits >= 64)
        return UINT64_MAX;
    return (uint64_t{1} << bits) - 1;
}

size_t edit_distance(std::string_view a, std::string_view b) {
    const size_t n = a.size();
    const size_t m = b.size();
    std::vector<size_t> prev(m + 1), cur(m + 1);
    for (size_t j = 0; j <= m; ++j)
        prev[j] = j;
    for (size_t i = 1; i <= n; ++i) {
        cur[0] = i;
        for (size_t j = 1; j <= m; ++j) {
            const size_t cost = (a[i - 1] == b[j - 1]) ? 0 : 1;
            cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost});
        }
        std::swap(prev, cur);
    }
    return prev[m];
}

void check_allowed_keys(const Json& obj, std::initializer_list<std::string_view> allowed, const std::string& context) {
    if (!obj.is_object()) {
        throw std::runtime_error(context + " must be a JSON object");
    }
    for (const auto& [k, _] : obj.as_object()) {
        bool ok = false;
        for (auto a : allowed) {
            if (k == a) {
                ok = true;
                break;
            }
        }
        if (!ok) {
            std::string_view best;
            size_t best_d = 3; // suggest only if edit distance <= 2
            for (auto a : allowed) {
                const size_t d = edit_distance(k, a);
                if (d < best_d) {
                    best_d = d;
                    best = a;
                }
            }
            std::string msg = "unknown key '" + k + "' in " + context;
            if (!best.empty()) {
                msg += " (did you mean '" + std::string(best) + "'?)";
            }
            throw std::runtime_error(msg);
        }
    }
}

void check_uint_capacity(uint64_t v, uint64_t max_cap, const std::string& what, const std::string& field) {
    if (v > max_cap) {
        throw std::runtime_error(what + " (" + std::to_string(v) + ") exceeds capacity (" + std::to_string(max_cap) +
                                 ") on field: " + field);
    }
}

std::vector<uint8_t> parse_hex_bytes(std::string_view hex) {
    std::string clean;
    clean.reserve(hex.size());
    for (char c : hex) {
        if (c == ' ' || c == '_' || c == ':')
            continue;
        clean.push_back(c);
    }
    if (clean.size() >= 2 && clean[0] == '0' && (clean[1] == 'x' || clean[1] == 'X')) {
        clean.erase(0, 2);
    }
    if (clean.size() % 2 != 0) {
        throw std::runtime_error("hex string must have even length: " + std::string(hex));
    }
    std::vector<uint8_t> out;
    out.reserve(clean.size() / 2);
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9')
            return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f')
            return static_cast<uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F')
            return static_cast<uint8_t>(c - 'A' + 10);
        throw std::runtime_error(std::string("invalid hex character: ") + c);
    };
    for (size_t i = 0; i < clean.size(); i += 2) {
        out.push_back(static_cast<uint8_t>((nib(clean[i]) << 4U) | nib(clean[i + 1])));
    }
    return out;
}

uint64_t ascii_tag_to_uint(std::string_view s, size_t width, Endian endian) {
    if (s.size() != width) {
        throw std::runtime_error("tags_ascii entry '" + std::string(s) + "' must have length " + std::to_string(width));
    }
    uint64_t v = 0;
    if (endian == Endian::Big) {
        for (size_t i = 0; i < width; ++i) {
            v = (v << 8U) | static_cast<uint8_t>(s[i]);
        }
    } else {
        for (size_t i = 0; i < width; ++i) {
            v |= static_cast<uint64_t>(static_cast<uint8_t>(s[i])) << (8U * i);
        }
    }
    return v;
}

ChunkLayout parse_chunk_layout(std::string_view s) {
    if (s == "tlv")
        return ChunkLayout::Tlv;
    if (s == "tlvc")
        return ChunkLayout::Tlvc;
    if (s == "ltv")
        return ChunkLayout::Ltv;
    if (s == "ltvc")
        return ChunkLayout::Ltvc;
    throw std::runtime_error("invalid chunk_list layout: " + std::string(s));
}

ChunkChecksumScope parse_chunk_checksum_scope(std::string_view s) {
    if (s == "tag_and_value")
        return ChunkChecksumScope::TagAndValue;
    if (s == "value")
        return ChunkChecksumScope::ValueOnly;
    if (s == "header_and_value" || s == "all")
        return ChunkChecksumScope::HeaderAndValue;
    throw std::runtime_error("invalid chunk_list checksum_scope: " + std::string(s));
}

std::optional<size_t> fixed_field_size(const FieldSpec& f) noexcept {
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

size_t trailing_fixed_size(const FrameSpec& spec, size_t after_idx) noexcept {
    size_t total = 0;
    for (size_t i = after_idx + 1; i < spec.fields.size(); ++i) {
        auto sz = fixed_field_size(spec.fields[i]);
        if (!sz.has_value()) {
            return total;
        }
        total += *sz;
    }
    return total;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline))
#endif
inline bool
read_scalar_source_values(const FrameSpec& spec, std::span<const FieldValue> values, size_t cur_field_idx,
                          std::string_view source_name, uint64_t& out_val, int64_t& out_bias) noexcept {
    auto ref = spec.find_length_source(source_name);
    if (!ref.has_value() || ref->field_idx >= cur_field_idx) {
        return false;
    }
    const int bit_part = ref->bit_part_idx ? static_cast<int>(*ref->bit_part_idx) : -1;
    if (bit_part >= 0) {
        const auto& parts = values[ref->field_idx].bit_parts;
        if (static_cast<size_t>(bit_part) >= parts.size()) {
            return false;
        }
        out_val = parts[static_cast<size_t>(bit_part)];
        out_bias = spec.fields[ref->field_idx].bit_parts[static_cast<size_t>(bit_part)].length_bias;
        return true;
    }
    out_val = values[ref->field_idx].uint_val;
    out_bias = spec.fields[ref->field_idx].length_bias;
    return true;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline))
#endif
inline bool
read_scalar_source_cached(const FrameSpec& spec, std::span<const FieldValue> values, size_t cur_field_idx,
                          int source_field, int source_bit_part, std::string_view source_name, uint64_t& out_val,
                          int64_t& out_bias) noexcept {
    if (source_field < 0 || static_cast<size_t>(source_field) >= cur_field_idx ||
        static_cast<size_t>(source_field) >= values.size()) {
        return read_scalar_source_values(spec, values, cur_field_idx, source_name, out_val, out_bias);
    }
    if (source_bit_part >= 0) {
        const auto& parts = values[static_cast<size_t>(source_field)].bit_parts;
        if (static_cast<size_t>(source_bit_part) >= parts.size()) {
            return false;
        }
        out_val = parts[static_cast<size_t>(source_bit_part)];
        out_bias =
            spec.fields[static_cast<size_t>(source_field)].bit_parts[static_cast<size_t>(source_bit_part)].length_bias;
        return true;
    }
    out_val = values[static_cast<size_t>(source_field)].uint_val;
    out_bias = spec.fields[static_cast<size_t>(source_field)].length_bias;
    return true;
}

bool read_scalar_source(const FrameSpec& spec, const FrameInstance& inst, size_t cur_field_idx,
                        std::string_view source_name, uint64_t& out_val, int64_t& out_bias) noexcept {
    return read_scalar_source_values(spec, inst.values, cur_field_idx, source_name, out_val, out_bias);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline))
#endif
inline bool
resolve_length_bound_cached(const FrameSpec& spec, const FrameInstance& inst, size_t cur_field_idx,
                            const FieldSpec& field, size_t remaining_bytes, size_t& out_len) noexcept {
    uint64_t raw_u = 0;
    int64_t bias = 0;
    const bool read = field.length_source_field < 0
                          ? read_scalar_source(spec, inst, cur_field_idx, field.length_field, raw_u, bias)
                          : read_scalar_source_cached(spec, inst.values, cur_field_idx, field.length_source_field,
                                                      field.length_source_bit_part, field.length_field, raw_u, bias);
    if (!read) {
        return false;
    }
    uint64_t computed = 0;
    if (bias >= 0) {
        const uint64_t ub = static_cast<uint64_t>(bias);
        if (raw_u < ub) {
            return false;
        }
        computed = raw_u - ub;
    } else {
        const uint64_t add = static_cast<uint64_t>(-(bias + 1)) + 1ULL;
        if (raw_u > UINT64_MAX - add) {
            return false;
        }
        computed = raw_u + add;
    }
    if (computed > static_cast<uint64_t>(remaining_bytes)) {
        return false;
    }
    out_len = static_cast<size_t>(computed);
    return true;
}

uint64_t pack_bit_parts(const FieldSpec& f, const std::vector<uint64_t>& vals) noexcept {
    uint64_t packed = 0;
    size_t shift = f.width * 8;
    for (size_t p = 0; p < f.bit_parts.size(); ++p) {
        const auto& part = f.bit_parts[p];
        shift -= part.bits;
        const uint64_t v = (p < vals.size() ? vals[p] : (part.has_const ? part.const_val : part.min_val));
        packed |= (v & bit_mask(part.bits)) << shift;
    }
    return packed;
}

FrameSpec parse_frame_spec_impl(const Json& j, int depth, bool allow_empty_fields) {
    if (depth > kMaxSwitchDepth) {
        throw std::runtime_error("switch nesting depth exceeded");
    }
    if (!j.is_object()) {
        throw std::runtime_error("FrameSpec root must be a JSON object");
    }
    check_allowed_keys(j, {"$schema", "name", "description", "max_frame_size", "fields"}, "FrameSpec root");
    if (const auto* sc = j.find("$schema")) {
        (void)sc->as_string();
    }
    if (const auto* desc = j.find("description")) {
        (void)desc->as_string();
    }
    FrameSpec spec;
    if (const auto* nm = j.find("name")) {
        spec.name = nm->as_string();
        if (spec.name.empty()) {
            throw std::runtime_error("FrameSpec 'name' cannot be empty");
        }
    } else {
        spec.name = "unnamed_frame";
    }
    if (const auto* mf = j.find("max_frame_size")) {
        spec.max_frame_size = static_cast<size_t>(mf->as_uint());
        if (spec.max_frame_size == 0) {
            throw std::runtime_error("max_frame_size must be > 0");
        }
    }
    const auto& fields_arr = j.at("fields").as_array();
    if (!allow_empty_fields && fields_arr.empty()) {
        throw std::runtime_error("FrameSpec must contain at least one field");
    }

    std::unordered_set<std::string> seen_names;
    for (const auto& fj : fields_arr) {
        if (!fj.is_object()) {
            throw std::runtime_error("each entry in 'fields' must be a JSON object");
        }
        if (const auto* fdesc = fj.find("description")) {
            (void)fdesc->as_string();
        }
        FieldSpec f;
        f.name = fj.at("name").as_string();
        if (f.name.empty() || !seen_names.insert(f.name).second) {
            throw std::runtime_error("duplicate or empty field name: " + f.name);
        }
        const std::string& type = fj.at("type").as_string();
        const std::string fctx = "field '" + f.name + "' (type '" + type + "')";
        if (const auto* e = fj.find("endian")) {
            f.endian = parse_endian(e->as_string());
        }

        if (type == "const_bytes") {
            check_allowed_keys(fj, {"name", "type", "description", "hex", "ascii"}, fctx);
            f.kind = FieldKind::ConstBytes;
            if (fj.contains("hex") && fj.contains("ascii")) {
                throw std::runtime_error("const_bytes field cannot specify both 'hex' and 'ascii': " + f.name);
            }
            if (const auto* hex = fj.find("hex")) {
                f.const_bytes = parse_hex_bytes(hex->as_string());
            } else if (const auto* ascii = fj.find("ascii")) {
                const auto& s = ascii->as_string();
                f.const_bytes.assign(s.begin(), s.end());
            } else {
                throw std::runtime_error("const_bytes field requires 'hex' or 'ascii': " + f.name);
            }
            if (f.const_bytes.empty()) {
                throw std::runtime_error("const_bytes field cannot be empty: " + f.name);
            }
        } else if (type == "uint" || type == "u8" || type == "u16" || type == "u32" || type == "u64") {
            if (type == "uint") {
                check_allowed_keys(fj, {"name", "type", "description", "width", "endian", "min", "max", "enum"}, fctx);
            } else {
                check_allowed_keys(fj, {"name", "type", "description", "endian", "min", "max", "enum"}, fctx);
            }
            f.kind = FieldKind::UInt;
            if (type == "u8")
                f.width = 1;
            else if (type == "u16")
                f.width = 2;
            else if (type == "u32")
                f.width = 4;
            else if (type == "u64")
                f.width = 8;
            else
                f.width = parse_width(static_cast<size_t>(fj.at("width").as_uint()));
            const uint64_t cap = width_mask(f.width);
            f.max_val = cap;
            if (const auto* mn = fj.find("min")) {
                f.min_val = mn->as_uint();
                check_uint_capacity(f.min_val, cap, "min", f.name);
            }
            if (const auto* mx = fj.find("max")) {
                f.max_val = mx->as_uint();
                check_uint_capacity(f.max_val, cap, "max", f.name);
            }
            if (f.min_val > f.max_val) {
                throw std::runtime_error("uint field min > max: " + f.name);
            }
            if (const auto* ev = fj.find("enum")) {
                for (const auto& item : ev->as_array()) {
                    const uint64_t v = item.as_uint();
                    check_uint_capacity(v, cap, "enum value", f.name);
                    f.enum_values.push_back(v);
                }
            }
        } else if (type == "bitfield") {
            check_allowed_keys(fj, {"name", "type", "description", "width", "endian", "parts"}, fctx);
            f.kind = FieldKind::BitField;
            f.width = parse_width(static_cast<size_t>(fj.at("width").as_uint()));
            const auto& parts = fj.at("parts").as_array();
            if (parts.empty()) {
                throw std::runtime_error("bitfield requires non-empty 'parts': " + f.name);
            }
            size_t total_bits = 0;
            for (const auto& pj : parts) {
                if (!pj.is_object()) {
                    throw std::runtime_error("bitfield part must be a JSON object on field: " + f.name);
                }
                BitPartSpec bp;
                bp.name = pj.at("name").as_string();
                if (bp.name.empty() || !seen_names.insert(bp.name).second) {
                    throw std::runtime_error("duplicate or empty bitfield part name: " + bp.name);
                }
                check_allowed_keys(pj,
                                   {"name", "description", "bits", "const", "min", "max", "enum", "length_of", "bias"},
                                   "bitfield part '" + bp.name + "'");
                if (const auto* desc = pj.find("description")) {
                    (void)desc->as_string();
                }
                bp.bits = static_cast<size_t>(pj.at("bits").as_uint());
                if (bp.bits == 0 || bp.bits > 64) {
                    throw std::runtime_error("bitfield part bits out of range (1..64): " + bp.name);
                }
                total_bits += bp.bits;
                const uint64_t pmask = bit_mask(bp.bits);
                bp.max_val = pmask;
                if (const auto* c = pj.find("const")) {
                    const uint64_t cv = c->as_uint();
                    check_uint_capacity(cv, pmask, "const", bp.name);
                    bp.has_const = true;
                    bp.const_val = cv;
                    bp.min_val = cv;
                    bp.max_val = cv;
                }
                if (const auto* mn = pj.find("min")) {
                    const uint64_t mv = mn->as_uint();
                    check_uint_capacity(mv, pmask, "min", bp.name);
                    bp.min_val = mv;
                }
                if (const auto* mx = pj.find("max")) {
                    const uint64_t mv = mx->as_uint();
                    check_uint_capacity(mv, pmask, "max", bp.name);
                    bp.max_val = mv;
                }
                if (bp.min_val > bp.max_val) {
                    throw std::runtime_error("bitfield part min > max: " + bp.name);
                }
                if (const auto* ev = pj.find("enum")) {
                    for (const auto& item : ev->as_array()) {
                        const uint64_t v = item.as_uint();
                        check_uint_capacity(v, pmask, "enum value", bp.name);
                        bp.enum_values.push_back(v);
                    }
                }
                if (const auto* lo = pj.find("length_of")) {
                    bp.length_of_target = lo->as_string();
                }
                if (const auto* b = pj.find("bias")) {
                    bp.length_bias = b->as_int();
                }
                f.bit_parts.push_back(std::move(bp));
            }
            if (total_bits != f.width * 8) {
                throw std::runtime_error("bitfield '" + f.name + "' part bits sum (" + std::to_string(total_bits) +
                                         ") != width*8 (" + std::to_string(f.width * 8) + ")");
            }
        } else if (type == "bytes") {
            check_allowed_keys(fj, {"name", "type", "description", "min_len", "max_len", "length_field"}, fctx);
            f.kind = FieldKind::Bytes;
            if (const auto* mn = fj.find("min_len"))
                f.min_len = static_cast<size_t>(mn->as_uint());
            if (const auto* mx = fj.find("max_len"))
                f.max_len = static_cast<size_t>(mx->as_uint());
            if (f.min_len > f.max_len) {
                throw std::runtime_error("bytes field min_len > max_len: " + f.name);
            }
            if (const auto* lf = fj.find("length_field")) {
                f.length_field = lf->as_string();
            }
        } else if (type == "length_of") {
            check_allowed_keys(fj, {"name", "type", "description", "width", "endian", "target", "bias"}, fctx);
            f.kind = FieldKind::LengthOf;
            f.width = parse_width(static_cast<size_t>(fj.at("width").as_uint()));
            if (const auto* t = fj.find("target")) {
                if (t->is_string()) {
                    f.targets.push_back(t->as_string());
                } else if (t->is_array()) {
                    for (const auto& item : t->as_array()) {
                        f.targets.push_back(item.as_string());
                    }
                } else {
                    throw std::runtime_error("length_of 'target' must be string or array on field: " + f.name);
                }
            }
            if (const auto* b = fj.find("bias")) {
                f.length_bias = b->as_int();
            }
        } else if (type == "checksum") {
            check_allowed_keys(fj, {"name", "type", "description", "algo", "endian", "from", "to"}, fctx);
            f.kind = FieldKind::Checksum;
            const std::string& algo = fj.at("algo").as_string();
            if (!parse_checksum_kind(algo, f.checksum_kind)) {
                throw std::runtime_error("unknown checksum algo '" + algo + "' on field: " + f.name);
            }
            f.width = checksum_width(f.checksum_kind);
            if (const auto* rf = fj.find("from"))
                f.range_from = rf->as_string();
            if (const auto* rt = fj.find("to"))
                f.range_to = rt->as_string();
        } else if (type == "tlv_list" || type == "chunk_list") {
            if (type == "tlv_list") {
                check_allowed_keys(fj,
                                   {"name", "type", "description", "tag_width", "len_width", "endian", "tags",
                                    "tags_ascii", "min_items", "max_items", "min_val_len", "max_val_len",
                                    "length_field"},
                                   fctx);
            } else {
                check_allowed_keys(fj,
                                   {"name", "type", "description", "tag_width", "len_width", "endian", "tags",
                                    "tags_ascii", "min_items", "max_items", "min_val_len", "max_val_len",
                                    "length_field", "layout", "checksum", "checksum_scope"},
                                   fctx);
            }
            f.kind = (type == "tlv_list") ? FieldKind::TlvList : FieldKind::ChunkList;
            if (type == "chunk_list") {
                f.tag_width = 4;
                f.len_width = 4;
                f.chunk_layout = ChunkLayout::Ltvc;
            }
            if (const auto* tw = fj.find("tag_width"))
                f.tag_width = parse_width(static_cast<size_t>(tw->as_uint()));
            if (const auto* lw = fj.find("len_width"))
                f.len_width = parse_width(static_cast<size_t>(lw->as_uint()));
            f.tlv_endian = f.endian;
            const uint64_t tag_cap = width_mask(f.tag_width);
            if (const auto* tags = fj.find("tags")) {
                for (const auto& t : tags->as_array()) {
                    const uint64_t tv = t.as_uint();
                    check_uint_capacity(tv, tag_cap, "tag", f.name);
                    f.allowed_tags.push_back(tv);
                }
            }
            if (const auto* tags_ascii = fj.find("tags_ascii")) {
                for (const auto& t : tags_ascii->as_array()) {
                    f.allowed_tags.push_back(ascii_tag_to_uint(t.as_string(), f.tag_width, f.tlv_endian));
                }
            }
            if (const auto* mn = fj.find("min_items"))
                f.min_items = static_cast<size_t>(mn->as_uint());
            if (const auto* mx = fj.find("max_items"))
                f.max_items = static_cast<size_t>(mx->as_uint());
            if (const auto* mnl = fj.find("min_val_len"))
                f.min_val_len = static_cast<size_t>(mnl->as_uint());
            if (const auto* mxl = fj.find("max_val_len"))
                f.max_val_len = static_cast<size_t>(mxl->as_uint());
            if (f.min_items > f.max_items || f.min_val_len > f.max_val_len) {
                throw std::runtime_error("invalid list bounds on field: " + f.name);
            }
            if (f.max_val_len > width_mask(f.len_width)) {
                throw std::runtime_error("list max_val_len exceeds len_width capacity on field: " + f.name);
            }
            if (const auto* lf = fj.find("length_field")) {
                f.length_field = lf->as_string();
            }
            if (f.kind == FieldKind::ChunkList) {
                if (const auto* lo = fj.find("layout")) {
                    f.chunk_layout = parse_chunk_layout(lo->as_string());
                }
                f.chunk_has_checksum = (f.chunk_layout == ChunkLayout::Ltvc || f.chunk_layout == ChunkLayout::Tlvc);
                if (const auto* cs = fj.find("checksum")) {
                    if (!parse_checksum_kind(cs->as_string(), f.chunk_checksum_kind)) {
                        throw std::runtime_error("unknown chunk checksum algo: " + cs->as_string());
                    }
                    f.chunk_has_checksum = true;
                }
                if (const auto* sc = fj.find("checksum_scope")) {
                    f.chunk_checksum_scope = parse_chunk_checksum_scope(sc->as_string());
                }
            }
        } else if (type == "switch") {
            check_allowed_keys(fj, {"name", "type", "description", "discriminator", "length_field", "cases", "default"},
                               fctx);
            f.kind = FieldKind::Switch;
            f.switch_discriminator = fj.at("discriminator").as_string();
            if (const auto* lf = fj.find("length_field")) {
                f.length_field = lf->as_string();
            }
            const auto& cases_arr = fj.at("cases").as_array();
            if (cases_arr.empty()) {
                throw std::runtime_error("switch field requires non-empty 'cases': " + f.name);
            }
            std::unordered_set<uint64_t> seen_when;
            size_t cidx = 0;
            for (const auto& cj : cases_arr) {
                check_allowed_keys(cj, {"when", "fields", "description"},
                                   "switch case #" + std::to_string(cidx) + " on field '" + f.name + "'");
                if (const auto* desc = cj.find("description")) {
                    (void)desc->as_string();
                }
                SwitchCaseSpec sc;
                const auto& wj = cj.at("when");
                if (wj.is_array()) {
                    for (const auto& item : wj.as_array()) {
                        const uint64_t v = item.as_uint();
                        if (!seen_when.insert(v).second) {
                            throw std::runtime_error("duplicate switch 'when' value on field: " + f.name);
                        }
                        sc.when.push_back(v);
                    }
                } else {
                    const uint64_t v = wj.as_uint();
                    if (!seen_when.insert(v).second) {
                        throw std::runtime_error("duplicate switch 'when' value on field: " + f.name);
                    }
                    sc.when.push_back(v);
                }
                if (sc.when.empty()) {
                    throw std::runtime_error("switch case 'when' cannot be empty on field: " + f.name);
                }
                Json sub_obj = Json::object();
                sub_obj["name"] = f.name + "_case_" + std::to_string(cidx++);
                sub_obj["max_frame_size"] = spec.max_frame_size;
                sub_obj["fields"] = cj.at("fields");
                sc.branch_spec = std::make_shared<FrameSpec>(parse_frame_spec_impl(sub_obj, depth + 1, true));
                f.switch_cases.push_back(std::move(sc));
            }
            if (const auto* def = fj.find("default")) {
                Json sub_obj = Json::object();
                sub_obj["name"] = f.name + "_default";
                sub_obj["max_frame_size"] = spec.max_frame_size;
                sub_obj["fields"] = *def;
                f.switch_default = std::make_shared<FrameSpec>(parse_frame_spec_impl(sub_obj, depth + 1, true));
            }
        } else {
            throw std::runtime_error("unknown field type '" + type + "' on field: " + f.name);
        }

        spec.fields.push_back(std::move(f));
    }

    // Cross-field validation
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        auto& f = spec.fields[i];
        if (!f.length_field.empty()) {
            auto ref = spec.find_length_source(f.length_field);
            if (!ref.has_value() || ref->field_idx >= i) {
                throw std::runtime_error("length_field '" + f.length_field + "' must refer to an earlier field");
            }
            f.length_source_field = static_cast<int>(ref->field_idx);
            f.length_source_bit_part = ref->bit_part_idx ? static_cast<int>(*ref->bit_part_idx) : -1;
            if (!ref->bit_part_idx.has_value()) {
                const auto lk = spec.fields[ref->field_idx].kind;
                if (lk != FieldKind::UInt && lk != FieldKind::LengthOf) {
                    throw std::runtime_error("length_field '" + f.length_field +
                                             "' must refer to a uint/length_of/bitfield part");
                }
            }
        }
        if (f.kind == FieldKind::Switch) {
            auto ref = spec.find_length_source(f.switch_discriminator);
            if (!ref.has_value() || ref->field_idx >= i) {
                throw std::runtime_error("switch discriminator '" + f.switch_discriminator +
                                         "' must refer to an earlier field");
            }
            f.switch_source_field = static_cast<int>(ref->field_idx);
            f.switch_source_bit_part = ref->bit_part_idx ? static_cast<int>(*ref->bit_part_idx) : -1;
            uint64_t disc_cap = UINT64_MAX;
            if (!ref->bit_part_idx.has_value()) {
                const auto& df = spec.fields[ref->field_idx];
                if (df.kind != FieldKind::UInt && df.kind != FieldKind::LengthOf) {
                    throw std::runtime_error("switch discriminator '" + f.switch_discriminator +
                                             "' must refer to a uint/length_of/bitfield part");
                }
                disc_cap = width_mask(df.width);
            } else {
                disc_cap = bit_mask(spec.fields[ref->field_idx].bit_parts[*ref->bit_part_idx].bits);
            }
            for (const auto& sc : f.switch_cases) {
                for (uint64_t wv : sc.when) {
                    check_uint_capacity(wv, disc_cap, "switch 'when' value", f.name);
                }
            }
            if (disc_cap <= 255U && f.switch_cases.size() <= 32767U) {
                f.switch_lookup.assign(static_cast<size_t>(disc_cap + 1U), static_cast<int16_t>(-2));
                for (size_t c = 0; c < f.switch_cases.size(); ++c) {
                    for (uint64_t wv : f.switch_cases[c].when) {
                        f.switch_lookup[static_cast<size_t>(wv)] = static_cast<int16_t>(c);
                    }
                }
                if (f.switch_default) {
                    for (auto& entry : f.switch_lookup) {
                        if (entry == -2) {
                            entry = -1;
                        }
                    }
                }
            }
        }
        for (const auto& t : f.targets) {
            if (!spec.find_field(t).has_value()) {
                throw std::runtime_error("length_of target '" + t + "' not found for field: " + f.name);
            }
        }
        if (f.kind == FieldKind::BitField) {
            for (const auto& bp : f.bit_parts) {
                if (!bp.length_of_target.empty() && !spec.find_field(bp.length_of_target).has_value()) {
                    throw std::runtime_error("bitfield part '" + bp.name +
                                             "' length_of target not found: " + bp.length_of_target);
                }
            }
        }
        if (f.kind == FieldKind::Checksum) {
            if (i == 0 && f.range_from.empty() && f.range_to.empty()) {
                throw std::runtime_error("checksum field at index 0 requires explicit 'from' and 'to': " + f.name);
            }
            size_t start_idx = 0;
            if (!f.range_from.empty()) {
                auto idx = spec.find_field(f.range_from);
                if (!idx.has_value()) {
                    throw std::runtime_error("checksum 'from' field not found: " + f.range_from);
                }
                start_idx = *idx;
            }
            size_t end_idx = (i > 0) ? (i - 1) : 0;
            if (!f.range_to.empty()) {
                auto idx = spec.find_field(f.range_to);
                if (!idx.has_value()) {
                    throw std::runtime_error("checksum 'to' field not found: " + f.range_to);
                }
                end_idx = *idx;
            }
            if (start_idx > end_idx) {
                throw std::runtime_error("checksum 'from' field must not come after 'to' field: " + f.name);
            }
        }
        const bool is_unbounded_var =
            ((f.kind == FieldKind::Bytes && f.min_len != f.max_len) || f.kind == FieldKind::TlvList ||
             f.kind == FieldKind::ChunkList || f.kind == FieldKind::Switch) &&
            f.length_field.empty();
        if (is_unbounded_var) {
            for (size_t j = i + 1; j < spec.fields.size(); ++j) {
                if (!fixed_field_size(spec.fields[j]).has_value()) {
                    throw std::runtime_error("ambiguous grammar: unbounded field '" + f.name +
                                             "' followed by variable-length field '" + spec.fields[j].name +
                                             "'; add 'length_field' to disambiguate");
                }
            }
        }
    }

    return spec;
}

} // namespace

uint64_t read_uint(std::span<const uint8_t> buf, size_t offset, size_t width, Endian endian) noexcept {
    uint64_t val = 0;
    if (endian == Endian::Big) {
        for (size_t i = 0; i < width; ++i) {
            val = (val << 8U) | static_cast<uint64_t>(buf[offset + i]);
        }
    } else {
        for (size_t i = 0; i < width; ++i) {
            val |= static_cast<uint64_t>(buf[offset + i]) << (8U * i);
        }
    }
    return val;
}

void write_uint(std::vector<uint8_t>& buf, size_t offset, uint64_t val, size_t width, Endian endian) {
    if (offset + width > buf.size()) {
        buf.resize(offset + width, 0);
    }
    if (endian == Endian::Big) {
        for (size_t i = 0; i < width; ++i) {
            buf[offset + width - 1 - i] = static_cast<uint8_t>((val >> (8U * i)) & 0xFFU);
        }
    } else {
        for (size_t i = 0; i < width; ++i) {
            buf[offset + i] = static_cast<uint8_t>((val >> (8U * i)) & 0xFFU);
        }
    }
}

std::optional<size_t> FrameSpec::find_field(std::string_view field_name) const noexcept {
    for (size_t i = 0; i < fields.size(); ++i) {
        if (fields[i].name == field_name) {
            return i;
        }
    }
    return std::nullopt;
}

std::optional<LengthSourceRef> FrameSpec::find_length_source(std::string_view name) const noexcept {
    for (size_t i = 0; i < fields.size(); ++i) {
        if (fields[i].name == name) {
            return LengthSourceRef{i, std::nullopt};
        }
        if (fields[i].kind == FieldKind::BitField) {
            for (size_t p = 0; p < fields[i].bit_parts.size(); ++p) {
                if (fields[i].bit_parts[p].name == name) {
                    return LengthSourceRef{i, p};
                }
            }
        }
    }
    return std::nullopt;
}

FrameSpec FrameSpec::from_json(const Json& j) {
    auto spec = parse_frame_spec_impl(j, 0, false);
    const size_t min_sz = min_encoded_size(spec);
    if (min_sz > spec.max_frame_size) {
        throw std::runtime_error("FrameSpec '" + spec.name + "' minimum encoded size (" + std::to_string(min_sz) +
                                 " bytes) exceeds max_frame_size (" + std::to_string(spec.max_frame_size) + " bytes)");
    }
    return spec;
}

size_t min_encoded_size(const FrameSpec& spec) noexcept {
    auto sat_add = [](size_t a, size_t b) noexcept -> size_t {
        constexpr size_t kMax = std::numeric_limits<size_t>::max();
        return (b > kMax - a) ? kMax : (a + b);
    };
    auto sat_mul = [](size_t a, size_t b) noexcept -> size_t {
        constexpr size_t kMax = std::numeric_limits<size_t>::max();
        if (a == 0 || b == 0)
            return 0;
        return (a > kMax / b) ? kMax : (a * b);
    };

    size_t total = 0;
    for (const auto& f : spec.fields) {
        size_t fmin = 0;
        switch (f.kind) {
        case FieldKind::ConstBytes:
            fmin = f.const_bytes.size();
            break;
        case FieldKind::UInt:
        case FieldKind::LengthOf:
        case FieldKind::Checksum:
        case FieldKind::BitField:
            fmin = f.width;
            break;
        case FieldKind::Bytes:
            fmin = f.min_len;
            break;
        case FieldKind::TlvList: {
            const size_t item_min = sat_add(sat_add(f.tag_width, f.len_width), f.min_val_len);
            fmin = sat_mul(f.min_items, item_min);
            break;
        }
        case FieldKind::ChunkList: {
            const size_t csum_w = f.chunk_has_checksum ? checksum_width(f.chunk_checksum_kind) : 0;
            const size_t item_min = sat_add(sat_add(sat_add(f.tag_width, f.len_width), csum_w), f.min_val_len);
            fmin = sat_mul(f.min_items, item_min);
            break;
        }
        case FieldKind::Switch: {
            if (f.switch_default) {
                fmin = min_encoded_size(*f.switch_default);
                for (const auto& sc : f.switch_cases) {
                    if (sc.branch_spec) {
                        fmin = std::min(fmin, min_encoded_size(*sc.branch_spec));
                    }
                }
            } else {
                // Without a default branch, an unmatched discriminator may produce 0 bytes.
                fmin = 0;
            }
            break;
        }
        }
        total = sat_add(total, fmin);
    }
    return total;
}

FrameSpec FrameSpec::load_file(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs) {
        throw std::runtime_error("cannot open FrameSpec file: " + path);
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return from_json(Json::parse(oss.str()));
}

std::pair<int, const FrameSpec*> resolve_switch_branch(const FieldSpec& f, uint64_t disc_val) noexcept {
    if (!f.switch_lookup.empty() && disc_val < f.switch_lookup.size()) {
        const int case_idx = f.switch_lookup[static_cast<size_t>(disc_val)];
        if (case_idx >= 0) {
            return {case_idx, f.switch_cases[static_cast<size_t>(case_idx)].branch_spec.get()};
        }
        if (case_idx == -1) {
            return {-1, f.switch_default.get()};
        }
        return {-2, nullptr};
    }
    for (size_t c = 0; c < f.switch_cases.size(); ++c) {
        const auto& when = f.switch_cases[c].when;
        if (std::find(when.begin(), when.end(), disc_val) != when.end()) {
            return {static_cast<int>(c), f.switch_cases[c].branch_spec.get()};
        }
    }
    if (f.switch_default) {
        return {-1, f.switch_default.get()};
    }
    return {-2, nullptr};
}

void reuse_assign_bytes(std::vector<uint8_t>& dst, const uint8_t* src, size_t len) {
    if (dst.size() != len) {
        dst.resize(len);
    }
    if (len != 0) {
        std::memcpy(dst.data(), src, len);
    }
}

bool parse_frame(const FrameSpec& spec, std::span<const uint8_t> input, FrameInstance& out) {
    if (out.values.size() != spec.fields.size()) {
        out.values.clear();
        out.values.resize(spec.fields.size());
    }

    size_t pos = 0;
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        auto& val = out.values[i];
        val.uint_val = 0;
        val.preserve_raw_override = false;
        val.switch_case_idx = -2;

        switch (f.kind) {
        case FieldKind::ConstBytes: {
            if (f.const_bytes.size() > input.size() - pos) {
                return false;
            }
            if (!std::equal(f.const_bytes.begin(), f.const_bytes.end(), input.begin() + static_cast<ptrdiff_t>(pos))) {
                return false;
            }
            val.tlv_val.clear();
            val.bit_parts.clear();
            val.switch_values.clear();
            reuse_assign_bytes(val.bytes_val, f.const_bytes.data(), f.const_bytes.size());
            pos += f.const_bytes.size();
            break;
        }
        case FieldKind::UInt:
        case FieldKind::LengthOf:
        case FieldKind::Checksum: {
            if (f.width > input.size() - pos) {
                return false;
            }
            val.bytes_val.clear();
            val.tlv_val.clear();
            val.bit_parts.clear();
            val.switch_values.clear();
            val.uint_val = read_uint(input, pos, f.width, f.endian);
            pos += f.width;
            break;
        }
        case FieldKind::BitField: {
            if (f.width > input.size() - pos) {
                return false;
            }
            const uint64_t raw = read_uint(input, pos, f.width, f.endian);
            val.uint_val = raw;
            val.bytes_val.clear();
            val.tlv_val.clear();
            val.switch_values.clear();
            val.bit_parts.resize(f.bit_parts.size());
            size_t shift = f.width * 8;
            for (size_t p = 0; p < f.bit_parts.size(); ++p) {
                const auto& part = f.bit_parts[p];
                shift -= part.bits;
                const uint64_t pv = (raw >> shift) & bit_mask(part.bits);
                if (part.has_const && pv != part.const_val) {
                    return false;
                }
                val.bit_parts[p] = pv;
            }
            pos += f.width;
            break;
        }
        case FieldKind::Bytes: {
            size_t len = 0;
            if (!f.length_field.empty()) {
                if (!resolve_length_bound_cached(spec, out, i, f, input.size() - pos, len)) {
                    return false;
                }
            } else if (f.min_len == f.max_len) {
                if (f.min_len > input.size() - pos) {
                    return false;
                }
                len = f.min_len;
            } else {
                const size_t tail = trailing_fixed_size(spec, i);
                if (tail > input.size() - pos) {
                    return false;
                }
                len = input.size() - pos - tail;
            }
            if (len < f.min_len || len > f.max_len) {
                return false;
            }
            val.tlv_val.clear();
            val.bit_parts.clear();
            val.switch_values.clear();
            reuse_assign_bytes(val.bytes_val, input.data() + pos, len);
            pos += len;
            break;
        }
        case FieldKind::TlvList: {
            val.bytes_val.clear();
            val.bit_parts.clear();
            val.switch_values.clear();
            size_t end = 0;
            if (!f.length_field.empty()) {
                size_t len = 0;
                if (!resolve_length_bound_cached(spec, out, i, f, input.size() - pos, len)) {
                    return false;
                }
                end = pos + len;
            } else {
                const size_t tail = trailing_fixed_size(spec, i);
                if (tail > input.size() - pos) {
                    return false;
                }
                end = input.size() - tail;
            }
            size_t parsed_items = 0;
            while (pos < end) {
                if (end - pos < f.tag_width + f.len_width) {
                    return false;
                }
                if (parsed_items == val.tlv_val.size()) {
                    val.tlv_val.emplace_back();
                }
                TlvItem& item = val.tlv_val[parsed_items];
                item.tag = read_uint(input, pos, f.tag_width, f.tlv_endian);
                pos += f.tag_width;
                const uint64_t vlen_u = read_uint(input, pos, f.len_width, f.tlv_endian);
                pos += f.len_width;
                if (vlen_u > static_cast<uint64_t>(end - pos)) {
                    return false;
                }
                const size_t vlen = static_cast<size_t>(vlen_u);
                reuse_assign_bytes(item.value, input.data() + pos, vlen);
                pos += vlen;
                ++parsed_items;
                if (parsed_items > f.max_items) {
                    return false;
                }
            }
            val.tlv_val.resize(parsed_items);
            if (parsed_items < f.min_items) {
                return false;
            }
            break;
        }
        case FieldKind::ChunkList: {
            val.bytes_val.clear();
            val.bit_parts.clear();
            val.switch_values.clear();
            size_t end = 0;
            if (!f.length_field.empty()) {
                size_t len = 0;
                if (!resolve_length_bound_cached(spec, out, i, f, input.size() - pos, len)) {
                    return false;
                }
                end = pos + len;
            } else {
                const size_t tail = trailing_fixed_size(spec, i);
                if (tail > input.size() - pos) {
                    return false;
                }
                end = input.size() - tail;
            }
            const size_t csum_w = f.chunk_has_checksum ? checksum_width(f.chunk_checksum_kind) : 0;
            const bool len_first = (f.chunk_layout == ChunkLayout::Ltv || f.chunk_layout == ChunkLayout::Ltvc);
            size_t parsed_items = 0;
            while (pos < end) {
                if (end - pos < f.tag_width + f.len_width + csum_w) {
                    return false;
                }
                if (parsed_items == val.tlv_val.size()) {
                    val.tlv_val.emplace_back();
                }
                TlvItem& item = val.tlv_val[parsed_items];
                uint64_t vlen_u = 0;
                if (len_first) {
                    vlen_u = read_uint(input, pos, f.len_width, f.tlv_endian);
                    pos += f.len_width;
                    item.tag = read_uint(input, pos, f.tag_width, f.tlv_endian);
                    pos += f.tag_width;
                } else {
                    item.tag = read_uint(input, pos, f.tag_width, f.tlv_endian);
                    pos += f.tag_width;
                    vlen_u = read_uint(input, pos, f.len_width, f.tlv_endian);
                    pos += f.len_width;
                }
                if (vlen_u > static_cast<uint64_t>(end - pos) || static_cast<size_t>(vlen_u) > (end - pos) - csum_w) {
                    return false;
                }
                const size_t vlen = static_cast<size_t>(vlen_u);
                reuse_assign_bytes(item.value, input.data() + pos, vlen);
                pos += vlen + csum_w;
                ++parsed_items;
                if (parsed_items > f.max_items) {
                    return false;
                }
            }
            val.tlv_val.resize(parsed_items);
            if (parsed_items < f.min_items) {
                return false;
            }
            break;
        }
        case FieldKind::Switch: {
            val.bytes_val.clear();
            val.bit_parts.clear();
            val.tlv_val.clear();
            uint64_t disc_val = 0;
            int64_t unused_bias = 0;
            if (!read_scalar_source_cached(spec, out.values, i, f.switch_source_field, f.switch_source_bit_part,
                                           f.switch_discriminator, disc_val, unused_bias)) {
                return false;
            }
            size_t end = 0;
            if (!f.length_field.empty()) {
                size_t len = 0;
                if (!resolve_length_bound_cached(spec, out, i, f, input.size() - pos, len)) {
                    return false;
                }
                end = pos + len;
            } else {
                const size_t tail = trailing_fixed_size(spec, i);
                if (tail > input.size() - pos) {
                    return false;
                }
                end = input.size() - tail;
            }
            const auto [case_idx, branch_spec] = resolve_switch_branch(f, disc_val);
            val.switch_case_idx = case_idx;
            if (!branch_spec) {
                if (pos != end) {
                    return false;
                }
                val.switch_values.clear();
            } else {
                FrameInstance sub_inst;
                sub_inst.values = std::move(val.switch_values);
                if (!parse_frame(*branch_spec, input.subspan(pos, end - pos), sub_inst)) {
                    val.switch_values = std::move(sub_inst.values);
                    return false;
                }
                val.switch_values = std::move(sub_inst.values);
                pos = end;
            }
            break;
        }
        }
    }

    return pos == input.size();
}

namespace detail {

namespace {

thread_local std::array<SerializeResult, 8> g_nested_serialize_workspace;

#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline))
#endif
inline void
append_uint(std::vector<uint8_t>& bytes, uint64_t value, size_t width, Endian endian) {
    if (endian == Endian::Big) {
        for (size_t i = width; i > 0; --i) {
            bytes.push_back(static_cast<uint8_t>((value >> (8U * (i - 1))) & 0xFFU));
        }
    } else {
        for (size_t i = 0; i < width; ++i) {
            bytes.push_back(static_cast<uint8_t>((value >> (8U * i)) & 0xFFU));
        }
    }
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline))
#endif
inline void
append_bytes(std::vector<uint8_t>& bytes, const uint8_t* data, size_t len) {
    if (len == 0) {
        return;
    }
    const size_t old = bytes.size();
    bytes.resize(old + len);
    std::memcpy(bytes.data() + old, data, len);
}

void serialize_values_into(const FrameSpec& spec, std::span<const FieldValue> values, bool auto_repair,
                           SerializeResult& res, size_t depth = 0) {
    if (values.size() != spec.fields.size()) {
        throw std::runtime_error("FrameInstance field count mismatch");
    }
    res.bytes.clear();
    res.field_spans.resize(spec.fields.size());

    // Pass 1: emit bytes and record [offset, size) for each field.
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        const auto& val = values[i];
        const size_t off = res.bytes.size();

        switch (f.kind) {
        case FieldKind::ConstBytes: {
            const auto& b = (auto_repair || val.bytes_val.empty()) ? f.const_bytes : val.bytes_val;
            append_bytes(res.bytes, b.data(), b.size());
            break;
        }
        case FieldKind::UInt:
        case FieldKind::LengthOf:
        case FieldKind::Checksum: {
            append_uint(res.bytes, val.uint_val, f.width, f.endian);
            break;
        }
        case FieldKind::BitField: {
            uint64_t packed = 0;
            size_t shift = f.width * 8;
            for (size_t p = 0; p < f.bit_parts.size(); ++p) {
                const auto& part = f.bit_parts[p];
                shift -= part.bits;
                const uint64_t value = (auto_repair && part.has_const)
                                           ? part.const_val
                                           : (p < val.bit_parts.size() ? val.bit_parts[p] : 0);
                packed |= (value & bit_mask(part.bits)) << shift;
            }
            append_uint(res.bytes, packed, f.width, f.endian);
            break;
        }
        case FieldKind::Bytes: {
            append_bytes(res.bytes, val.bytes_val.data(), val.bytes_val.size());
            break;
        }
        case FieldKind::TlvList: {
            for (const auto& item : val.tlv_val) {
                append_uint(res.bytes, item.tag, f.tag_width, f.tlv_endian);
                append_uint(res.bytes, item.value.size(), f.len_width, f.tlv_endian);
                append_bytes(res.bytes, item.value.data(), item.value.size());
            }
            break;
        }
        case FieldKind::ChunkList: {
            const bool len_first = (f.chunk_layout == ChunkLayout::Ltv || f.chunk_layout == ChunkLayout::Ltvc);
            const size_t csum_w = f.chunk_has_checksum ? checksum_width(f.chunk_checksum_kind) : 0;
            for (const auto& item : val.tlv_val) {
                const size_t chunk_start = res.bytes.size();
                size_t tag_off = 0;
                if (len_first) {
                    append_uint(res.bytes, item.value.size(), f.len_width, f.tlv_endian);
                    tag_off = res.bytes.size();
                    append_uint(res.bytes, item.tag, f.tag_width, f.tlv_endian);
                } else {
                    tag_off = res.bytes.size();
                    append_uint(res.bytes, item.tag, f.tag_width, f.tlv_endian);
                    append_uint(res.bytes, item.value.size(), f.len_width, f.tlv_endian);
                }
                const size_t val_off = res.bytes.size();
                append_bytes(res.bytes, item.value.data(), item.value.size());
                const size_t val_end = res.bytes.size();
                if (f.chunk_has_checksum) {
                    uint64_t csum = 0;
                    if (auto_repair) {
                        if (f.chunk_checksum_scope == ChunkChecksumScope::ValueOnly) {
                            csum = compute_checksum(
                                f.chunk_checksum_kind,
                                std::span<const uint8_t>(res.bytes.data() + val_off, val_end - val_off));
                        } else if (f.chunk_checksum_scope == ChunkChecksumScope::HeaderAndValue) {
                            csum = compute_checksum(
                                f.chunk_checksum_kind,
                                std::span<const uint8_t>(res.bytes.data() + chunk_start, val_end - chunk_start));
                        } else {
                            if (len_first) {
                                csum = compute_checksum(
                                    f.chunk_checksum_kind,
                                    std::span<const uint8_t>(res.bytes.data() + tag_off, val_end - tag_off));
                            } else {
                                std::vector<uint8_t> tmp;
                                tmp.reserve(f.tag_width + item.value.size());
                                tmp.insert(tmp.end(), res.bytes.begin() + static_cast<ptrdiff_t>(tag_off),
                                           res.bytes.begin() + static_cast<ptrdiff_t>(tag_off + f.tag_width));
                                tmp.insert(tmp.end(), item.value.begin(), item.value.end());
                                csum = compute_checksum(f.chunk_checksum_kind, tmp);
                            }
                        }
                    }
                    append_uint(res.bytes, csum, csum_w, f.tlv_endian);
                }
            }
            break;
        }
        case FieldKind::Switch: {
            uint64_t disc_val = 0;
            int64_t unused_bias = 0;
            if (read_scalar_source_cached(spec, values, i, f.switch_source_field, f.switch_source_bit_part,
                                          f.switch_discriminator, disc_val, unused_bias)) {
                const auto [case_idx, branch_spec] = resolve_switch_branch(f, disc_val);
                if (branch_spec && !branch_spec->fields.empty()) {
                    SerializeResult local_sub_res;
                    SerializeResult& sub_res = depth < g_nested_serialize_workspace.size()
                                                   ? g_nested_serialize_workspace[depth]
                                                   : local_sub_res;
                    if (val.switch_case_idx == case_idx && val.switch_values.size() == branch_spec->fields.size()) {
                        serialize_values_into(*branch_spec, val.switch_values, auto_repair, sub_res, depth + 1);
                    } else {
                        const std::vector<FieldValue> defaults(branch_spec->fields.size());
                        serialize_values_into(*branch_spec, defaults, auto_repair, sub_res, depth + 1);
                    }
                    append_bytes(res.bytes, sub_res.bytes.data(), sub_res.bytes.size());
                }
            }
            break;
        }
        }

        res.field_spans[i] = {off, res.bytes.size() - off};
    }

    if (!auto_repair) {
        return;
    }

    // Pass 2: fix up LengthOf fields AND BitField length_of sub-parts (before checksums).
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        const auto& val = values[i];
        if (val.preserve_raw_override) {
            continue;
        }
        if (f.kind == FieldKind::LengthOf) {
            int64_t computed = f.length_bias;
            if (f.targets.empty()) {
                const size_t after = res.field_spans[i].first + res.field_spans[i].second;
                computed += static_cast<int64_t>(res.bytes.size() - after);
            } else {
                for (const auto& tname : f.targets) {
                    if (auto tidx = spec.find_field(tname)) {
                        computed += static_cast<int64_t>(res.field_spans[*tidx].second);
                    }
                }
            }
            const uint64_t clamped = computed < 0 ? 0 : (static_cast<uint64_t>(computed) & width_mask(f.width));
            write_uint(res.bytes, res.field_spans[i].first, clamped, f.width, f.endian);
        } else if (f.kind == FieldKind::BitField) {
            bool has_len_part = false;
            for (const auto& bp : f.bit_parts) {
                if (!bp.length_of_target.empty()) {
                    has_len_part = true;
                    break;
                }
            }
            if (has_len_part) {
                std::vector<uint64_t> parts = val.bit_parts;
                if (parts.size() != f.bit_parts.size()) {
                    parts.assign(f.bit_parts.size(), 0);
                }
                for (size_t p = 0; p < f.bit_parts.size(); ++p) {
                    const auto& bp = f.bit_parts[p];
                    if (bp.has_const) {
                        parts[p] = bp.const_val;
                    } else if (!bp.length_of_target.empty()) {
                        if (auto tidx = spec.find_field(bp.length_of_target)) {
                            const int64_t computed =
                                bp.length_bias + static_cast<int64_t>(res.field_spans[*tidx].second);
                            parts[p] = computed < 0 ? 0 : (static_cast<uint64_t>(computed) & bit_mask(bp.bits));
                        }
                    }
                }
                write_uint(res.bytes, res.field_spans[i].first, pack_bit_parts(f, parts), f.width, f.endian);
            }
        }
    }

    // Pass 3: fix up Checksum fields.
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        const auto& val = values[i];
        if (f.kind != FieldKind::Checksum || val.preserve_raw_override) {
            continue;
        }
        size_t start_idx = 0;
        if (!f.range_from.empty()) {
            if (auto idx = spec.find_field(f.range_from)) {
                start_idx = *idx;
            }
        }
        size_t end_idx = (i > 0) ? (i - 1) : 0;
        if (!f.range_to.empty()) {
            if (auto idx = spec.find_field(f.range_to)) {
                end_idx = *idx;
            }
        }
        if (start_idx <= end_idx && end_idx < res.field_spans.size()) {
            if (start_idx <= i && i <= end_idx) {
                write_uint(res.bytes, res.field_spans[i].first, 0, f.width, f.endian);
            }
            const size_t byte_begin = res.field_spans[start_idx].first;
            const size_t byte_end = res.field_spans[end_idx].first + res.field_spans[end_idx].second;
            if (byte_begin <= byte_end && byte_end <= res.bytes.size()) {
                const uint64_t csum = compute_checksum(
                    f.checksum_kind, std::span<const uint8_t>(res.bytes.data() + byte_begin, byte_end - byte_begin));
                write_uint(res.bytes, res.field_spans[i].first, csum, f.width, f.endian);
            }
        }
    }
}

} // namespace

void serialize_frame_into(const FrameSpec& spec, const FrameInstance& inst, bool auto_repair, SerializeResult& res) {
    serialize_values_into(spec, inst.values, auto_repair, res);
    const size_t limit = std::max<size_t>(spec.max_frame_size * 2, 1);
    const size_t span_limit = std::max<size_t>(spec.fields.size() * 2, 1);
    if (g_nested_serialize_workspace[0].bytes.capacity() > limit) {
        for (auto& nested : g_nested_serialize_workspace) {
            if (nested.bytes.capacity() > limit) {
                std::vector<uint8_t>().swap(nested.bytes);
            }
            if (nested.field_spans.capacity() > span_limit) {
                std::vector<std::pair<size_t, size_t>>().swap(nested.field_spans);
            }
        }
    }
}

} // namespace detail

SerializeResult serialize_frame(const FrameSpec& spec, const FrameInstance& inst, bool auto_repair) {
    SerializeResult res;
    detail::serialize_frame_into(spec, inst, auto_repair, res);
    return res;
}

namespace {

bool check_instance_constraints(const FrameSpec& spec, const FrameInstance& inst, std::string& reason) {
    if (inst.values.size() != spec.fields.size()) {
        reason = "internal field value count mismatch";
        return false;
    }
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        const auto& val = inst.values[i];
        switch (f.kind) {
        case FieldKind::ConstBytes:
            if (val.bytes_val != f.const_bytes) {
                reason = "field '" + f.name + "' does not match const_bytes";
                return false;
            }
            break;
        case FieldKind::UInt:
            if (val.uint_val < f.min_val || val.uint_val > f.max_val) {
                reason = "field '" + f.name + "' value " + std::to_string(val.uint_val) + " outside [" +
                         std::to_string(f.min_val) + ", " + std::to_string(f.max_val) + "]";
                return false;
            }
            if (!f.enum_values.empty() &&
                std::find(f.enum_values.begin(), f.enum_values.end(), val.uint_val) == f.enum_values.end()) {
                reason = "field '" + f.name + "' value " + std::to_string(val.uint_val) + " not in allowed enum";
                return false;
            }
            break;
        case FieldKind::BitField:
            if (val.bit_parts.size() != f.bit_parts.size()) {
                reason = "bitfield '" + f.name + "' part count mismatch";
                return false;
            }
            for (size_t p = 0; p < f.bit_parts.size(); ++p) {
                const auto& bp = f.bit_parts[p];
                const uint64_t pv = val.bit_parts[p];
                if (bp.has_const && pv != bp.const_val) {
                    reason = "bitfield part '" + bp.name + "' value " + std::to_string(pv) + " != const " +
                             std::to_string(bp.const_val);
                    return false;
                }
                if (pv < bp.min_val || pv > bp.max_val) {
                    reason = "bitfield part '" + bp.name + "' value " + std::to_string(pv) + " outside [" +
                             std::to_string(bp.min_val) + ", " + std::to_string(bp.max_val) + "]";
                    return false;
                }
                if (!bp.enum_values.empty() &&
                    std::find(bp.enum_values.begin(), bp.enum_values.end(), pv) == bp.enum_values.end()) {
                    reason = "bitfield part '" + bp.name + "' value " + std::to_string(pv) + " not in allowed enum";
                    return false;
                }
            }
            break;
        case FieldKind::Bytes:
            if (val.bytes_val.size() < f.min_len || val.bytes_val.size() > f.max_len) {
                reason = "bytes field '" + f.name + "' length " + std::to_string(val.bytes_val.size()) + " outside [" +
                         std::to_string(f.min_len) + ", " + std::to_string(f.max_len) + "]";
                return false;
            }
            break;
        case FieldKind::LengthOf:
        case FieldKind::Checksum:
            break;
        case FieldKind::TlvList:
        case FieldKind::ChunkList:
            if (val.tlv_val.size() < f.min_items || val.tlv_val.size() > f.max_items) {
                reason = "list field '" + f.name + "' item count " + std::to_string(val.tlv_val.size()) + " outside [" +
                         std::to_string(f.min_items) + ", " + std::to_string(f.max_items) + "]";
                return false;
            }
            for (size_t idx = 0; idx < val.tlv_val.size(); ++idx) {
                const auto& item = val.tlv_val[idx];
                if (!f.allowed_tags.empty() &&
                    std::find(f.allowed_tags.begin(), f.allowed_tags.end(), item.tag) == f.allowed_tags.end()) {
                    reason = "list field '" + f.name + "' item #" + std::to_string(idx) + " tag " +
                             std::to_string(item.tag) + " not in allowed tags";
                    return false;
                }
                if (item.value.size() < f.min_val_len || item.value.size() > f.max_val_len) {
                    reason = "list field '" + f.name + "' item #" + std::to_string(idx) + " value length " +
                             std::to_string(item.value.size()) + " outside [" + std::to_string(f.min_val_len) + ", " +
                             std::to_string(f.max_val_len) + "]";
                    return false;
                }
            }
            break;
        case FieldKind::Switch: {
            uint64_t disc_val = 0;
            int64_t unused_bias = 0;
            if (!read_scalar_source(spec, inst, i, f.switch_discriminator, disc_val, unused_bias)) {
                reason = "switch '" + f.name + "' cannot read discriminator '" + f.switch_discriminator + "'";
                return false;
            }
            const auto [case_idx, branch_spec] = resolve_switch_branch(f, disc_val);
            if (branch_spec) {
                if (val.switch_case_idx != case_idx || val.switch_values.size() != branch_spec->fields.size()) {
                    reason = "switch '" + f.name + "' branch state mismatch";
                    return false;
                }
                FrameInstance sub_inst;
                sub_inst.values = val.switch_values;
                if (!check_instance_constraints(*branch_spec, sub_inst, reason)) {
                    return false;
                }
            }
            break;
        }
        }
    }
    return true;
}

} // namespace

bool validate_sample_strict(const FrameSpec& spec, std::span<const uint8_t> input, std::string* reason_out) {
    auto fail = [&](std::string msg) {
        if (reason_out)
            *reason_out = std::move(msg);
        return false;
    };

    if (input.size() > spec.max_frame_size) {
        return fail("sample size (" + std::to_string(input.size()) + " bytes) exceeds max_frame_size (" +
                    std::to_string(spec.max_frame_size) + " bytes)");
    }

    FrameInstance parsed;
    if (!parse_frame(spec, input, parsed)) {
        return fail("wire parse failed (truncated, bad const_bytes/bitfield const, or invalid length/TLV framing)");
    }

    std::string constraint_err;
    if (!check_instance_constraints(spec, parsed, constraint_err)) {
        return fail(std::move(constraint_err));
    }

    // Re-serialize with full auto-repair and require exact byte-for-byte identity.
    // This verifies every length_of, bitfield length_of sub-part, top-level checksum, and per-chunk checksum.
    auto repaired = serialize_frame(spec, parsed, true);
    if (repaired.bytes.size() != input.size() ||
        !std::equal(repaired.bytes.begin(), repaired.bytes.end(), input.begin())) {
        size_t diff_off = 0;
        const size_t min_len = std::min(repaired.bytes.size(), input.size());
        while (diff_off < min_len && repaired.bytes[diff_off] == input[diff_off]) {
            ++diff_off;
        }
        std::string field_hint = "unknown";
        for (size_t i = 0; i < spec.fields.size() && i < repaired.field_spans.size(); ++i) {
            const auto [off, sz] = repaired.field_spans[i];
            if (diff_off >= off && diff_off < off + sz) {
                field_hint = spec.fields[i].name;
                break;
            }
        }
        std::ostringstream oss;
        oss << "re-serialized bytes differ from sample at byte offset " << diff_off << " (field '" << field_hint << "'";
        if (diff_off < repaired.bytes.size() && diff_off < input.size()) {
            char buf[64];
            std::snprintf(buf, sizeof(buf), ": expected 0x%02x, got 0x%02x", repaired.bytes[diff_off], input[diff_off]);
            oss << buf;
        }
        oss << ") — checksum, length_of, or chunk checksum mismatch";
        return fail(oss.str());
    }

    if (reason_out)
        reason_out->clear();
    return true;
}

} // namespace mutforge
