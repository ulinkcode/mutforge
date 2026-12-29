#include "frame_internal.hpp"
#include "frame_v3.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

namespace mutforge {

namespace {

using internal::bit_mask;
using internal::CompiledField;
using internal::CompiledSpec;
using internal::SerializeWorkspace;
using internal::width_mask;

void reuse_assign_bytes(std::vector<uint8_t>& dst, const uint8_t* src, size_t len) {
    if (dst.size() != len) {
        dst.resize(len);
    }
    if (len != 0) {
        std::memcpy(dst.data(), src, len);
    }
}

void append_uint(std::vector<uint8_t>& bytes, uint64_t value, size_t width, Endian endian) {
    const size_t old = bytes.size();
    bytes.resize(old + width);
    if (endian == Endian::Big) {
        for (size_t i = 0; i < width; ++i) {
            bytes[old + width - 1 - i] = static_cast<uint8_t>((value >> (8U * i)) & 0xFFU);
        }
    } else {
        for (size_t i = 0; i < width; ++i) {
            bytes[old + i] = static_cast<uint8_t>((value >> (8U * i)) & 0xFFU);
        }
    }
}

void append_bytes(std::vector<uint8_t>& bytes, const uint8_t* data, size_t len) {
    if (len == 0) {
        return;
    }
    const size_t old = bytes.size();
    bytes.resize(old + len);
    std::memcpy(bytes.data() + old, data, len);
}

uint64_t encode_scaled_bias(uint64_t raw, uint32_t mul, uint32_t div, int64_t bias) noexcept {
    if (mul == 0) {
        mul = 1;
    }
    if (div == 0) {
        div = 1;
    }
    uint64_t scaled = (raw > UINT64_MAX / mul) ? UINT64_MAX : (raw * mul);
    scaled /= div;
    if (bias >= 0) {
        const uint64_t b = static_cast<uint64_t>(bias);
        return (scaled > UINT64_MAX - b) ? UINT64_MAX : (scaled + b);
    }
    const uint64_t b = static_cast<uint64_t>(-(bias + 1)) + 1ULL;
    return (scaled > b) ? (scaled - b) : 0ULL;
}

bool decode_scaled_bias(uint64_t wire_u, uint32_t mul, uint32_t div, int64_t bias, uint64_t& out) noexcept {
    if (mul == 0) {
        mul = 1;
    }
    if (div == 0) {
        div = 1;
    }
    uint64_t unbiased = 0;
    if (bias >= 0) {
        const uint64_t ub = static_cast<uint64_t>(bias);
        if (wire_u < ub) {
            return false;
        }
        unbiased = wire_u - ub;
    } else {
        const uint64_t add = static_cast<uint64_t>(-(bias + 1)) + 1ULL;
        if (wire_u > UINT64_MAX - add) {
            return false;
        }
        unbiased = wire_u + add;
    }
    if (unbiased > UINT64_MAX / div) {
        return false;
    }
    const uint64_t num = unbiased * div;
    if (num % mul != 0) {
        return false;
    }
    out = num / mul;
    return true;
}

bool resolve_length_bound(const CompiledSpec& plan, std::span<const FieldValue> values, size_t cur_field_idx,
                          const CompiledField& cf, size_t remaining_bytes, size_t& out_len) noexcept {
    uint64_t raw_u = 0;
    int64_t bias = 0;
    if (!internal::read_scalar_compiled(plan, values, cur_field_idx, cf.length_source_field, cf.length_source_bit_part,
                                        raw_u, bias)) {
        return false;
    }
    uint32_t mul = 1;
    uint32_t div = 1;
    if (cf.length_source_field >= 0 && cf.length_source_bit_part < 0) {
        const auto& sf = plan.spec.fields[static_cast<size_t>(cf.length_source_field)];
        mul = sf.scale_mul;
        div = sf.scale_div;
    }
    uint64_t computed = 0;
    if (!decode_scaled_bias(raw_u, mul, div, bias, computed)) {
        return false;
    }
    if (computed > static_cast<uint64_t>(remaining_bytes)) {
        return false;
    }
    out_len = static_cast<size_t>(computed);
    return true;
}

bool resolve_count_bound(const CompiledSpec& plan, std::span<const FieldValue> values, size_t cur_field_idx,
                         const CompiledField& cf, size_t& out_count) noexcept {
    uint64_t raw_u = 0;
    int64_t bias = 0;
    if (!internal::read_scalar_compiled(plan, values, cur_field_idx, cf.count_source_field, cf.count_source_bit_part,
                                        raw_u, bias)) {
        return false;
    }
    uint32_t mul = 1;
    uint32_t div = 1;
    if (cf.count_source_field >= 0 && cf.count_source_bit_part < 0) {
        const auto& sf = plan.spec.fields[static_cast<size_t>(cf.count_source_field)];
        mul = sf.scale_mul;
        div = sf.scale_div;
    }
    uint64_t computed = 0;
    if (!decode_scaled_bias(raw_u, mul, div, bias, computed)) {
        return false;
    }
    if (computed > static_cast<uint64_t>(SIZE_MAX)) {
        return false;
    }
    out_count = static_cast<size_t>(computed);
    return true;
}

uint64_t count_field_items(const FieldValue& v, FieldKind k) noexcept {
    if (k == FieldKind::Repeat) {
        return v.repeat_values.size();
    }
    if (k == FieldKind::TlvList || k == FieldKind::ChunkList) {
        return v.tlv_val.size();
    }
    return 0;
}

uint64_t pack_bit_parts(const FieldSpec& f, std::span<const uint64_t> vals) noexcept {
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

} // namespace

uint64_t read_uint(std::span<const uint8_t> buf, size_t offset, size_t width, Endian endian) noexcept {
    if (width == 0 || width > 8 || offset > buf.size() || width > buf.size() - offset) {
        return 0;
    }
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
    if (width == 0 || width > 8 || offset > SIZE_MAX - width) {
        return;
    }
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

namespace internal {

size_t encode_varint(uint64_t val, VarIntEncoding enc, uint8_t out[10]) noexcept {
    if (enc == VarIntEncoding::Vlq) {
        uint8_t tmp[10];
        size_t n = 0;
        tmp[n++] = static_cast<uint8_t>(val & 0x7FU);
        val >>= 7U;
        while (val != 0 && n < 10) {
            tmp[n++] = static_cast<uint8_t>((val & 0x7FU) | 0x80U);
            val >>= 7U;
        }
        for (size_t i = 0; i < n; ++i) {
            out[i] = tmp[n - 1 - i];
        }
        return n;
    }
    if (enc == VarIntEncoding::Mqtt && val > 268435455ULL) {
        val = 268435455ULL;
    }
    size_t n = 0;
    do {
        uint8_t b = static_cast<uint8_t>(val & 0x7FU);
        val >>= 7U;
        if (val != 0) {
            b |= 0x80U;
        }
        out[n++] = b;
    } while (val != 0 && n < (enc == VarIntEncoding::Mqtt ? 4U : 10U));
    return n;
}

bool decode_varint(std::span<const uint8_t> in, size_t pos, VarIntEncoding enc, uint64_t& val_out,
                   size_t& consumed_out) noexcept {
    val_out = 0;
    consumed_out = 0;
    if (pos >= in.size()) {
        return false;
    }
    if (enc == VarIntEncoding::Vlq) {
        uint64_t v = 0;
        for (size_t i = 0; i < 10; ++i) {
            if (pos + i >= in.size()) {
                return false;
            }
            const uint8_t b = in[pos + i];
            if (i == 9 && (v > (UINT64_MAX >> 7U))) {
                return false;
            }
            if (i == 0 && b == 0x80U) {
                return false; // overlong VLQ
            }
            v = (v << 7U) | static_cast<uint64_t>(b & 0x7FU);
            if ((b & 0x80U) == 0) {
                val_out = v;
                consumed_out = i + 1;
                return true;
            }
        }
        return false;
    }
    const size_t max_bytes = (enc == VarIntEncoding::Mqtt) ? 4U : 10U;
    uint64_t v = 0;
    unsigned shift = 0;
    for (size_t i = 0; i < max_bytes; ++i) {
        if (pos + i >= in.size()) {
            return false;
        }
        const uint8_t b = in[pos + i];
        const uint64_t low = static_cast<uint64_t>(b & 0x7FU);
        if (i == 9 && low > 1U) {
            return false; // overflow past 64 bits
        }
        v |= (low << shift);
        if ((b & 0x80U) == 0) {
            if (enc == VarIntEncoding::Mqtt && i > 0 && b == 0) {
                return false; // non-canonical MQTT variable byte integer
            }
            val_out = v;
            consumed_out = i + 1;
            return true;
        }
        shift += 7U;
    }
    return false;
}

void SerializeWorkspace::shrink_if_oversized(size_t max_frame_size, size_t field_count) {
    const size_t byte_limit = std::max<size_t>(max_frame_size * 2, 1024);
    const size_t span_limit = std::max<size_t>(field_count * 2, 32);
    for (auto& slot : nested) {
        if (slot.bytes.capacity() > byte_limit) {
            std::vector<uint8_t>().swap(slot.bytes);
        }
        if (slot.field_spans.capacity() > span_limit) {
            std::vector<std::pair<size_t, size_t>>().swap(slot.field_spans);
        }
    }
    if (chunk_csum_scratch.capacity() > byte_limit) {
        std::vector<uint8_t>().swap(chunk_csum_scratch);
    }
    if (switch_defaults_scratch.capacity() > span_limit) {
        std::vector<FieldValue>().swap(switch_defaults_scratch);
    }
}

bool read_scalar_compiled(const CompiledSpec& plan, std::span<const FieldValue> values, size_t cur_field_idx,
                          int source_field, int source_bit_part, uint64_t& out_val, int64_t& out_bias) noexcept {
    if (source_field < 0) {
        return false;
    }
    const size_t sf = static_cast<size_t>(source_field);
    if (sf >= cur_field_idx || sf >= values.size() || sf >= plan.spec.fields.size()) {
        return false;
    }
    if (source_bit_part >= 0) {
        const size_t bp = static_cast<size_t>(source_bit_part);
        const auto& parts = values[sf].bit_parts;
        const auto& spec_parts = plan.spec.fields[sf].bit_parts;
        if (bp >= parts.size() || bp >= spec_parts.size()) {
            return false;
        }
        out_val = parts[bp];
        out_bias = spec_parts[bp].length_bias;
        return true;
    }
    out_val = values[sf].uint_val;
    out_bias = plan.spec.fields[sf].length_bias;
    return true;
}

std::pair<int, const CompiledSpec*> resolve_compiled_switch(const FieldSpec& f, const CompiledField& cf,
                                                            uint64_t disc_val) noexcept {
    if (!cf.switch_lookup.empty() && disc_val < cf.switch_lookup.size()) {
        const int idx = cf.switch_lookup[static_cast<size_t>(disc_val)];
        if (idx >= 0) {
            return {idx, cf.switch_case_plans[static_cast<size_t>(idx)].get()};
        }
        if (idx == -1) {
            return {-1, cf.switch_default_plan.get()};
        }
        return {-2, nullptr};
    }
    for (size_t c = 0; c < f.switch_cases.size(); ++c) {
        const auto& when = f.switch_cases[c].when;
        if (std::find(when.begin(), when.end(), disc_val) != when.end()) {
            return {static_cast<int>(c), cf.switch_case_plans[c].get()};
        }
    }
    if (cf.switch_default_plan) {
        return {-1, cf.switch_default_plan.get()};
    }
    return {-2, nullptr};
}

bool parse_values_prefix_compiled(const CompiledSpec& plan, std::span<const uint8_t> input,
                                  std::vector<FieldValue>& out, size_t& consumed_out) {
    consumed_out = 0;
    const auto& spec = plan.spec;
    if (out.size() != spec.fields.size()) {
        out.clear();
        out.resize(spec.fields.size());
    }

    size_t pos = 0;
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        const auto& cf = plan.fields[i];
        auto& val = out[i];
        val.uint_val = 0;
        val.preserve_raw_override = false;
        const int prev_switch_case = val.switch_case_idx;
        val.switch_case_idx = -2;

        switch (f.kind) {
        case FieldKind::ConstBytes: {
            if (f.const_bytes.size() > input.size() - pos) {
                return false;
            }
            if (!std::equal(f.const_bytes.begin(), f.const_bytes.end(), input.begin() + static_cast<ptrdiff_t>(pos))) {
                return false;
            }
            reuse_assign_bytes(val.bytes_val, f.const_bytes.data(), f.const_bytes.size());
            pos += f.const_bytes.size();
            break;
        }
        case FieldKind::UInt:
        case FieldKind::CountOf:
        case FieldKind::OffsetOf: {
            if (f.width > input.size() - pos) {
                return false;
            }
            val.uint_val = read_uint(input, pos, f.width, f.endian);
            pos += f.width;
            break;
        }
        case FieldKind::Checksum: {
            if (f.width > input.size() - pos) {
                return false;
            }
            if (f.checksum_kind == ChecksumKind::Sha256) {
                reuse_assign_bytes(val.bytes_val, input.data() + pos, 32);
            } else {
                val.uint_val = read_uint(input, pos, f.width, f.endian);
            }
            pos += f.width;
            break;
        }
        case FieldKind::LengthOf: {
            if (f.varint_encoding != VarIntEncoding::Fixed) {
                uint64_t v = 0;
                size_t used = 0;
                if (!decode_varint(input, pos, f.varint_encoding, v, used)) {
                    return false;
                }
                val.uint_val = v;
                pos += used;
            } else {
                if (f.width > input.size() - pos) {
                    return false;
                }
                val.uint_val = read_uint(input, pos, f.width, f.endian);
                pos += f.width;
            }
            break;
        }
        case FieldKind::VarInt: {
            uint64_t v = 0;
            size_t used = 0;
            if (!decode_varint(input, pos, f.varint_encoding, v, used)) {
                return false;
            }
            val.uint_val = v;
            pos += used;
            break;
        }
        case FieldKind::CString: {
            size_t bound = input.size();
            if (!f.length_field.empty()) {
                size_t len = 0;
                if (!resolve_length_bound(plan, out, i, cf, input.size() - pos, len)) {
                    return false;
                }
                bound = pos + len;
            }
            size_t term_pos = pos;
            while (term_pos < bound && input[term_pos] != f.terminator) {
                ++term_pos;
            }
            if (term_pos >= bound) {
                return false;
            }
            const size_t slen = term_pos - pos;
            if (slen < f.min_len || slen > f.max_len) {
                return false;
            }
            if (!f.length_field.empty() && term_pos + 1 != bound) {
                return false;
            }
            reuse_assign_bytes(val.bytes_val, input.data() + pos, slen);
            pos = term_pos + 1;
            break;
        }
        case FieldKind::BitField: {
            if (f.width > input.size() - pos) {
                return false;
            }
            const uint64_t raw = read_uint(input, pos, f.width, f.endian);
            val.uint_val = raw;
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
        case FieldKind::Align: {
            if (f.alignment == 0) {
                return false;
            }
            const size_t pad = (f.alignment - (pos % f.alignment)) % f.alignment;
            if (pad > input.size() - pos) {
                return false;
            }
            val.uint_val = pad;
            pos += pad;
            break;
        }
        case FieldKind::JsonBlock: {
            size_t len = 0;
            if (!f.length_field.empty()) {
                if (!resolve_length_bound(plan, out, i, cf, input.size() - pos, len)) {
                    return false;
                }
            } else {
                if (cf.trailing_fixed_bytes > input.size() - pos) {
                    return false;
                }
                len = input.size() - pos - cf.trailing_fixed_bytes;
            }
            if (len < f.min_len || len > f.max_len) {
                return false;
            }
            try {
                (void)Json::parse(std::string_view(reinterpret_cast<const char*>(input.data() + pos), len));
            } catch (...) {
                return false;
            }
            reuse_assign_bytes(val.bytes_val, input.data() + pos, len);
            pos += len;
            break;
        }
        case FieldKind::Bytes: {
            size_t len = 0;
            if (!f.length_field.empty()) {
                if (!resolve_length_bound(plan, out, i, cf, input.size() - pos, len)) {
                    return false;
                }
            } else if (f.min_len == f.max_len) {
                if (f.min_len > input.size() - pos) {
                    return false;
                }
                len = f.min_len;
            } else {
                if (cf.trailing_fixed_bytes > input.size() - pos) {
                    return false;
                }
                len = input.size() - pos - cf.trailing_fixed_bytes;
            }
            if (len < f.min_len || len > f.max_len) {
                return false;
            }
            val.raw_transform_passthrough = false;
            if (f.transform == TransformKind::Zlib) {
                std::vector<uint8_t> raw;
                if (zlib_try_unwrap_stored(input.subspan(pos, len), raw)) {
                    val.bytes_val = std::move(raw);
                } else {
                    reuse_assign_bytes(val.bytes_val, input.data() + pos, len);
                    val.raw_transform_passthrough = true;
                }
            } else {
                reuse_assign_bytes(val.bytes_val, input.data() + pos, len);
            }
            pos += len;
            break;
        }
        case FieldKind::TlvList: {
            size_t end = 0;
            if (!f.length_field.empty()) {
                size_t len = 0;
                if (!resolve_length_bound(plan, out, i, cf, input.size() - pos, len)) {
                    return false;
                }
                end = pos + len;
            } else {
                if (cf.trailing_fixed_bytes > input.size() - pos) {
                    return false;
                }
                end = input.size() - cf.trailing_fixed_bytes;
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
            size_t end = 0;
            if (!f.length_field.empty()) {
                size_t len = 0;
                if (!resolve_length_bound(plan, out, i, cf, input.size() - pos, len)) {
                    return false;
                }
                end = pos + len;
            } else {
                if (cf.trailing_fixed_bytes > input.size() - pos) {
                    return false;
                }
                end = input.size() - cf.trailing_fixed_bytes;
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
                if (f.transform == TransformKind::Zlib) {
                    std::vector<uint8_t> raw;
                    if (zlib_try_unwrap_stored(input.subspan(pos, vlen), raw)) {
                        item.value = std::move(raw);
                    } else {
                        reuse_assign_bytes(item.value, input.data() + pos, vlen);
                    }
                } else {
                    reuse_assign_bytes(item.value, input.data() + pos, vlen);
                }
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
            uint64_t disc_val = 0;
            int64_t unused_bias = 0;
            if (!read_scalar_compiled(plan, out, i, cf.switch_source_field, cf.switch_source_bit_part, disc_val,
                                      unused_bias)) {
                return false;
            }
            const auto [case_idx, branch_plan] = resolve_compiled_switch(f, cf, disc_val);
            val.switch_case_idx = case_idx;
            if (prev_switch_case != case_idx) {
                val.switch_values.clear();
            }
            if (!f.length_field.empty()) {
                size_t len = 0;
                if (!resolve_length_bound(plan, out, i, cf, input.size() - pos, len)) {
                    return false;
                }
                const size_t end = pos + len;
                if (!branch_plan) {
                    if (pos != end) {
                        return false;
                    }
                    val.switch_values.clear();
                } else {
                    if (!parse_values_compiled(*branch_plan, input.subspan(pos, end - pos), val.switch_values)) {
                        return false;
                    }
                    pos = end;
                }
            } else if (cf.trailing_fixed_bytes == 0 && branch_plan &&
                       internal::is_prefix_self_delimited_spec(branch_plan->spec)) {
                size_t sub_used = 0;
                if (!parse_values_prefix_compiled(*branch_plan, input.subspan(pos), val.switch_values, sub_used)) {
                    return false;
                }
                pos += sub_used;
            } else {
                if (cf.trailing_fixed_bytes > input.size() - pos) {
                    return false;
                }
                const size_t end = input.size() - cf.trailing_fixed_bytes;
                if (!branch_plan) {
                    if (pos != end) {
                        return false;
                    }
                    val.switch_values.clear();
                } else {
                    if (!parse_values_compiled(*branch_plan, input.subspan(pos, end - pos), val.switch_values)) {
                        return false;
                    }
                    pos = end;
                }
            }
            break;
        }
        case FieldKind::Struct: {
            if (!cf.sub_plan) {
                return false;
            }
            if (!f.length_field.empty()) {
                size_t len = 0;
                if (!resolve_length_bound(plan, out, i, cf, input.size() - pos, len)) {
                    return false;
                }
                if (!parse_values_compiled(*cf.sub_plan, input.subspan(pos, len), val.struct_values)) {
                    return false;
                }
                pos += len;
            } else {
                size_t sub_used = 0;
                if (!parse_values_prefix_compiled(*cf.sub_plan, input.subspan(pos), val.struct_values, sub_used)) {
                    return false;
                }
                pos += sub_used;
            }
            break;
        }
        case FieldKind::Repeat: {
            if (!cf.sub_plan) {
                return false;
            }
            if (!f.count_field.empty()) {
                size_t target_cnt = 0;
                if (!resolve_count_bound(plan, out, i, cf, target_cnt)) {
                    return false;
                }
                if (target_cnt < f.min_items || target_cnt > f.max_items) {
                    return false;
                }
                // Prevent tiny wire inputs from amplifying into massive AST allocations via zero-byte items.
                const size_t max_possible = input.size() + 64;
                if (target_cnt > max_possible) {
                    return false;
                }
                if (val.repeat_values.size() < target_cnt) {
                    val.repeat_values.resize(target_cnt);
                }
                size_t zero_byte_streak = 0;
                for (size_t k = 0; k < target_cnt; ++k) {
                    size_t sub_used = 0;
                    if (!parse_values_prefix_compiled(*cf.sub_plan, input.subspan(pos), val.repeat_values[k],
                                                      sub_used)) {
                        return false;
                    }
                    if (sub_used == 0) {
                        if (++zero_byte_streak > 64) {
                            return false;
                        }
                    } else {
                        zero_byte_streak = 0;
                    }
                    pos += sub_used;
                }
                val.repeat_values.resize(target_cnt);
            } else {
                size_t end = 0;
                if (!f.length_field.empty()) {
                    size_t len = 0;
                    if (!resolve_length_bound(plan, out, i, cf, input.size() - pos, len)) {
                        return false;
                    }
                    end = pos + len;
                } else {
                    if (cf.trailing_fixed_bytes > input.size() - pos) {
                        return false;
                    }
                    end = input.size() - cf.trailing_fixed_bytes;
                }
                size_t parsed_items = 0;
                while (pos < end) {
                    if (parsed_items >= f.max_items) {
                        return false;
                    }
                    if (parsed_items == val.repeat_values.size()) {
                        val.repeat_values.emplace_back();
                    }
                    size_t sub_used = 0;
                    if (!parse_values_prefix_compiled(*cf.sub_plan, input.subspan(pos, end - pos),
                                                      val.repeat_values[parsed_items], sub_used)) {
                        return false;
                    }
                    if (sub_used == 0) {
                        return false; // prevent infinite loop on zero-length item
                    }
                    pos += sub_used;
                    ++parsed_items;
                }
                val.repeat_values.resize(parsed_items);
                if (parsed_items < f.min_items) {
                    return false;
                }
            }
            break;
        }
        }
    }

    consumed_out = pos;
    return true;
}

bool parse_values_compiled(const CompiledSpec& plan, std::span<const uint8_t> input, std::vector<FieldValue>& out) {
    size_t consumed = 0;
    return parse_values_prefix_compiled(plan, input, out, consumed) && consumed == input.size();
}

void serialize_values_compiled(const CompiledSpec& plan, std::span<const FieldValue> values, bool auto_repair,
                               SerializeResult& res, SerializeWorkspace& ws, size_t depth) {
    const auto& spec = plan.spec;
    if (values.size() != spec.fields.size()) {
        throw std::runtime_error("FrameInstance field count mismatch");
    }
    res.bytes.clear();
    res.field_spans.resize(spec.fields.size());

    // Pass 1: emit raw field bytes and record [offset, size) spans.
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        const auto& cf = plan.fields[i];
        const auto& val = values[i];
        const size_t off = res.bytes.size();

        switch (f.kind) {
        case FieldKind::ConstBytes: {
            const auto& b = (auto_repair || val.bytes_val.empty()) ? f.const_bytes : val.bytes_val;
            append_bytes(res.bytes, b.data(), b.size());
            break;
        }
        case FieldKind::UInt:
        case FieldKind::CountOf:
        case FieldKind::OffsetOf: {
            append_uint(res.bytes, val.uint_val, f.width, f.endian);
            break;
        }
        case FieldKind::Checksum: {
            if (f.checksum_kind == ChecksumKind::Sha256) {
                if (val.bytes_val.size() == 32) {
                    append_bytes(res.bytes, val.bytes_val.data(), 32);
                } else {
                    res.bytes.insert(res.bytes.end(), 32, 0);
                }
            } else {
                append_uint(res.bytes, val.uint_val, f.width, f.endian);
            }
            break;
        }
        case FieldKind::LengthOf: {
            if (f.varint_encoding != VarIntEncoding::Fixed) {
                uint8_t tmp[10];
                const size_t n = encode_varint(val.uint_val, f.varint_encoding, tmp);
                append_bytes(res.bytes, tmp, n);
            } else {
                append_uint(res.bytes, val.uint_val, f.width, f.endian);
            }
            break;
        }
        case FieldKind::VarInt: {
            uint8_t tmp[10];
            const size_t n = encode_varint(val.uint_val, f.varint_encoding, tmp);
            append_bytes(res.bytes, tmp, n);
            break;
        }
        case FieldKind::CString: {
            if (auto_repair) {
                for (uint8_t b : val.bytes_val) {
                    if (b != f.terminator) {
                        res.bytes.push_back(b);
                    }
                }
            } else {
                append_bytes(res.bytes, val.bytes_val.data(), val.bytes_val.size());
            }
            res.bytes.push_back(f.terminator);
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
            if (f.transform == TransformKind::Zlib && !val.raw_transform_passthrough) {
                const auto z = zlib_wrap_stored(val.bytes_val);
                append_bytes(res.bytes, z.data(), z.size());
            } else {
                append_bytes(res.bytes, val.bytes_val.data(), val.bytes_val.size());
            }
            break;
        }
        case FieldKind::Align: {
            const size_t pad = (f.alignment - (res.bytes.size() % f.alignment)) % f.alignment;
            if (pad > 0) {
                res.bytes.insert(res.bytes.end(), pad, f.align_fill);
            }
            break;
        }
        case FieldKind::JsonBlock: {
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
                std::vector<uint8_t> zbuf;
                std::span<const uint8_t> wire_val = item.value;
                if (f.transform == TransformKind::Zlib && !looks_like_zlib_header(item.value)) {
                    zbuf = zlib_wrap_stored(item.value);
                    wire_val = zbuf;
                }
                if (len_first) {
                    append_uint(res.bytes, wire_val.size(), f.len_width, f.tlv_endian);
                    tag_off = res.bytes.size();
                    append_uint(res.bytes, item.tag, f.tag_width, f.tlv_endian);
                } else {
                    tag_off = res.bytes.size();
                    append_uint(res.bytes, item.tag, f.tag_width, f.tlv_endian);
                    append_uint(res.bytes, wire_val.size(), f.len_width, f.tlv_endian);
                }
                const size_t val_off = res.bytes.size();
                append_bytes(res.bytes, wire_val.data(), wire_val.size());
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
                        } else if (len_first) {
                            csum = compute_checksum(
                                f.chunk_checksum_kind,
                                std::span<const uint8_t>(res.bytes.data() + tag_off, val_end - tag_off));
                        } else {
                            // Tlvc + TagAndValue: concatenate [tag || value] into reusable scratch (zero alloc).
                            ws.chunk_csum_scratch.clear();
                            append_bytes(ws.chunk_csum_scratch, res.bytes.data() + tag_off, f.tag_width);
                            append_bytes(ws.chunk_csum_scratch, wire_val.data(), wire_val.size());
                            csum = compute_checksum(f.chunk_checksum_kind, ws.chunk_csum_scratch);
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
            if (read_scalar_compiled(plan, values, i, cf.switch_source_field, cf.switch_source_bit_part, disc_val,
                                     unused_bias)) {
                const auto [case_idx, branch_plan] = resolve_compiled_switch(f, cf, disc_val);
                if (branch_plan && !branch_plan->spec.fields.empty()) {
                    SerializeResult local_sub;
                    SerializeResult& sub_res = (depth < ws.nested.size()) ? ws.nested[depth] : local_sub;
                    if (val.switch_case_idx == case_idx &&
                        val.switch_values.size() == branch_plan->spec.fields.size()) {
                        serialize_values_compiled(*branch_plan, val.switch_values, auto_repair, sub_res, ws, depth + 1);
                    } else {
                        ws.switch_defaults_scratch.assign(branch_plan->spec.fields.size(), FieldValue{});
                        serialize_values_compiled(*branch_plan, ws.switch_defaults_scratch, auto_repair, sub_res, ws,
                                                  depth + 1);
                    }
                    append_bytes(res.bytes, sub_res.bytes.data(), sub_res.bytes.size());
                }
            }
            break;
        }
        case FieldKind::Struct: {
            if (cf.sub_plan && !cf.sub_plan->spec.fields.empty()) {
                SerializeResult local_sub;
                SerializeResult& sub_res = (depth < ws.nested.size()) ? ws.nested[depth] : local_sub;
                if (val.struct_values.size() == cf.sub_plan->spec.fields.size()) {
                    serialize_values_compiled(*cf.sub_plan, val.struct_values, auto_repair, sub_res, ws, depth + 1);
                } else {
                    ws.switch_defaults_scratch.assign(cf.sub_plan->spec.fields.size(), FieldValue{});
                    serialize_values_compiled(*cf.sub_plan, ws.switch_defaults_scratch, auto_repair, sub_res, ws,
                                              depth + 1);
                }
                append_bytes(res.bytes, sub_res.bytes.data(), sub_res.bytes.size());
            }
            break;
        }
        case FieldKind::Repeat: {
            if (cf.sub_plan && !cf.sub_plan->spec.fields.empty()) {
                SerializeResult local_sub;
                SerializeResult& sub_res = (depth < ws.nested.size()) ? ws.nested[depth] : local_sub;
                for (const auto& item_vals : val.repeat_values) {
                    if (item_vals.size() == cf.sub_plan->spec.fields.size()) {
                        serialize_values_compiled(*cf.sub_plan, item_vals, auto_repair, sub_res, ws, depth + 1);
                    } else {
                        ws.switch_defaults_scratch.assign(cf.sub_plan->spec.fields.size(), FieldValue{});
                        serialize_values_compiled(*cf.sub_plan, ws.switch_defaults_scratch, auto_repair, sub_res, ws,
                                                  depth + 1);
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

    // Pass 2: repair only pre-indexed CountOf, LengthOf, and BitField length_of/count_of fields.
    if (!plan.pass2_fields.empty()) {
        const int max_passes = plan.has_varint_length_of ? 3 : 1;
        for (int pass = 0; pass < max_passes; ++pass) {
            bool width_changed = false;
            for (size_t idx_rev = plan.pass2_fields.size(); idx_rev > 0; --idx_rev) {
                const size_t i = plan.pass2_fields[idx_rev - 1];
                const auto& f = spec.fields[i];
                const auto& cf = plan.fields[i];
                const auto& val = values[i];
                if (val.preserve_raw_override) {
                    continue;
                }
                if (f.kind == FieldKind::CountOf) {
                    if (pass == 0 && cf.count_target_field >= 0) {
                        const size_t tidx = static_cast<size_t>(cf.count_target_field);
                        if (tidx < values.size() && tidx < spec.fields.size()) {
                            const uint64_t cnt = count_field_items(values[tidx], spec.fields[tidx].kind);
                            const uint64_t encoded = encode_scaled_bias(cnt, f.scale_mul, f.scale_div, f.length_bias);
                            write_uint(res.bytes, res.field_spans[i].first, encoded & width_mask(f.width), f.width,
                                       f.endian);
                        }
                    }
                } else if (f.kind == FieldKind::OffsetOf) {
                    if (cf.offset_target_idx >= 0 &&
                        static_cast<size_t>(cf.offset_target_idx) < res.field_spans.size()) {
                        const uint64_t t_off =
                            static_cast<uint64_t>(res.field_spans[static_cast<size_t>(cf.offset_target_idx)].first);
                        uint64_t base_off = 0;
                        if (cf.offset_base_idx >= 0 &&
                            static_cast<size_t>(cf.offset_base_idx) < res.field_spans.size()) {
                            base_off =
                                static_cast<uint64_t>(res.field_spans[static_cast<size_t>(cf.offset_base_idx)].first);
                        }
                        uint64_t mag = 0;
                        bool neg = false;
                        if (t_off >= base_off) {
                            mag = t_off - base_off;
                        } else {
                            mag = base_off - t_off;
                            neg = true;
                        }
                        uint64_t result = 0;
                        if (f.length_bias >= 0) {
                            const uint64_t b = static_cast<uint64_t>(f.length_bias);
                            if (neg) {
                                result = (b > mag) ? (b - mag) : 0ULL;
                            } else {
                                result = (mag > UINT64_MAX - b) ? UINT64_MAX : (mag + b);
                            }
                        } else {
                            const uint64_t b = (f.length_bias == INT64_MIN) ? (static_cast<uint64_t>(INT64_MAX) + 1ULL)
                                                                            : static_cast<uint64_t>(-f.length_bias);
                            if (neg) {
                                result = 0ULL;
                            } else {
                                result = (mag > b) ? (mag - b) : 0ULL;
                            }
                        }
                        write_uint(res.bytes, res.field_spans[i].first, result & width_mask(f.width), f.width,
                                   f.endian);
                    }
                } else if (f.kind == FieldKind::LengthOf) {
                    uint64_t total_len = 0;
                    if (f.targets.empty()) {
                        const size_t after = res.field_spans[i].first + res.field_spans[i].second;
                        total_len = static_cast<uint64_t>(res.bytes.size() - after);
                    } else {
                        for (size_t tidx : cf.length_targets) {
                            const uint64_t s = static_cast<uint64_t>(res.field_spans[tidx].second);
                            total_len = (total_len > UINT64_MAX - s) ? UINT64_MAX : (total_len + s);
                        }
                    }
                    const uint64_t computed_u = encode_scaled_bias(total_len, f.scale_mul, f.scale_div, f.length_bias);
                    if (f.varint_encoding != VarIntEncoding::Fixed) {
                        uint8_t encoded[10];
                        const size_t new_w = encode_varint(computed_u, f.varint_encoding, encoded);
                        const auto [off, old_w] = res.field_spans[i];
                        if (new_w == old_w) {
                            std::memcpy(res.bytes.data() + off, encoded, new_w);
                        } else {
                            res.bytes.erase(res.bytes.begin() + static_cast<ptrdiff_t>(off),
                                            res.bytes.begin() + static_cast<ptrdiff_t>(off + old_w));
                            res.bytes.insert(res.bytes.begin() + static_cast<ptrdiff_t>(off), encoded, encoded + new_w);
                            const ptrdiff_t delta = static_cast<ptrdiff_t>(new_w) - static_cast<ptrdiff_t>(old_w);
                            res.field_spans[i].second = new_w;
                            for (size_t j = i + 1; j < res.field_spans.size(); ++j) {
                                res.field_spans[j].first =
                                    static_cast<size_t>(static_cast<ptrdiff_t>(res.field_spans[j].first) + delta);
                            }
                            width_changed = true;
                        }
                    } else {
                        write_uint(res.bytes, res.field_spans[i].first, computed_u & width_mask(f.width), f.width,
                                   f.endian);
                    }
                } else {
                    std::array<uint64_t, 64> parts_buf{};
                    const size_t np = std::min<size_t>(f.bit_parts.size(), parts_buf.size());
                    for (size_t p = 0; p < np; ++p) {
                        const auto& bp = f.bit_parts[p];
                        if (bp.has_const) {
                            parts_buf[p] = bp.const_val;
                        } else if (cf.bit_part_length_targets[p] >= 0) {
                            const size_t tidx = static_cast<size_t>(cf.bit_part_length_targets[p]);
                            const uint64_t computed = encode_scaled_bias(
                                static_cast<uint64_t>(res.field_spans[tidx].second), 1, 1, bp.length_bias);
                            parts_buf[p] = computed & bit_mask(bp.bits);
                        } else if (cf.bit_part_count_targets[p] >= 0) {
                            const size_t tidx = static_cast<size_t>(cf.bit_part_count_targets[p]);
                            const uint64_t computed = encode_scaled_bias(
                                count_field_items(values[tidx], spec.fields[tidx].kind), 1, 1, bp.length_bias);
                            parts_buf[p] = computed & bit_mask(bp.bits);
                        } else {
                            parts_buf[p] = (p < val.bit_parts.size()) ? val.bit_parts[p] : 0;
                        }
                    }
                    write_uint(res.bytes, res.field_spans[i].first,
                               pack_bit_parts(f, std::span<const uint64_t>(parts_buf.data(), np)), f.width, f.endian);
                }
            }
            if (!width_changed) {
                break;
            }
        }
    }

    // Pass 3: repair only pre-indexed Checksum fields.
    for (size_t i : plan.pass3_checksum_fields) {
        const auto& f = spec.fields[i];
        const auto& cf = plan.fields[i];
        const auto& val = values[i];
        if (val.preserve_raw_override || cf.checksum_start_idx < 0 || cf.checksum_end_idx < 0) {
            continue;
        }
        const size_t start_idx = static_cast<size_t>(cf.checksum_start_idx);
        const size_t end_idx = static_cast<size_t>(cf.checksum_end_idx);
        if (start_idx <= end_idx && end_idx < res.field_spans.size()) {
            if (start_idx <= i && i <= end_idx) {
                if (f.checksum_kind == ChecksumKind::Sha256) {
                    const size_t coff = res.field_spans[i].first;
                    if (coff + 32 <= res.bytes.size()) {
                        std::memset(res.bytes.data() + coff, 0, 32);
                    }
                } else {
                    write_uint(res.bytes, res.field_spans[i].first, 0, f.width, f.endian);
                }
            }
            const size_t byte_begin = res.field_spans[start_idx].first;
            const size_t byte_end = res.field_spans[end_idx].first + res.field_spans[end_idx].second;
            if (byte_begin <= byte_end && byte_end <= res.bytes.size()) {
                const auto span = std::span<const uint8_t>(res.bytes.data() + byte_begin, byte_end - byte_begin);
                if (f.checksum_kind == ChecksumKind::Sha256) {
                    const auto digest = sha256_bytes(span);
                    const size_t coff = res.field_spans[i].first;
                    if (coff + 32 <= res.bytes.size()) {
                        std::memcpy(res.bytes.data() + coff, digest.data(), 32);
                    }
                } else {
                    const uint64_t csum = compute_checksum(f.checksum_kind, span);
                    write_uint(res.bytes, res.field_spans[i].first, csum, f.width, f.endian);
                }
            }
        }
    }
}

namespace {

bool read_tape_scalar(const SpanTapeWorkspace& tape, size_t depth, const CompiledSpec& plan, size_t cur_idx,
                      int source_field, int source_bit_part, uint64_t& out_val, int64_t& out_bias) noexcept {
    if (source_field < 0 || depth >= tape.scalars.size()) {
        return false;
    }
    const size_t sf = static_cast<size_t>(source_field);
    if (sf >= cur_idx || sf >= tape.scalar_valid[depth].size() || !tape.scalar_valid[depth][sf]) {
        return false;
    }
    if (source_bit_part >= 0) {
        const size_t bp = static_cast<size_t>(source_bit_part);
        if (bp >= tape.bit_count[depth][sf] || bp >= plan.spec.fields[sf].bit_parts.size()) {
            return false;
        }
        out_val = tape.bit_scalars[depth][sf][bp];
        out_bias = plan.spec.fields[sf].bit_parts[bp].length_bias;
        return true;
    }
    out_val = tape.scalars[depth][sf];
    out_bias = plan.spec.fields[sf].length_bias;
    return true;
}

bool resolve_tape_bound(const SpanTapeWorkspace& tape, size_t depth, const CompiledSpec& plan, size_t cur_idx,
                        int src_field, int src_bit_part, size_t max_val, size_t& out_val) noexcept {
    uint64_t raw_u = 0;
    int64_t bias = 0;
    if (!read_tape_scalar(tape, depth, plan, cur_idx, src_field, src_bit_part, raw_u, bias)) {
        return false;
    }
    uint32_t mul = 1;
    uint32_t div = 1;
    if (src_field >= 0 && src_bit_part < 0) {
        const auto& sf = plan.spec.fields[static_cast<size_t>(src_field)];
        mul = sf.scale_mul;
        div = sf.scale_div;
    }
    uint64_t computed = 0;
    if (!decode_scaled_bias(raw_u, mul, div, bias, computed)) {
        return false;
    }
    if (computed > static_cast<uint64_t>(max_val)) {
        return false;
    }
    out_val = static_cast<size_t>(computed);
    return true;
}

bool scan_plan_into_tape(const CompiledSpec& plan, std::span<const uint8_t> input, size_t base_off, size_t depth,
                         uint16_t top_field_idx, bool exact_end, bool allow_inplace, SpanTapeWorkspace& tape,
                         size_t& consumed_out) {
    consumed_out = 0;
    if (depth >= tape.scalars.size()) {
        return false;
    }
    const bool cur_inplace = allow_inplace && (depth == 0 || plan.pass3_checksum_fields.empty());
    const auto& spec = plan.spec;
    const size_t nf = spec.fields.size();
    auto& sc = tape.scalars[depth];
    auto& sv = tape.scalar_valid[depth];
    auto& bs = tape.bit_scalars[depth];
    auto& bc = tape.bit_count[depth];
    if (sc.size() < nf) {
        sc.resize(nf);
        sv.resize(nf);
        bs.resize(nf);
        bc.resize(nf);
    }
    if (depth == 0) {
        tape.top_spans.assign(nf, {0U, 0U});
    }

    size_t pos = 0;
    for (size_t i = 0; i < nf; ++i) {
        const auto& f = spec.fields[i];
        const auto& cf = plan.fields[i];
        const size_t field_start = pos;
        const uint16_t eff_top = (depth == 0) ? static_cast<uint16_t>(i) : top_field_idx;
        sv[i] = 0;

        switch (f.kind) {
        case FieldKind::ConstBytes: {
            if (f.const_bytes.size() > input.size() - pos) {
                return false;
            }
            if (!std::equal(f.const_bytes.begin(), f.const_bytes.end(), input.begin() + static_cast<ptrdiff_t>(pos))) {
                return false;
            }
            pos += f.const_bytes.size();
            break;
        }
        case FieldKind::UInt:
        case FieldKind::CountOf:
        case FieldKind::OffsetOf: {
            if (f.width > input.size() - pos) {
                return false;
            }
            sc[i] = read_uint(input, pos, f.width, f.endian);
            sv[i] = 1;
            if (cur_inplace && cf.is_inplace_safe && tape.entries.size() < 65000U) {
                const uint16_t eidx = static_cast<uint16_t>(tape.entries.size());
                tape.entries.push_back({static_cast<uint32_t>(base_off + pos), static_cast<uint32_t>(f.width),
                                        cf.global_field_id, static_cast<uint16_t>(i), eff_top, 0xFFFFU, &plan,
                                        kSpanInPlaceSafe});
                tape.safe_indices.push_back(eidx);
            }
            pos += f.width;
            break;
        }
        case FieldKind::Checksum: {
            if (f.width > input.size() - pos) {
                return false;
            }
            if (f.checksum_kind != ChecksumKind::Sha256) {
                sc[i] = read_uint(input, pos, f.width, f.endian);
                sv[i] = 1;
            }
            pos += f.width;
            break;
        }
        case FieldKind::LengthOf: {
            if (f.varint_encoding != VarIntEncoding::Fixed) {
                uint64_t v = 0;
                size_t used = 0;
                if (!decode_varint(input, pos, f.varint_encoding, v, used)) {
                    return false;
                }
                sc[i] = v;
                sv[i] = 1;
                pos += used;
            } else {
                if (f.width > input.size() - pos) {
                    return false;
                }
                sc[i] = read_uint(input, pos, f.width, f.endian);
                sv[i] = 1;
                pos += f.width;
            }
            break;
        }
        case FieldKind::VarInt: {
            uint64_t v = 0;
            size_t used = 0;
            if (!decode_varint(input, pos, f.varint_encoding, v, used)) {
                return false;
            }
            sc[i] = v;
            sv[i] = 1;
            pos += used;
            break;
        }
        case FieldKind::Align: {
            if (f.alignment == 0) {
                return false;
            }
            const size_t pad = (f.alignment - (pos % f.alignment)) % f.alignment;
            if (pad > input.size() - pos) {
                return false;
            }
            pos += pad;
            break;
        }
        case FieldKind::JsonBlock: {
            return false; // JsonBlock uses syntax-preserving AST mutation in structural arm
        }
        case FieldKind::BitField: {
            if (f.width > input.size() - pos || f.bit_parts.size() > 64) {
                return false;
            }
            const uint64_t raw = read_uint(input, pos, f.width, f.endian);
            sc[i] = raw;
            sv[i] = 1;
            bc[i] = static_cast<uint8_t>(f.bit_parts.size());
            size_t shift = f.width * 8;
            for (size_t p = 0; p < f.bit_parts.size(); ++p) {
                const auto& part = f.bit_parts[p];
                shift -= part.bits;
                const uint64_t pv = (raw >> shift) & bit_mask(part.bits);
                if (part.has_const && pv != part.const_val) {
                    return false;
                }
                bs[i][p] = pv;
            }
            if (cur_inplace && cf.is_inplace_safe && tape.entries.size() < 65000U) {
                const uint16_t eidx = static_cast<uint16_t>(tape.entries.size());
                tape.entries.push_back({static_cast<uint32_t>(base_off + pos), static_cast<uint32_t>(f.width),
                                        cf.global_field_id, static_cast<uint16_t>(i), eff_top, 0xFFFFU, &plan,
                                        kSpanInPlaceSafe});
                tape.safe_indices.push_back(eidx);
            }
            pos += f.width;
            break;
        }
        case FieldKind::CString: {
            size_t bound = input.size();
            if (!f.length_field.empty()) {
                size_t len = 0;
                if (!resolve_tape_bound(tape, depth, plan, i, cf.length_source_field, cf.length_source_bit_part,
                                        input.size() - pos, len)) {
                    return false;
                }
                bound = pos + len;
            }
            size_t term_pos = pos;
            while (term_pos < bound && input[term_pos] != f.terminator) {
                ++term_pos;
            }
            if (term_pos >= bound) {
                return false;
            }
            const size_t slen = term_pos - pos;
            if (slen < f.min_len || slen > f.max_len) {
                return false;
            }
            if (!f.length_field.empty() && term_pos + 1 != bound) {
                return false;
            }
            if (cur_inplace && slen > 0 && cf.is_inplace_safe && tape.entries.size() < 65000U) {
                const uint16_t eidx = static_cast<uint16_t>(tape.entries.size());
                tape.entries.push_back({static_cast<uint32_t>(base_off + pos), static_cast<uint32_t>(slen),
                                        cf.global_field_id, static_cast<uint16_t>(i), eff_top, 0xFFFFU, &plan,
                                        kSpanInPlaceSafe});
                tape.safe_indices.push_back(eidx);
            }
            pos = term_pos + 1;
            break;
        }
        case FieldKind::Bytes: {
            size_t len = 0;
            if (!f.length_field.empty()) {
                if (!resolve_tape_bound(tape, depth, plan, i, cf.length_source_field, cf.length_source_bit_part,
                                        input.size() - pos, len)) {
                    return false;
                }
            } else if (f.min_len == f.max_len) {
                if (f.min_len > input.size() - pos) {
                    return false;
                }
                len = f.min_len;
            } else {
                if (cf.trailing_fixed_bytes > input.size() - pos) {
                    return false;
                }
                len = input.size() - pos - cf.trailing_fixed_bytes;
            }
            if (len < f.min_len || len > f.max_len) {
                return false;
            }
            if (cur_inplace && len > 0 && cf.is_inplace_safe && f.transform == TransformKind::None &&
                tape.entries.size() < 65000U) {
                const uint16_t eidx = static_cast<uint16_t>(tape.entries.size());
                tape.entries.push_back({static_cast<uint32_t>(base_off + pos), static_cast<uint32_t>(len),
                                        cf.global_field_id, static_cast<uint16_t>(i), eff_top, 0xFFFFU, &plan,
                                        kSpanInPlaceSafe});
                tape.safe_indices.push_back(eidx);
            }
            pos += len;
            break;
        }
        case FieldKind::TlvList: {
            size_t end = 0;
            if (!f.length_field.empty()) {
                size_t len = 0;
                if (!resolve_tape_bound(tape, depth, plan, i, cf.length_source_field, cf.length_source_bit_part,
                                        input.size() - pos, len)) {
                    return false;
                }
                end = pos + len;
            } else {
                if (cf.trailing_fixed_bytes > input.size() - pos) {
                    return false;
                }
                end = input.size() - cf.trailing_fixed_bytes;
            }
            size_t items = 0;
            while (pos < end) {
                if (end - pos < f.tag_width + f.len_width) {
                    return false;
                }
                pos += f.tag_width;
                const uint64_t vlen_u = read_uint(input, pos, f.len_width, f.tlv_endian);
                pos += f.len_width;
                if (vlen_u > static_cast<uint64_t>(end - pos)) {
                    return false;
                }
                const size_t vlen = static_cast<size_t>(vlen_u);
                if (cur_inplace && f.transform == TransformKind::None && vlen > 0 && tape.entries.size() < 65000U) {
                    const uint16_t eidx = static_cast<uint16_t>(tape.entries.size());
                    tape.entries.push_back({static_cast<uint32_t>(base_off + pos), static_cast<uint32_t>(vlen),
                                            cf.global_field_id, static_cast<uint16_t>(i), eff_top, 0xFFFFU, &plan,
                                            static_cast<uint8_t>(kSpanInPlaceSafe | kSpanIsChunkVal)});
                    tape.safe_indices.push_back(eidx);
                }
                pos += vlen;
                if (++items > f.max_items) {
                    return false;
                }
            }
            if (items < f.min_items) {
                return false;
            }
            break;
        }
        case FieldKind::ChunkList: {
            size_t end = 0;
            if (!f.length_field.empty()) {
                size_t len = 0;
                if (!resolve_tape_bound(tape, depth, plan, i, cf.length_source_field, cf.length_source_bit_part,
                                        input.size() - pos, len)) {
                    return false;
                }
                end = pos + len;
            } else {
                if (cf.trailing_fixed_bytes > input.size() - pos) {
                    return false;
                }
                end = input.size() - cf.trailing_fixed_bytes;
            }
            const size_t csum_w = f.chunk_has_checksum ? checksum_width(f.chunk_checksum_kind) : 0;
            const bool len_first = (f.chunk_layout == ChunkLayout::Ltv || f.chunk_layout == ChunkLayout::Ltvc);
            size_t items = 0;
            while (pos < end) {
                if (end - pos < f.tag_width + f.len_width + csum_w) {
                    return false;
                }
                const size_t c_start = pos;
                size_t tag_off = 0;
                uint64_t vlen_u = 0;
                if (len_first) {
                    vlen_u = read_uint(input, pos, f.len_width, f.tlv_endian);
                    pos += f.len_width;
                    tag_off = pos;
                    pos += f.tag_width;
                } else {
                    tag_off = pos;
                    pos += f.tag_width;
                    vlen_u = read_uint(input, pos, f.len_width, f.tlv_endian);
                    pos += f.len_width;
                }
                if (vlen_u > static_cast<uint64_t>(end - pos) || static_cast<size_t>(vlen_u) > (end - pos) - csum_w) {
                    return false;
                }
                const size_t vlen = static_cast<size_t>(vlen_u);
                const size_t val_off = pos;
                const size_t val_end = pos + vlen;
                const size_t csum_off = val_end;
                if (cur_inplace && f.transform == TransformKind::None && vlen > 0 && tape.entries.size() < 65000U) {
                    uint16_t cc_idx = 0xFFFFU;
                    uint8_t flags = static_cast<uint8_t>(kSpanInPlaceSafe | kSpanIsChunkVal);
                    if (f.chunk_has_checksum && tape.chunk_csums.size() < 65000U) {
                        cc_idx = static_cast<uint16_t>(tape.chunk_csums.size());
                        tape.chunk_csums.push_back(
                            {static_cast<uint32_t>(base_off + c_start), static_cast<uint32_t>(base_off + tag_off),
                             static_cast<uint32_t>(base_off + val_off), static_cast<uint32_t>(base_off + val_end),
                             static_cast<uint32_t>(base_off + csum_off), static_cast<uint8_t>(f.tag_width),
                             static_cast<uint8_t>(csum_w), f.chunk_checksum_kind, f.tlv_endian, f.chunk_layout,
                             f.chunk_checksum_scope});
                        flags |= kSpanHasChunkCsum;
                    }
                    const uint16_t eidx = static_cast<uint16_t>(tape.entries.size());
                    tape.entries.push_back({static_cast<uint32_t>(base_off + val_off), static_cast<uint32_t>(vlen),
                                            cf.global_field_id, static_cast<uint16_t>(i), eff_top, cc_idx, &plan,
                                            flags});
                    tape.safe_indices.push_back(eidx);
                }
                pos = val_end + csum_w;
                if (++items > f.max_items) {
                    return false;
                }
            }
            if (items < f.min_items) {
                return false;
            }
            break;
        }
        case FieldKind::Switch: {
            uint64_t disc_val = 0;
            int64_t unused_bias = 0;
            if (!read_tape_scalar(tape, depth, plan, i, cf.switch_source_field, cf.switch_source_bit_part, disc_val,
                                  unused_bias)) {
                return false;
            }
            const auto [case_idx, branch_plan] = resolve_compiled_switch(f, cf, disc_val);
            (void)case_idx;
            if (!f.length_field.empty()) {
                size_t len = 0;
                if (!resolve_tape_bound(tape, depth, plan, i, cf.length_source_field, cf.length_source_bit_part,
                                        input.size() - pos, len)) {
                    return false;
                }
                const size_t end = pos + len;
                if (!branch_plan) {
                    if (pos != end) {
                        return false;
                    }
                } else {
                    size_t sub_used = 0;
                    if (!scan_plan_into_tape(*branch_plan, input.subspan(pos, end - pos), base_off + pos, depth + 1,
                                             eff_top, true, cur_inplace, tape, sub_used)) {
                        return false;
                    }
                    pos = end;
                }
            } else if (cf.trailing_fixed_bytes == 0 && branch_plan &&
                       internal::is_prefix_self_delimited_spec(branch_plan->spec)) {
                size_t sub_used = 0;
                if (!scan_plan_into_tape(*branch_plan, input.subspan(pos), base_off + pos, depth + 1, eff_top, false,
                                         cur_inplace, tape, sub_used)) {
                    return false;
                }
                pos += sub_used;
            } else {
                if (cf.trailing_fixed_bytes > input.size() - pos) {
                    return false;
                }
                const size_t end = input.size() - cf.trailing_fixed_bytes;
                if (!branch_plan) {
                    if (pos != end) {
                        return false;
                    }
                } else {
                    size_t sub_used = 0;
                    if (!scan_plan_into_tape(*branch_plan, input.subspan(pos, end - pos), base_off + pos, depth + 1,
                                             eff_top, true, cur_inplace, tape, sub_used)) {
                        return false;
                    }
                    pos = end;
                }
            }
            break;
        }
        case FieldKind::Struct: {
            if (!cf.sub_plan) {
                return false;
            }
            if (!f.length_field.empty()) {
                size_t len = 0;
                if (!resolve_tape_bound(tape, depth, plan, i, cf.length_source_field, cf.length_source_bit_part,
                                        input.size() - pos, len)) {
                    return false;
                }
                size_t sub_used = 0;
                if (!scan_plan_into_tape(*cf.sub_plan, input.subspan(pos, len), base_off + pos, depth + 1, eff_top,
                                         true, cur_inplace, tape, sub_used)) {
                    return false;
                }
                pos += len;
            } else {
                size_t sub_used = 0;
                if (!scan_plan_into_tape(*cf.sub_plan, input.subspan(pos), base_off + pos, depth + 1, eff_top, false,
                                         cur_inplace, tape, sub_used)) {
                    return false;
                }
                pos += sub_used;
            }
            break;
        }
        case FieldKind::Repeat: {
            if (!cf.sub_plan) {
                return false;
            }
            if (!f.count_field.empty()) {
                size_t target_cnt = 0;
                if (!resolve_tape_bound(tape, depth, plan, i, cf.count_source_field, cf.count_source_bit_part, SIZE_MAX,
                                        target_cnt)) {
                    return false;
                }
                if (target_cnt < f.min_items || target_cnt > f.max_items || target_cnt > input.size() + 64) {
                    return false;
                }
                size_t zero_byte_streak = 0;
                for (size_t k = 0; k < target_cnt; ++k) {
                    size_t sub_used = 0;
                    if (!scan_plan_into_tape(*cf.sub_plan, input.subspan(pos), base_off + pos, depth + 1, eff_top,
                                             false, cur_inplace, tape, sub_used)) {
                        return false;
                    }
                    if (sub_used == 0) {
                        if (++zero_byte_streak > 64) {
                            return false;
                        }
                    } else {
                        zero_byte_streak = 0;
                    }
                    pos += sub_used;
                }
            } else {
                size_t end = 0;
                if (!f.length_field.empty()) {
                    size_t len = 0;
                    if (!resolve_tape_bound(tape, depth, plan, i, cf.length_source_field, cf.length_source_bit_part,
                                            input.size() - pos, len)) {
                        return false;
                    }
                    end = pos + len;
                } else {
                    if (cf.trailing_fixed_bytes > input.size() - pos) {
                        return false;
                    }
                    end = input.size() - cf.trailing_fixed_bytes;
                }
                size_t items = 0;
                while (pos < end) {
                    if (items >= f.max_items) {
                        return false;
                    }
                    size_t sub_used = 0;
                    if (!scan_plan_into_tape(*cf.sub_plan, input.subspan(pos, end - pos), base_off + pos, depth + 1,
                                             eff_top, false, cur_inplace, tape, sub_used) ||
                        sub_used == 0) {
                        return false;
                    }
                    pos += sub_used;
                    ++items;
                }
                if (items < f.min_items) {
                    return false;
                }
            }
            break;
        }
        }

        if (depth == 0) {
            tape.top_spans[i] = {static_cast<uint32_t>(base_off + field_start),
                                 static_cast<uint32_t>(pos - field_start)};
        }
    }

    if (exact_end && pos != input.size()) {
        return false;
    }
    consumed_out = pos;
    return true;
}

} // namespace

bool scan_span_tape_compiled(const CompiledSpec& root, std::span<const uint8_t> input, SpanTapeWorkspace& tape) {
    tape.clear_fast();
    size_t consumed = 0;
    return scan_plan_into_tape(root, input, 0, 0, 0, true, true, tape, consumed) && consumed == input.size();
}

} // namespace internal

bool parse_frame(const FrameSpec& spec, std::span<const uint8_t> input, FrameInstance& out) {
    if (spec.mode == FrameMode::Session) {
        throw std::runtime_error("parse_frame() does not support experimental mode 'session'; use StructureMutator");
    }
    auto plan = internal::CompiledSpec::compile(spec);
    std::vector<FieldValue> parsed;
    if (!internal::parse_values_compiled(*plan, input, parsed)) {
        return false;
    }
    out.values = std::move(parsed);
    return true;
}

SerializeResult serialize_frame(const FrameSpec& spec, const FrameInstance& inst, bool auto_repair) {
    if (spec.mode == FrameMode::Session) {
        throw std::runtime_error(
            "serialize_frame() does not support experimental mode 'session'; use StructureMutator");
    }
    auto plan = internal::CompiledSpec::compile(spec);
    SerializeResult res;
    internal::SerializeWorkspace ws;
    internal::serialize_values_compiled(*plan, inst.values, auto_repair, res, ws);
    return res;
}

} // namespace mutforge
