#include "frame_internal.hpp"
#include "frame_v3.hpp"

#include <algorithm>
#include <cstdio>
#include <sstream>

namespace mutforge {

namespace {

using internal::CompiledSpec;

std::string bytes_to_hex(std::span<const uint8_t> data, size_t max_bytes = 32) {
    std::string out;
    const size_t shown = std::min(data.size(), max_bytes);
    out.reserve(shown * 2 + 16);
    for (size_t i = 0; i < shown; ++i) {
        char buf[3];
        std::snprintf(buf, sizeof(buf), "%02x", data[i]);
        out += buf;
    }
    if (data.size() > max_bytes) {
        out += "...(+" + std::to_string(data.size() - max_bytes) + "B)";
    }
    return out;
}

std::string_view field_kind_name(FieldKind k) noexcept {
    switch (k) {
    case FieldKind::ConstBytes:
        return "const_bytes";
    case FieldKind::UInt:
        return "uint";
    case FieldKind::Bytes:
        return "bytes";
    case FieldKind::LengthOf:
        return "length_of";
    case FieldKind::Checksum:
        return "checksum";
    case FieldKind::TlvList:
        return "tlv_list";
    case FieldKind::BitField:
        return "bitfield";
    case FieldKind::ChunkList:
        return "chunk_list";
    case FieldKind::Switch:
        return "switch";
    case FieldKind::CString:
        return "cstring";
    case FieldKind::VarInt:
        return "varint";
    case FieldKind::CountOf:
        return "count_of";
    case FieldKind::Repeat:
        return "repeat";
    case FieldKind::Struct:
        return "struct";
    case FieldKind::Align:
        return "align";
    case FieldKind::OffsetOf:
        return "offset_of";
    case FieldKind::JsonBlock:
        return "json_block";
    }
    return "unknown";
}

bool check_values_constraints(const CompiledSpec& plan, std::span<const FieldValue> values, std::string& reason) {
    const auto& spec = plan.spec;
    if (values.size() != spec.fields.size()) {
        reason = "internal field value count mismatch";
        return false;
    }
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        const auto& cf = plan.fields[i];
        const auto& val = values[i];
        switch (f.kind) {
        case FieldKind::ConstBytes:
            if (val.bytes_val != f.const_bytes) {
                reason = "field '" + f.name + "' does not match const_bytes";
                return false;
            }
            break;
        case FieldKind::UInt:
        case FieldKind::VarInt:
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
            if (f.charset != StringCharset::Any) {
                for (uint8_t b : val.bytes_val) {
                    const bool ok = (f.charset == StringCharset::Printable && b >= 0x20U && b <= 0x7EU) ||
                                    (f.charset == StringCharset::Ascii && b >= 0x01U && b <= 0x7FU) ||
                                    (f.charset == StringCharset::Alnum &&
                                     ((b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z'))) ||
                                    (f.charset == StringCharset::Hex &&
                                     ((b >= '0' && b <= '9') || (b >= 'A' && b <= 'F') || (b >= 'a' && b <= 'f')));
                    if (!ok) {
                        reason = "bytes field '" + f.name + "' contains byte outside configured charset";
                        return false;
                    }
                }
            }
            break;
        case FieldKind::CString:
            if (val.bytes_val.size() < f.min_len || val.bytes_val.size() > f.max_len) {
                reason = "cstring field '" + f.name + "' length " + std::to_string(val.bytes_val.size()) +
                         " outside [" + std::to_string(f.min_len) + ", " + std::to_string(f.max_len) + "]";
                return false;
            }
            for (uint8_t b : val.bytes_val) {
                if (b == f.terminator) {
                    reason = "cstring field '" + f.name + "' contains embedded terminator byte";
                    return false;
                }
                const bool ok = (f.charset == StringCharset::Any) ||
                                (f.charset == StringCharset::Printable && b >= 0x20U && b <= 0x7EU) ||
                                (f.charset == StringCharset::Ascii && b >= 0x01U && b <= 0x7FU) ||
                                (f.charset == StringCharset::Alnum &&
                                 ((b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z'))) ||
                                (f.charset == StringCharset::Hex &&
                                 ((b >= '0' && b <= '9') || (b >= 'A' && b <= 'F') || (b >= 'a' && b <= 'f')));
                if (!ok) {
                    reason = "cstring field '" + f.name + "' contains byte outside configured charset";
                    return false;
                }
            }
            break;
        case FieldKind::LengthOf:
        case FieldKind::CountOf:
        case FieldKind::Checksum:
        case FieldKind::Align:
        case FieldKind::OffsetOf:
            break;
        case FieldKind::JsonBlock: {
            if (val.bytes_val.size() < f.min_len || val.bytes_val.size() > f.max_len) {
                reason = "json_block '" + f.name + "' length " + std::to_string(val.bytes_val.size()) + " outside [" +
                         std::to_string(f.min_len) + ", " + std::to_string(f.max_len) + "]";
                return false;
            }
            try {
                (void)Json::parse(
                    std::string_view(reinterpret_cast<const char*>(val.bytes_val.data()), val.bytes_val.size()));
            } catch (const std::exception& e) {
                reason = "json_block '" + f.name + "' invalid JSON: " + e.what();
                return false;
            }
            break;
        }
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
            if (!internal::read_scalar_compiled(plan, values, i, cf.switch_source_field, cf.switch_source_bit_part,
                                                disc_val, unused_bias)) {
                reason = "switch '" + f.name + "' cannot read discriminator '" + f.switch_discriminator + "'";
                return false;
            }
            const auto [case_idx, branch_plan] = internal::resolve_compiled_switch(f, cf, disc_val);
            if (branch_plan) {
                if (val.switch_case_idx != case_idx || val.switch_values.size() != branch_plan->spec.fields.size()) {
                    reason = "switch '" + f.name + "' branch state mismatch";
                    return false;
                }
                if (!check_values_constraints(*branch_plan, val.switch_values, reason)) {
                    return false;
                }
            }
            break;
        }
        case FieldKind::Struct: {
            if (!cf.sub_plan || val.struct_values.size() != cf.sub_plan->spec.fields.size()) {
                reason = "struct '" + f.name + "' field state mismatch";
                return false;
            }
            if (!check_values_constraints(*cf.sub_plan, val.struct_values, reason)) {
                return false;
            }
            break;
        }
        case FieldKind::Repeat: {
            if (!cf.sub_plan) {
                reason = "repeat '" + f.name + "' missing compiled item plan";
                return false;
            }
            if (val.repeat_values.size() < f.min_items || val.repeat_values.size() > f.max_items) {
                reason = "repeat field '" + f.name + "' item count " + std::to_string(val.repeat_values.size()) +
                         " outside [" + std::to_string(f.min_items) + ", " + std::to_string(f.max_items) + "]";
                return false;
            }
            for (size_t idx = 0; idx < val.repeat_values.size(); ++idx) {
                std::string item_reason;
                if (!check_values_constraints(*cf.sub_plan, val.repeat_values[idx], item_reason)) {
                    reason = "repeat '" + f.name + "[" + std::to_string(idx) + "]': " + item_reason;
                    return false;
                }
            }
            break;
        }
        }
    }
    return true;
}

std::vector<InspectedField> build_inspected_fields(const CompiledSpec& plan, std::span<const FieldValue> values,
                                                   std::span<const uint8_t> raw_slice, const SerializeResult& wire_ser,
                                                   const SerializeResult& repaired_ser, size_t base_offset,
                                                   internal::SerializeWorkspace& ws) {
    std::vector<InspectedField> out;
    const auto& spec = plan.spec;
    out.reserve(spec.fields.size());

    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        const auto& cf = plan.fields[i];
        const auto& val = values[i];
        const auto [wire_off, wire_sz] = wire_ser.field_spans[i];
        const auto [rep_off, rep_sz] = repaired_ser.field_spans[i];

        InspectedField info;
        info.name = f.name;
        info.kind = std::string(field_kind_name(f.kind));
        info.offset = base_offset + wire_off;
        info.size = wire_sz;

        const bool in_raw = (wire_off <= raw_slice.size() && wire_sz <= raw_slice.size() - wire_off);
        const bool in_rep = (rep_off <= repaired_ser.bytes.size() && rep_sz <= repaired_ser.bytes.size() - rep_off);
        std::span<const uint8_t> raw_span = in_raw ? raw_slice.subspan(wire_off, wire_sz) : std::span<const uint8_t>{};
        std::span<const uint8_t> rep_span =
            in_rep ? std::span<const uint8_t>(repaired_ser.bytes.data() + rep_off, rep_sz) : std::span<const uint8_t>{};

        info.raw_hex = bytes_to_hex(raw_span);
        info.matches_repaired =
            (raw_span.size() == rep_span.size() && std::equal(raw_span.begin(), raw_span.end(), rep_span.begin()));
        if (!info.matches_repaired) {
            info.repaired_hex = bytes_to_hex(rep_span);
        }

        switch (f.kind) {
        case FieldKind::ConstBytes:
            info.summary = "const (" + std::to_string(wire_sz) + "B)";
            break;
        case FieldKind::UInt:
        case FieldKind::VarInt: {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%llu (0x%llx)", static_cast<unsigned long long>(val.uint_val),
                          static_cast<unsigned long long>(val.uint_val));
            info.summary = buf;
            break;
        }
        case FieldKind::LengthOf: {
            const uint64_t rep_v = (in_rep && f.varint_encoding == VarIntEncoding::Fixed && rep_sz == f.width)
                                       ? read_uint(rep_span, 0, f.width, f.endian)
                                       : 0;
            if (f.varint_encoding != VarIntEncoding::Fixed) {
                uint64_t rep_var = 0;
                size_t used = 0;
                if (in_rep) {
                    (void)internal::decode_varint(rep_span, 0, f.varint_encoding, rep_var, used);
                }
                info.summary = "varint wire=" + std::to_string(val.uint_val) + ", expected=" + std::to_string(rep_var);
            } else {
                info.summary = "wire=" + std::to_string(val.uint_val) + ", expected=" + std::to_string(rep_v);
            }
            break;
        }
        case FieldKind::CountOf: {
            const uint64_t rep_v = (in_rep && rep_sz == f.width) ? read_uint(rep_span, 0, f.width, f.endian) : 0;
            info.summary = "count wire=" + std::to_string(val.uint_val) + ", expected=" + std::to_string(rep_v);
            break;
        }
        case FieldKind::CString: {
            std::string preview;
            const size_t show = std::min<size_t>(val.bytes_val.size(), 32);
            preview.reserve(show + 8);
            for (size_t k = 0; k < show; ++k) {
                const uint8_t b = val.bytes_val[k];
                preview.push_back((b >= 0x20U && b <= 0x7EU) ? static_cast<char>(b) : '.');
            }
            if (val.bytes_val.size() > show) {
                preview += "...";
            }
            info.summary = "\"" + preview + "\" (" + std::to_string(val.bytes_val.size()) + "B + term)";
            break;
        }
        case FieldKind::Checksum: {
            if (f.checksum_kind == ChecksumKind::Sha256) {
                info.summary = "sha256 (32B)";
            } else {
                const uint64_t rep_v = (in_rep && rep_sz == f.width) ? read_uint(rep_span, 0, f.width, f.endian) : 0;
                char buf[128];
                std::snprintf(buf, sizeof(buf), "%.*s wire=0x%llx expected=0x%llx",
                              static_cast<int>(checksum_kind_name(f.checksum_kind).size()),
                              checksum_kind_name(f.checksum_kind).data(), static_cast<unsigned long long>(val.uint_val),
                              static_cast<unsigned long long>(rep_v));
                info.summary = buf;
            }
            break;
        }
        case FieldKind::BitField: {
            std::ostringstream oss;
            for (size_t p = 0; p < f.bit_parts.size() && p < val.bit_parts.size(); ++p) {
                if (p > 0) {
                    oss << ", ";
                }
                oss << f.bit_parts[p].name << "=" << val.bit_parts[p];
            }
            info.summary = oss.str();
            break;
        }
        case FieldKind::Bytes:
            info.summary = std::to_string(val.bytes_val.size()) + " bytes";
            break;
        case FieldKind::Align:
            info.summary = "align(" + std::to_string(f.alignment) + ")";
            break;
        case FieldKind::OffsetOf: {
            const uint64_t rep_v = (in_rep && rep_sz == f.width) ? read_uint(rep_span, 0, f.width, f.endian) : 0;
            info.summary = "offset wire=" + std::to_string(val.uint_val) + ", expected=" + std::to_string(rep_v);
            break;
        }
        case FieldKind::JsonBlock:
            info.summary = "json (" + std::to_string(wire_sz) + "B)";
            break;
        case FieldKind::TlvList:
        case FieldKind::ChunkList:
            info.summary = std::to_string(val.tlv_val.size()) + " item(s)";
            break;
        case FieldKind::Switch: {
            uint64_t disc_val = 0;
            int64_t unused_bias = 0;
            if (internal::read_scalar_compiled(plan, values, i, cf.switch_source_field, cf.switch_source_bit_part,
                                               disc_val, unused_bias)) {
                const auto [case_idx, branch_plan] = internal::resolve_compiled_switch(f, cf, disc_val);
                if (case_idx >= 0) {
                    info.summary =
                        "discriminator=" + std::to_string(disc_val) + " -> case #" + std::to_string(case_idx);
                } else if (case_idx == -1) {
                    info.summary = "discriminator=" + std::to_string(disc_val) + " -> default";
                } else {
                    info.summary = "discriminator=" + std::to_string(disc_val) + " -> (unmatched)";
                }
                if (branch_plan && val.switch_values.size() == branch_plan->spec.fields.size()) {
                    SerializeResult sub_wire;
                    SerializeResult sub_rep;
                    internal::serialize_values_compiled(*branch_plan, val.switch_values, false, sub_wire, ws);
                    internal::serialize_values_compiled(*branch_plan, val.switch_values, true, sub_rep, ws);
                    info.children = build_inspected_fields(*branch_plan, val.switch_values, raw_span, sub_wire, sub_rep,
                                                           info.offset, ws);
                }
            }
            break;
        }
        case FieldKind::Struct: {
            info.summary = f.ref_name.empty() ? "struct" : ("ref:" + f.ref_name);
            if (cf.sub_plan && val.struct_values.size() == cf.sub_plan->spec.fields.size()) {
                SerializeResult sub_wire;
                SerializeResult sub_rep;
                internal::serialize_values_compiled(*cf.sub_plan, val.struct_values, false, sub_wire, ws);
                internal::serialize_values_compiled(*cf.sub_plan, val.struct_values, true, sub_rep, ws);
                info.children = build_inspected_fields(*cf.sub_plan, val.struct_values, raw_span, sub_wire, sub_rep,
                                                       info.offset, ws);
            }
            break;
        }
        case FieldKind::Repeat: {
            info.summary = std::to_string(val.repeat_values.size()) + " item(s)";
            if (cf.sub_plan) {
                size_t cur_off = 0;
                for (size_t idx = 0; idx < val.repeat_values.size(); ++idx) {
                    const auto& item_vals = val.repeat_values[idx];
                    if (item_vals.size() != cf.sub_plan->spec.fields.size()) {
                        continue;
                    }
                    SerializeResult item_wire;
                    SerializeResult item_rep;
                    internal::serialize_values_compiled(*cf.sub_plan, item_vals, false, item_wire, ws);
                    internal::serialize_values_compiled(*cf.sub_plan, item_vals, true, item_rep, ws);
                    const size_t item_wire_sz = item_wire.bytes.size();
                    std::span<const uint8_t> item_raw =
                        (cur_off <= raw_span.size() && item_wire_sz <= raw_span.size() - cur_off)
                            ? raw_span.subspan(cur_off, item_wire_sz)
                            : std::span<const uint8_t>{};
                    InspectedField item_info;
                    item_info.name = f.name + "[" + std::to_string(idx) + "]";
                    item_info.kind = f.ref_name.empty() ? "item" : ("ref:" + f.ref_name);
                    item_info.offset = info.offset + cur_off;
                    item_info.size = item_wire_sz;
                    item_info.raw_hex = bytes_to_hex(item_raw);
                    item_info.summary = std::to_string(item_wire_sz) + " bytes";
                    item_info.matches_repaired = (item_raw.size() == item_rep.bytes.size() &&
                                                  std::equal(item_raw.begin(), item_raw.end(), item_rep.bytes.begin()));
                    if (!item_info.matches_repaired) {
                        item_info.repaired_hex = bytes_to_hex(item_rep.bytes);
                    }
                    item_info.children = build_inspected_fields(*cf.sub_plan, item_vals, item_raw, item_wire, item_rep,
                                                                info.offset + cur_off, ws);
                    info.children.push_back(std::move(item_info));
                    cur_off += item_wire_sz;
                }
            }
            break;
        }
        }

        out.push_back(std::move(info));
    }

    return out;
}

Json inspected_field_to_json(const InspectedField& f) {
    Json o = Json::object();
    o["name"] = f.name;
    o["kind"] = f.kind;
    o["offset"] = static_cast<uint64_t>(f.offset);
    o["size"] = static_cast<uint64_t>(f.size);
    o["raw_hex"] = f.raw_hex;
    o["summary"] = f.summary;
    o["matches_repaired"] = f.matches_repaired;
    if (!f.matches_repaired) {
        o["repaired_hex"] = f.repaired_hex;
    }
    if (!f.children.empty()) {
        Json carr = Json::array();
        for (const auto& ch : f.children) {
            carr.as_array().push_back(inspected_field_to_json(ch));
        }
        o["children"] = std::move(carr);
    }
    return o;
}

} // namespace

Json FrameInspectReport::to_json() const {
    Json root = Json::object();
    root["spec_name"] = spec_name;
    root["input_bytes"] = static_cast<uint64_t>(input_bytes);
    root["parsed"] = parsed;
    root["strict_valid"] = strict_valid;
    if (!error.empty()) {
        root["error"] = error;
    }
    Json arr = Json::array();
    for (const auto& f : fields) {
        arr.as_array().push_back(inspected_field_to_json(f));
    }
    root["fields"] = std::move(arr);
    return root;
}

bool validate_sample_strict(const FrameSpec& spec, std::span<const uint8_t> input, std::string* reason_out) {
    auto fail = [&](std::string msg) {
        if (reason_out) {
            *reason_out = std::move(msg);
        }
        return false;
    };

    if (input.size() > spec.max_frame_size) {
        return fail("sample size (" + std::to_string(input.size()) + " bytes) exceeds max_frame_size (" +
                    std::to_string(spec.max_frame_size) + " bytes)");
    }

    if (spec.mode == FrameMode::Session) {
        auto plan = CompiledSpec::compile(spec);
        size_t pos = 0;
        size_t frames = 0;
        auto read_flen = [&](size_t& out_len) -> bool {
            if (spec.session_framing == SessionFraming::U16Be) {
                if (pos + 2 > input.size()) {
                    return false;
                }
                out_len = static_cast<size_t>(read_uint(input, pos, 2, Endian::Big));
                pos += 2;
                return pos + out_len <= input.size();
            }
            if (spec.session_framing == SessionFraming::U32Be) {
                if (pos + 4 > input.size()) {
                    return false;
                }
                out_len = static_cast<size_t>(read_uint(input, pos, 4, Endian::Big));
                pos += 4;
                return pos + out_len <= input.size();
            }
            if (spec.session_framing == SessionFraming::U32Le) {
                if (pos + 4 > input.size()) {
                    return false;
                }
                out_len = static_cast<size_t>(read_uint(input, pos, 4, Endian::Little));
                pos += 4;
                return pos + out_len <= input.size();
            }
            out_len = input.size() - pos;
            return true;
        };
        while (pos < input.size()) {
            size_t flen = 0;
            if (!read_flen(flen)) {
                return fail("session frame length header truncated or out of bounds");
            }
            bool matched = false;
            std::string last_err;
            for (const auto& fp : plan->session_frame_plans) {
                if (spec.session_framing != SessionFraming::Raw) {
                    if (validate_sample_strict(fp->spec, input.subspan(pos, flen), &last_err)) {
                        pos += flen;
                        matched = true;
                        break;
                    }
                } else {
                    std::vector<FieldValue> tmp;
                    size_t used = 0;
                    if (internal::parse_values_prefix_compiled(*fp, input.subspan(pos), tmp, used) && used > 0) {
                        pos += used;
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched) {
                return fail("session frame #" + std::to_string(frames) + " did not match any declared frame" +
                            (last_err.empty() ? "" : (": " + last_err)));
            }
            ++frames;
            if (frames > spec.session_max_frames) {
                return fail("session frame count exceeds max_frames");
            }
        }
        if (frames < spec.session_min_frames) {
            return fail("session frame count below min_frames");
        }
        return true;
    }

    auto plan = CompiledSpec::compile(spec);
    std::vector<FieldValue> parsed;
    if (!internal::parse_values_compiled(*plan, input, parsed)) {
        return fail("wire parse failed (truncated, bad const_bytes/bitfield const, or invalid length/TLV framing)");
    }

    std::string constraint_err;
    if (!check_values_constraints(*plan, parsed, constraint_err)) {
        return fail(std::move(constraint_err));
    }

    SerializeResult repaired;
    internal::SerializeWorkspace ws;
    internal::serialize_values_compiled(*plan, parsed, true, repaired, ws);
    if (repaired.bytes.size() != input.size()) {
        return fail("auto-repaired re-serialization length (" + std::to_string(repaired.bytes.size()) +
                    ") != input length (" + std::to_string(input.size()) + ")");
    }
    for (size_t i = 0; i < input.size(); ++i) {
        if (repaired.bytes[i] != input[i]) {
            for (size_t fidx = 0; fidx < repaired.field_spans.size() && fidx < spec.fields.size(); ++fidx) {
                const auto [off, len] = repaired.field_spans[fidx];
                if (i >= off && i < off + len) {
                    char buf[160];
                    std::snprintf(buf, sizeof(buf),
                                  "field '%s' mismatch at byte offset %zu (expected repaired 0x%02x, got 0x%02x; "
                                  "invalid length_of, checksum, or chunk CRC)",
                                  spec.fields[fidx].name.c_str(), i, repaired.bytes[i], input[i]);
                    return fail(buf);
                }
            }
            return fail("auto-repaired bytes differ from input at offset " + std::to_string(i));
        }
    }
    return true;
}

FrameInspectReport inspect_frame(const FrameSpec& spec, std::span<const uint8_t> input) {
    FrameInspectReport rep;
    rep.spec_name = spec.name;
    rep.input_bytes = input.size();

    if (spec.mode == FrameMode::Session) {
        throw std::runtime_error("inspect_frame() does not support experimental mode 'session'; use StructureMutator");
    }

    auto plan = CompiledSpec::compile(spec);
    std::vector<FieldValue> parsed;
    if (!internal::parse_values_compiled(*plan, input, parsed)) {
        rep.parsed = false;
        rep.strict_valid = false;
        rep.error = "wire parse failed (truncated, bad const_bytes/bitfield const, or invalid length/TLV framing)";
        return rep;
    }
    rep.parsed = true;

    SerializeResult wire;
    SerializeResult repaired;
    internal::SerializeWorkspace ws;
    internal::serialize_values_compiled(*plan, parsed, false, wire, ws);
    internal::serialize_values_compiled(*plan, parsed, true, repaired, ws);
    rep.fields = build_inspected_fields(*plan, parsed, input, wire, repaired, 0, ws);

    std::string reason;
    rep.strict_valid = validate_sample_strict(spec, input, &reason);
    if (!rep.strict_valid) {
        rep.error = std::move(reason);
    }
    return rep;
}

} // namespace mutforge
