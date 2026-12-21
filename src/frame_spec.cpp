#include <mutforge/frame_spec.hpp>

#include <algorithm>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <unordered_set>

namespace mutforge {

namespace {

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

std::optional<size_t> fixed_field_size(const FieldSpec& f) noexcept {
    switch (f.kind) {
    case FieldKind::ConstBytes:
        return f.const_bytes.size();
    case FieldKind::UInt:
    case FieldKind::LengthOf:
    case FieldKind::Checksum:
        return f.width;
    case FieldKind::Bytes:
        if (f.min_len == f.max_len && f.length_field.empty()) {
            return f.min_len;
        }
        return std::nullopt;
    case FieldKind::TlvList:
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

FrameSpec FrameSpec::from_json(const Json& j) {
    if (!j.is_object()) {
        throw std::runtime_error("FrameSpec root must be a JSON object");
    }
    FrameSpec spec;
    spec.name = j.contains("name") ? j.at("name").as_string() : "unnamed_frame";
    if (const auto* mf = j.find("max_frame_size")) {
        spec.max_frame_size = static_cast<size_t>(mf->as_uint());
    }
    const auto& fields_arr = j.at("fields").as_array();
    if (fields_arr.empty()) {
        throw std::runtime_error("FrameSpec must contain at least one field");
    }

    std::unordered_set<std::string> seen_names;
    for (const auto& fj : fields_arr) {
        FieldSpec f;
        f.name = fj.at("name").as_string();
        if (f.name.empty() || !seen_names.insert(f.name).second) {
            throw std::runtime_error("duplicate or empty field name: " + f.name);
        }
        const std::string& type = fj.at("type").as_string();
        if (const auto* e = fj.find("endian")) {
            f.endian = parse_endian(e->as_string());
        }

        if (type == "const_bytes") {
            f.kind = FieldKind::ConstBytes;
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
            f.max_val = width_mask(f.width);
            if (const auto* mn = fj.find("min"))
                f.min_val = mn->as_uint();
            if (const auto* mx = fj.find("max"))
                f.max_val = std::min(mx->as_uint(), width_mask(f.width));
            if (f.min_val > f.max_val) {
                throw std::runtime_error("uint field min > max: " + f.name);
            }
            if (const auto* ev = fj.find("enum")) {
                for (const auto& item : ev->as_array()) {
                    f.enum_values.push_back(item.as_uint() & width_mask(f.width));
                }
            }
        } else if (type == "bytes") {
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
            f.kind = FieldKind::LengthOf;
            f.width = parse_width(static_cast<size_t>(fj.at("width").as_uint()));
            if (const auto* t = fj.find("target")) {
                if (t->is_string()) {
                    f.targets.push_back(t->as_string());
                } else if (t->is_array()) {
                    for (const auto& item : t->as_array()) {
                        f.targets.push_back(item.as_string());
                    }
                }
            }
            if (const auto* b = fj.find("bias")) {
                f.length_bias = b->as_int();
            }
        } else if (type == "checksum") {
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
        } else if (type == "tlv_list") {
            f.kind = FieldKind::TlvList;
            if (const auto* tw = fj.find("tag_width"))
                f.tag_width = parse_width(static_cast<size_t>(tw->as_uint()));
            if (const auto* lw = fj.find("len_width"))
                f.len_width = parse_width(static_cast<size_t>(lw->as_uint()));
            f.tlv_endian = f.endian;
            if (const auto* tags = fj.find("tags")) {
                for (const auto& t : tags->as_array()) {
                    f.allowed_tags.push_back(t.as_uint() & width_mask(f.tag_width));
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
                throw std::runtime_error("invalid tlv_list bounds on field: " + f.name);
            }
            if (f.max_val_len > width_mask(f.len_width)) {
                throw std::runtime_error("tlv_list max_val_len exceeds len_width capacity on field: " + f.name);
            }
            if (const auto* lf = fj.find("length_field")) {
                f.length_field = lf->as_string();
            }
        } else {
            throw std::runtime_error("unknown field type '" + type + "' on field: " + f.name);
        }

        spec.fields.push_back(std::move(f));
    }

    // Cross-field validation
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        if (!f.length_field.empty()) {
            auto idx = spec.find_field(f.length_field);
            if (!idx.has_value() || *idx >= i) {
                throw std::runtime_error("length_field '" + f.length_field + "' must refer to an earlier field");
            }
            const auto lk = spec.fields[*idx].kind;
            if (lk != FieldKind::UInt && lk != FieldKind::LengthOf) {
                throw std::runtime_error("length_field '" + f.length_field + "' must refer to a uint/length_of field");
            }
        }
        for (const auto& t : f.targets) {
            if (!spec.find_field(t).has_value()) {
                throw std::runtime_error("length_of target '" + t + "' not found for field: " + f.name);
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
        // Reject ambiguous grammar: unbounded variable-length field followed by another variable-length field.
        const bool is_unbounded_var =
            ((f.kind == FieldKind::Bytes && f.min_len != f.max_len) || f.kind == FieldKind::TlvList) &&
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

FrameSpec FrameSpec::load_file(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs) {
        throw std::runtime_error("cannot open FrameSpec file: " + path);
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return from_json(Json::parse(oss.str()));
}

bool parse_frame(const FrameSpec& spec, std::span<const uint8_t> input, FrameInstance& out) {
    out.values.clear();
    out.values.resize(spec.fields.size());

    size_t pos = 0;
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        auto& val = out.values[i];

        switch (f.kind) {
        case FieldKind::ConstBytes: {
            if (f.const_bytes.size() > input.size() - pos) {
                return false;
            }
            if (!std::equal(f.const_bytes.begin(), f.const_bytes.end(), input.begin() + static_cast<ptrdiff_t>(pos))) {
                return false;
            }
            val.bytes_val = f.const_bytes;
            pos += f.const_bytes.size();
            break;
        }
        case FieldKind::UInt:
        case FieldKind::LengthOf:
        case FieldKind::Checksum: {
            if (f.width > input.size() - pos) {
                return false;
            }
            val.uint_val = read_uint(input, pos, f.width, f.endian);
            pos += f.width;
            break;
        }
        case FieldKind::Bytes: {
            size_t len = 0;
            if (!f.length_field.empty()) {
                auto lf_idx = spec.find_field(f.length_field);
                if (!lf_idx.has_value() || *lf_idx >= i) {
                    return false;
                }
                const uint64_t raw_u = out.values[*lf_idx].uint_val;
                const int64_t bias = spec.fields[*lf_idx].length_bias;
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
                if (computed > static_cast<uint64_t>(input.size() - pos)) {
                    return false;
                }
                len = static_cast<size_t>(computed);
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
            val.bytes_val.assign(input.begin() + static_cast<ptrdiff_t>(pos),
                                 input.begin() + static_cast<ptrdiff_t>(pos + len));
            pos += len;
            break;
        }
        case FieldKind::TlvList: {
            size_t end = 0;
            if (!f.length_field.empty()) {
                auto lf_idx = spec.find_field(f.length_field);
                if (!lf_idx.has_value() || *lf_idx >= i) {
                    return false;
                }
                const uint64_t raw_u = out.values[*lf_idx].uint_val;
                const int64_t bias = spec.fields[*lf_idx].length_bias;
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
                if (computed > static_cast<uint64_t>(input.size() - pos)) {
                    return false;
                }
                end = pos + static_cast<size_t>(computed);
            } else {
                const size_t tail = trailing_fixed_size(spec, i);
                if (tail > input.size() - pos) {
                    return false;
                }
                end = input.size() - tail;
            }
            while (pos < end) {
                if (end - pos < f.tag_width + f.len_width) {
                    return false;
                }
                TlvItem item;
                item.tag = read_uint(input, pos, f.tag_width, f.tlv_endian);
                pos += f.tag_width;
                const uint64_t vlen_u = read_uint(input, pos, f.len_width, f.tlv_endian);
                pos += f.len_width;
                if (vlen_u > static_cast<uint64_t>(end - pos)) {
                    return false;
                }
                const size_t vlen = static_cast<size_t>(vlen_u);
                item.value.assign(input.begin() + static_cast<ptrdiff_t>(pos),
                                  input.begin() + static_cast<ptrdiff_t>(pos + vlen));
                pos += vlen;
                val.tlv_val.push_back(std::move(item));
                if (val.tlv_val.size() > f.max_items) {
                    return false;
                }
            }
            if (val.tlv_val.size() < f.min_items) {
                return false;
            }
            break;
        }
        }
    }

    return pos == input.size();
}

SerializeResult serialize_frame(const FrameSpec& spec, const FrameInstance& inst, bool auto_repair) {
    if (inst.values.size() != spec.fields.size()) {
        throw std::runtime_error("FrameInstance field count mismatch");
    }

    SerializeResult res;
    res.field_spans.resize(spec.fields.size());

    // Pass 1: emit bytes and record [offset, size) for each field.
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        const auto& val = inst.values[i];
        const size_t off = res.bytes.size();

        switch (f.kind) {
        case FieldKind::ConstBytes: {
            const auto& b = (auto_repair || val.bytes_val.empty()) ? f.const_bytes : val.bytes_val;
            res.bytes.insert(res.bytes.end(), b.begin(), b.end());
            break;
        }
        case FieldKind::UInt:
        case FieldKind::LengthOf:
        case FieldKind::Checksum: {
            write_uint(res.bytes, off, val.uint_val, f.width, f.endian);
            break;
        }
        case FieldKind::Bytes: {
            res.bytes.insert(res.bytes.end(), val.bytes_val.begin(), val.bytes_val.end());
            break;
        }
        case FieldKind::TlvList: {
            for (const auto& item : val.tlv_val) {
                const size_t t_off = res.bytes.size();
                write_uint(res.bytes, t_off, item.tag, f.tag_width, f.tlv_endian);
                const size_t l_off = res.bytes.size();
                write_uint(res.bytes, l_off, item.value.size(), f.len_width, f.tlv_endian);
                res.bytes.insert(res.bytes.end(), item.value.begin(), item.value.end());
            }
            break;
        }
        }

        res.field_spans[i] = {off, res.bytes.size() - off};
    }

    if (!auto_repair) {
        return res;
    }

    // Pass 2: fix up LengthOf fields (before checksums so checksums cover repaired lengths).
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        const auto& val = inst.values[i];
        if (f.kind != FieldKind::LengthOf || val.preserve_raw_override) {
            continue;
        }
        int64_t computed = f.length_bias;
        if (f.targets.empty()) {
            const size_t after = res.field_spans[i].first + res.field_spans[i].second;
            computed += static_cast<int64_t>(res.bytes.size() - after);
        } else {
            for (const auto& tname : f.targets) {
                auto tidx = spec.find_field(tname);
                if (tidx.has_value()) {
                    computed += static_cast<int64_t>(res.field_spans[*tidx].second);
                }
            }
        }
        const uint64_t clamped = computed < 0 ? 0 : (static_cast<uint64_t>(computed) & width_mask(f.width));
        write_uint(res.bytes, res.field_spans[i].first, clamped, f.width, f.endian);
    }

    // Pass 3: fix up Checksum fields.
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        const auto& val = inst.values[i];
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
            // If checksum covers its own bytes (e.g. IPv4/ICMP inet_csum16), zero them before computing.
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

    return res;
}

} // namespace mutforge
