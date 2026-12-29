#include "frame_internal.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <limits>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

namespace mutforge {

namespace {

using internal::bit_mask;
using internal::fixed_field_size;
using internal::is_self_delimited_field;
using internal::kMaxNestDepth;
using internal::varint_max_value;
using internal::width_mask;

VarIntEncoding parse_varint_encoding(std::string_view s) {
    if (s == "fixed") {
        return VarIntEncoding::Fixed;
    }
    if (s == "uleb128") {
        return VarIntEncoding::Uleb128;
    }
    if (s == "mqtt") {
        return VarIntEncoding::Mqtt;
    }
    if (s == "vlq") {
        return VarIntEncoding::Vlq;
    }
    throw std::runtime_error("invalid varint encoding: " + std::string(s));
}

StringCharset parse_string_charset(std::string_view s) {
    if (s == "printable") {
        return StringCharset::Printable;
    }
    if (s == "ascii") {
        return StringCharset::Ascii;
    }
    if (s == "alnum") {
        return StringCharset::Alnum;
    }
    if (s == "hex") {
        return StringCharset::Hex;
    }
    if (s == "any") {
        return StringCharset::Any;
    }
    throw std::runtime_error("invalid charset: " + std::string(s));
}

bool is_scalar_source_kind(FieldKind k) noexcept {
    return k == FieldKind::UInt || k == FieldKind::LengthOf || k == FieldKind::CountOf || k == FieldKind::VarInt;
}

Endian parse_endian(std::string_view s) {
    if (s == "le" || s == "little") {
        return Endian::Little;
    }
    if (s == "be" || s == "big") {
        return Endian::Big;
    }
    throw std::runtime_error("invalid endian: " + std::string(s));
}

size_t parse_width(size_t w) {
    if (w == 1 || w == 2 || w == 4 || w == 8) {
        return w;
    }
    throw std::runtime_error("unsupported integer width: " + std::to_string(w));
}

size_t edit_distance(std::string_view a, std::string_view b) {
    const size_t n = a.size();
    const size_t m = b.size();
    std::vector<size_t> prev(m + 1), cur(m + 1);
    for (size_t j = 0; j <= m; ++j) {
        prev[j] = j;
    }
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
        if (c == ' ' || c == '_' || c == ':') {
            continue;
        }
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
        if (c >= '0' && c <= '9') {
            return static_cast<uint8_t>(c - '0');
        }
        if (c >= 'a' && c <= 'f') {
            return static_cast<uint8_t>(c - 'a' + 10);
        }
        if (c >= 'A' && c <= 'F') {
            return static_cast<uint8_t>(c - 'A' + 10);
        }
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
    if (s == "tlv") {
        return ChunkLayout::Tlv;
    }
    if (s == "tlvc") {
        return ChunkLayout::Tlvc;
    }
    if (s == "ltv") {
        return ChunkLayout::Ltv;
    }
    if (s == "ltvc") {
        return ChunkLayout::Ltvc;
    }
    throw std::runtime_error("invalid chunk_list layout: " + std::string(s));
}

ChunkChecksumScope parse_chunk_checksum_scope(std::string_view s) {
    if (s == "tag_and_value") {
        return ChunkChecksumScope::TagAndValue;
    }
    if (s == "value") {
        return ChunkChecksumScope::ValueOnly;
    }
    if (s == "header_and_value" || s == "all") {
        return ChunkChecksumScope::HeaderAndValue;
    }
    throw std::runtime_error("invalid chunk_list checksum_scope: " + std::string(s));
}

constexpr size_t kMaxTotalExpandedFields = 4096;

FrameSpec parse_frame_spec_impl(const Json& j, int depth, bool allow_empty_fields,
                                const std::unordered_map<std::string, Json>* defs,
                                std::unordered_set<std::string>* ref_stack, size_t& total_fields_count) {
    if (depth > kMaxNestDepth) {
        throw std::runtime_error("nesting depth exceeded (max " + std::to_string(kMaxNestDepth) + ")");
    }
    if (!j.is_object()) {
        throw std::runtime_error("FrameSpec root must be a JSON object");
    }
    if (depth == 0) {
        check_allowed_keys(j,
                           {"$schema", "$defs", "name", "description", "max_frame_size", "fields", "mode",
                            "session_framing", "frames", "sequence"},
                           "FrameSpec root");
    } else {
        check_allowed_keys(j, {"$schema", "name", "description", "max_frame_size", "fields"}, "nested FrameSpec");
    }
    if (const auto* sc = j.find("$schema")) {
        (void)sc->as_string();
    }
    if (const auto* desc = j.find("description")) {
        (void)desc->as_string();
    }

    std::unordered_map<std::string, Json> local_defs;
    const std::unordered_map<std::string, Json>* active_defs = defs;
    if (depth == 0) {
        if (const auto* dj = j.find("$defs")) {
            if (!dj->is_object()) {
                throw std::runtime_error("FrameSpec '$defs' must be a JSON object");
            }
            for (const auto& [k, v] : dj->as_object()) {
                if (k.empty()) {
                    throw std::runtime_error("FrameSpec '$defs' entry name cannot be empty");
                }
                if (!v.is_array() || v.as_array().empty()) {
                    throw std::runtime_error("FrameSpec '$defs." + k + "' must be a non-empty array of fields");
                }
                local_defs.emplace(k, v);
            }
        }
        active_defs = &local_defs;
    }

    std::unordered_set<std::string> local_ref_stack;
    std::unordered_set<std::string>* active_ref_stack = ref_stack ? ref_stack : &local_ref_stack;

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
    // Handle FrameSpec v3 lightweight stateful session mode at root.
    if (depth == 0) {
        if (const auto* mj = j.find("mode"); mj && mj->as_string() == "session") {
            spec.mode = FrameMode::Session;
            if (const auto* sf = j.find("session_framing")) {
                const std::string s = sf->as_string();
                if (s == "raw") {
                    spec.session_framing = SessionFraming::Raw;
                } else if (s == "u16_be") {
                    spec.session_framing = SessionFraming::U16Be;
                } else if (s == "u32_be") {
                    spec.session_framing = SessionFraming::U32Be;
                } else if (s == "u32_le") {
                    spec.session_framing = SessionFraming::U32Le;
                } else {
                    throw std::runtime_error("invalid session_framing: " + s);
                }
            }
            const auto& frames_obj = j.at("frames").as_object();
            if (frames_obj.empty()) {
                throw std::runtime_error("session mode requires non-empty 'frames' object");
            }
            for (const auto& [fname, farr] : frames_obj) {
                if (fname.empty() || !farr.is_array() || farr.as_array().empty()) {
                    throw std::runtime_error("session frame '" + fname + "' must be a non-empty field array");
                }
                Json fspec = Json::object();
                fspec["name"] = fname;
                fspec["max_frame_size"] = spec.max_frame_size;
                fspec["fields"] = farr;
                spec.session_frames.emplace_back(
                    fname, std::make_shared<FrameSpec>(parse_frame_spec_impl(fspec, depth + 1, false, active_defs,
                                                                             active_ref_stack, total_fields_count)));
            }
            if (const auto* seq = j.find("sequence")) {
                check_allowed_keys(*seq, {"min_frames", "max_frames", "initial", "bindings"}, "session sequence");
                if (const auto* mn = seq->find("min_frames")) {
                    spec.session_min_frames = static_cast<size_t>(mn->as_uint());
                }
                if (const auto* mx = seq->find("max_frames")) {
                    spec.session_max_frames = static_cast<size_t>(mx->as_uint());
                }
                if (spec.session_min_frames == 0 || spec.session_min_frames > spec.session_max_frames) {
                    throw std::runtime_error("session sequence requires 1 <= min_frames <= max_frames");
                }
                if (const auto* init = seq->find("initial")) {
                    for (const auto& el : init->as_array()) {
                        spec.session_initial.push_back(el.as_string());
                    }
                }
                if (const auto* binds = seq->find("bindings")) {
                    for (const auto& bj : binds->as_array()) {
                        check_allowed_keys(bj, {"to", "from"}, "session binding");
                        const std::string to_s = bj.at("to").as_string();
                        const std::string from_s = bj.at("from").as_string();
                        const size_t tdot = to_s.find('.');
                        const size_t fdot = from_s.find('.');
                        if (tdot == std::string::npos || fdot == std::string::npos) {
                            throw std::runtime_error("session binding 'to'/'from' must use 'frame.field' syntax");
                        }
                        spec.session_bindings.push_back({to_s.substr(0, tdot), to_s.substr(tdot + 1),
                                                         from_s.substr(0, fdot), from_s.substr(fdot + 1)});
                    }
                }
            }
            return spec;
        }
    }

    const auto& fields_arr = j.at("fields").as_array();
    if (!allow_empty_fields && fields_arr.empty()) {
        throw std::runtime_error("FrameSpec must contain at least one field");
    }

    std::unordered_set<std::string> seen_names;
    for (const auto& fj : fields_arr) {
        if (++total_fields_count > kMaxTotalExpandedFields) {
            throw std::runtime_error("FrameSpec exceeds maximum expanded field budget (" +
                                     std::to_string(kMaxTotalExpandedFields) + ")");
        }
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
            if (type == "u8") {
                f.width = 1;
            } else if (type == "u16") {
                f.width = 2;
            } else if (type == "u32") {
                f.width = 4;
            } else if (type == "u64") {
                f.width = 8;
            } else {
                f.width = parse_width(static_cast<size_t>(fj.at("width").as_uint()));
            }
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
                check_allowed_keys(
                    pj, {"name", "description", "bits", "const", "min", "max", "enum", "length_of", "count_of", "bias"},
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
                if (const auto* co = pj.find("count_of")) {
                    bp.count_of_target = co->as_string();
                }
                if (!bp.length_of_target.empty() && !bp.count_of_target.empty()) {
                    throw std::runtime_error("bitfield part cannot specify both 'length_of' and 'count_of': " +
                                             bp.name);
                }
                if (bp.has_const && (!bp.length_of_target.empty() || !bp.count_of_target.empty())) {
                    throw std::runtime_error("bitfield part cannot combine 'const' with 'length_of'/'count_of': " +
                                             bp.name);
                }
                if (const auto* b = pj.find("bias")) {
                    bp.length_bias = b->as_int();
                    if (bp.length_bias < -1048576 || bp.length_bias > 1048576) {
                        throw std::runtime_error("bitfield part 'bias' out of range [-1048576, 1048576]: " + bp.name);
                    }
                }
                f.bit_parts.push_back(std::move(bp));
            }
            if (total_bits != f.width * 8) {
                throw std::runtime_error("bitfield '" + f.name + "' part bits sum (" + std::to_string(total_bits) +
                                         ") != width*8 (" + std::to_string(f.width * 8) + ")");
            }
        } else if (type == "bytes") {
            check_allowed_keys(
                fj, {"name", "type", "description", "min_len", "max_len", "length_field", "charset", "transform"},
                fctx);
            f.kind = FieldKind::Bytes;
            f.charset = StringCharset::Any;
            if (const auto* mn = fj.find("min_len")) {
                f.min_len = static_cast<size_t>(mn->as_uint());
            }
            if (const auto* mx = fj.find("max_len")) {
                f.max_len = static_cast<size_t>(mx->as_uint());
            }
            if (f.min_len > f.max_len) {
                throw std::runtime_error("bytes field min_len > max_len: " + f.name);
            }
            if (const auto* cs = fj.find("charset")) {
                f.charset = parse_string_charset(cs->as_string());
            }
            if (const auto* tr = fj.find("transform")) {
                const std::string ts = tr->as_string();
                if (ts == "none") {
                    f.transform = TransformKind::None;
                } else if (ts == "zlib") {
                    f.transform = TransformKind::Zlib;
                } else {
                    throw std::runtime_error("invalid transform '" + ts + "' on field: " + f.name);
                }
            }
            if (const auto* lf = fj.find("length_field")) {
                f.length_field = lf->as_string();
            }
        } else if (type == "align") {
            check_allowed_keys(fj, {"name", "type", "description", "alignment", "fill"}, fctx);
            f.kind = FieldKind::Align;
            f.alignment = static_cast<size_t>(fj.at("alignment").as_uint());
            if (f.alignment < 2 || f.alignment > 4096 || (f.alignment & (f.alignment - 1)) != 0) {
                throw std::runtime_error("align 'alignment' must be a power of 2 in [2..4096]: " + f.name);
            }
            if (const auto* fv = fj.find("fill")) {
                const uint64_t fill_u = fv->as_uint();
                check_uint_capacity(fill_u, 255, "align fill byte", f.name);
                f.align_fill = static_cast<uint8_t>(fill_u);
            }
        } else if (type == "offset_of") {
            check_allowed_keys(fj, {"name", "type", "description", "width", "endian", "target", "relative_to", "bias"},
                               fctx);
            f.kind = FieldKind::OffsetOf;
            f.width = parse_width(static_cast<size_t>(fj.at("width").as_uint()));
            f.offset_target = fj.at("target").as_string();
            if (f.offset_target.empty()) {
                throw std::runtime_error("offset_of requires non-empty 'target': " + f.name);
            }
            if (const auto* rel = fj.find("relative_to")) {
                f.offset_relative_to = rel->as_string();
            }
            if (const auto* b = fj.find("bias")) {
                f.length_bias = b->as_int();
            }
        } else if (type == "json_block") {
            check_allowed_keys(fj, {"name", "type", "description", "min_len", "max_len", "length_field", "template"},
                               fctx);
            f.kind = FieldKind::JsonBlock;
            f.min_len = 2;
            f.max_len = 512;
            if (const auto* mn = fj.find("min_len")) {
                f.min_len = static_cast<size_t>(mn->as_uint());
            }
            if (const auto* mx = fj.find("max_len")) {
                f.max_len = static_cast<size_t>(mx->as_uint());
            }
            if (f.min_len < 2 || f.min_len > f.max_len) {
                throw std::runtime_error("json_block requires 2 <= min_len <= max_len: " + f.name);
            }
            if (const auto* lf = fj.find("length_field")) {
                f.length_field = lf->as_string();
            }
            if (const auto* tpl = fj.find("template")) {
                if (!tpl->is_object() && !tpl->is_array()) {
                    throw std::runtime_error("json_block 'template' must be a JSON object or array: " + f.name);
                }
                f.json_template = *tpl;
            } else {
                f.json_template = Json::object();
            }
        } else if (type == "length_of") {
            check_allowed_keys(fj,
                               {"name", "type", "description", "width", "endian", "encoding", "target", "bias",
                                "scale_mul", "scale_div"},
                               fctx);
            f.kind = FieldKind::LengthOf;
            if (const auto* enc = fj.find("encoding")) {
                f.varint_encoding = parse_varint_encoding(enc->as_string());
            } else {
                f.varint_encoding = VarIntEncoding::Fixed;
            }
            if (f.varint_encoding == VarIntEncoding::Fixed) {
                f.width = parse_width(static_cast<size_t>(fj.at("width").as_uint()));
            } else {
                if (fj.contains("width")) {
                    throw std::runtime_error("varint length_of must not specify 'width': " + f.name);
                }
                if (fj.contains("endian")) {
                    throw std::runtime_error("varint length_of must not specify 'endian': " + f.name);
                }
                f.width = (f.varint_encoding == VarIntEncoding::Mqtt) ? 4 : 8;
            }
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
                if (f.length_bias < -1048576 || f.length_bias > 1048576) {
                    throw std::runtime_error("length_of 'bias' out of range [-1048576, 1048576]: " + f.name);
                }
            }
            if (const auto* sm = fj.find("scale_mul")) {
                const uint64_t v = sm->as_uint();
                if (v < 1 || v > 64) {
                    throw std::runtime_error("length_of 'scale_mul' must be in [1..64]: " + f.name);
                }
                f.scale_mul = static_cast<uint32_t>(v);
            }
            if (const auto* sd = fj.find("scale_div")) {
                const uint64_t v = sd->as_uint();
                if (v < 1 || v > 64) {
                    throw std::runtime_error("length_of 'scale_div' must be in [1..64]: " + f.name);
                }
                f.scale_div = static_cast<uint32_t>(v);
            }
        } else if (type == "count_of") {
            check_allowed_keys(
                fj, {"name", "type", "description", "width", "endian", "target", "bias", "scale_mul", "scale_div"},
                fctx);
            f.kind = FieldKind::CountOf;
            f.width = parse_width(static_cast<size_t>(fj.at("width").as_uint()));
            const std::string target = fj.at("target").as_string();
            if (target.empty()) {
                throw std::runtime_error("count_of 'target' cannot be empty on field: " + f.name);
            }
            f.targets.push_back(target);
            if (const auto* b = fj.find("bias")) {
                f.length_bias = b->as_int();
                if (f.length_bias < -1048576 || f.length_bias > 1048576) {
                    throw std::runtime_error("count_of 'bias' out of range [-1048576, 1048576]: " + f.name);
                }
            }
            if (const auto* sm = fj.find("scale_mul")) {
                const uint64_t v = sm->as_uint();
                if (v < 1 || v > 64) {
                    throw std::runtime_error("count_of 'scale_mul' must be in [1..64]: " + f.name);
                }
                f.scale_mul = static_cast<uint32_t>(v);
            }
            if (const auto* sd = fj.find("scale_div")) {
                const uint64_t v = sd->as_uint();
                if (v < 1 || v > 64) {
                    throw std::runtime_error("count_of 'scale_div' must be in [1..64]: " + f.name);
                }
                f.scale_div = static_cast<uint32_t>(v);
            }
        } else if (type == "cstring") {
            check_allowed_keys(
                fj, {"name", "type", "description", "min_len", "max_len", "terminator", "charset", "length_field"},
                fctx);
            f.kind = FieldKind::CString;
            f.charset = StringCharset::Printable;
            f.min_len = 0;
            f.max_len = 64;
            if (const auto* mn = fj.find("min_len")) {
                f.min_len = static_cast<size_t>(mn->as_uint());
            }
            if (const auto* mx = fj.find("max_len")) {
                f.max_len = static_cast<size_t>(mx->as_uint());
            }
            if (f.min_len > f.max_len) {
                throw std::runtime_error("cstring field min_len > max_len: " + f.name);
            }
            if (const auto* term = fj.find("terminator")) {
                const uint64_t tv = term->as_uint();
                check_uint_capacity(tv, 255, "terminator", f.name);
                f.terminator = static_cast<uint8_t>(tv);
            }
            if (const auto* cs = fj.find("charset")) {
                f.charset = parse_string_charset(cs->as_string());
            }
            if (const auto* lf = fj.find("length_field")) {
                f.length_field = lf->as_string();
            }
        } else if (type == "varint") {
            check_allowed_keys(fj, {"name", "type", "description", "encoding", "min", "max", "enum"}, fctx);
            f.kind = FieldKind::VarInt;
            f.varint_encoding = VarIntEncoding::Uleb128;
            if (const auto* enc = fj.find("encoding")) {
                f.varint_encoding = parse_varint_encoding(enc->as_string());
                if (f.varint_encoding == VarIntEncoding::Fixed) {
                    throw std::runtime_error("varint 'encoding' must be uleb128, mqtt, or vlq: " + f.name);
                }
            }
            const uint64_t cap = varint_max_value(f.varint_encoding);
            f.width = (f.varint_encoding == VarIntEncoding::Mqtt) ? 4 : 8;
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
                throw std::runtime_error("varint field min > max: " + f.name);
            }
            if (const auto* ev = fj.find("enum")) {
                for (const auto& item : ev->as_array()) {
                    const uint64_t v = item.as_uint();
                    check_uint_capacity(v, cap, "enum value", f.name);
                    f.enum_values.push_back(v);
                }
            }
        } else if (type == "checksum") {
            check_allowed_keys(fj, {"name", "type", "description", "algo", "endian", "from", "to"}, fctx);
            f.kind = FieldKind::Checksum;
            const std::string& algo = fj.at("algo").as_string();
            if (!parse_checksum_kind(algo, f.checksum_kind)) {
                throw std::runtime_error("unknown checksum algo '" + algo + "' on field: " + f.name);
            }
            f.width = checksum_width(f.checksum_kind);
            if (const auto* rf = fj.find("from")) {
                f.range_from = rf->as_string();
            }
            if (const auto* rt = fj.find("to")) {
                f.range_to = rt->as_string();
            }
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
                                    "length_field", "layout", "checksum", "checksum_scope", "transform"},
                                   fctx);
            }
            f.kind = (type == "tlv_list") ? FieldKind::TlvList : FieldKind::ChunkList;
            if (type == "chunk_list") {
                f.tag_width = 4;
                f.len_width = 4;
                f.chunk_layout = ChunkLayout::Ltvc;
            }
            if (const auto* tw = fj.find("tag_width")) {
                f.tag_width = parse_width(static_cast<size_t>(tw->as_uint()));
            }
            if (const auto* lw = fj.find("len_width")) {
                f.len_width = parse_width(static_cast<size_t>(lw->as_uint()));
            }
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
            if (const auto* mn = fj.find("min_items")) {
                f.min_items = static_cast<size_t>(mn->as_uint());
            }
            if (const auto* mx = fj.find("max_items")) {
                f.max_items = static_cast<size_t>(mx->as_uint());
            }
            if (const auto* mnl = fj.find("min_val_len")) {
                f.min_val_len = static_cast<size_t>(mnl->as_uint());
            }
            if (const auto* mxl = fj.find("max_val_len")) {
                f.max_val_len = static_cast<size_t>(mxl->as_uint());
            }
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
                    if (f.chunk_checksum_kind == ChecksumKind::Sha256) {
                        throw std::runtime_error("sha256 is not supported as chunk_list checksum: " + f.name);
                    }
                    f.chunk_has_checksum = true;
                }
                if (const auto* sc = fj.find("checksum_scope")) {
                    f.chunk_checksum_scope = parse_chunk_checksum_scope(sc->as_string());
                }
                if (const auto* tr = fj.find("transform")) {
                    const std::string ts = tr->as_string();
                    if (ts == "none") {
                        f.transform = TransformKind::None;
                    } else if (ts == "zlib") {
                        f.transform = TransformKind::Zlib;
                    } else {
                        throw std::runtime_error("invalid transform '" + ts + "' on field: " + f.name);
                    }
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
                sc.branch_spec = std::make_shared<FrameSpec>(
                    parse_frame_spec_impl(sub_obj, depth + 1, true, active_defs, active_ref_stack, total_fields_count));
                f.switch_cases.push_back(std::move(sc));
            }
            if (const auto* def = fj.find("default")) {
                Json sub_obj = Json::object();
                sub_obj["name"] = f.name + "_default";
                sub_obj["max_frame_size"] = spec.max_frame_size;
                sub_obj["fields"] = *def;
                f.switch_default = std::make_shared<FrameSpec>(
                    parse_frame_spec_impl(sub_obj, depth + 1, true, active_defs, active_ref_stack, total_fields_count));
            }
        } else if (type == "repeat") {
            check_allowed_keys(fj,
                               {"name", "type", "description", "min_items", "max_items", "count_field", "length_field",
                                "item_fields", "item_ref"},
                               fctx);
            f.kind = FieldKind::Repeat;
            if (const auto* mn = fj.find("min_items")) {
                f.min_items = static_cast<size_t>(mn->as_uint());
            }
            if (const auto* mx = fj.find("max_items")) {
                f.max_items = static_cast<size_t>(mx->as_uint());
            }
            if (f.min_items > f.max_items) {
                throw std::runtime_error("repeat field min_items > max_items: " + f.name);
            }
            if (const auto* cf = fj.find("count_field")) {
                f.count_field = cf->as_string();
            }
            if (const auto* lf = fj.find("length_field")) {
                f.length_field = lf->as_string();
            }
            if (!f.count_field.empty() && !f.length_field.empty()) {
                throw std::runtime_error("repeat field cannot specify both 'count_field' and 'length_field': " +
                                         f.name);
            }
            const bool has_inline = fj.contains("item_fields");
            const bool has_ref = fj.contains("item_ref");
            if (has_inline == has_ref) {
                throw std::runtime_error("repeat field requires exactly one of 'item_fields' or 'item_ref': " + f.name);
            }
            Json sub_obj = Json::object();
            sub_obj["name"] = f.name + "_item";
            sub_obj["max_frame_size"] = spec.max_frame_size;
            if (has_inline) {
                sub_obj["fields"] = fj.at("item_fields");
                f.sub_spec = std::make_shared<FrameSpec>(parse_frame_spec_impl(sub_obj, depth + 1, false, active_defs,
                                                                               active_ref_stack, total_fields_count));
            } else {
                const std::string rname = fj.at("item_ref").as_string();
                if (!active_defs || !active_defs->contains(rname)) {
                    throw std::runtime_error("repeat 'item_ref' target '$defs." + rname +
                                             "' not found on field: " + f.name);
                }
                if (!active_ref_stack->insert(rname).second) {
                    throw std::runtime_error("cyclic $defs reference detected: " + rname);
                }
                sub_obj["fields"] = active_defs->at(rname);
                try {
                    f.sub_spec = std::make_shared<FrameSpec>(parse_frame_spec_impl(
                        sub_obj, depth + 1, false, active_defs, active_ref_stack, total_fields_count));
                } catch (...) {
                    active_ref_stack->erase(rname);
                    throw;
                }
                active_ref_stack->erase(rname);
                f.ref_name = rname;
            }
            if ((!f.count_field.empty() || f.max_items > 1) && !internal::is_prefix_self_delimited_spec(*f.sub_spec)) {
                throw std::runtime_error(
                    "repeat field '" + f.name +
                    "' item layout must be self-delimited (no unbounded trailing bytes/list/switch without "
                    "length_field)");
            }
        } else if (type == "struct") {
            check_allowed_keys(fj, {"name", "type", "description", "fields", "length_field"}, fctx);
            f.kind = FieldKind::Struct;
            if (const auto* lf = fj.find("length_field")) {
                f.length_field = lf->as_string();
            }
            Json sub_obj = Json::object();
            sub_obj["name"] = f.name;
            sub_obj["max_frame_size"] = spec.max_frame_size;
            sub_obj["fields"] = fj.at("fields");
            f.sub_spec = std::make_shared<FrameSpec>(
                parse_frame_spec_impl(sub_obj, depth + 1, false, active_defs, active_ref_stack, total_fields_count));
        } else if (type == "ref") {
            check_allowed_keys(fj, {"name", "type", "description", "ref", "length_field"}, fctx);
            f.kind = FieldKind::Struct;
            const std::string rname = fj.at("ref").as_string();
            if (!active_defs || !active_defs->contains(rname)) {
                throw std::runtime_error("ref target '$defs." + rname + "' not found on field: " + f.name);
            }
            if (!active_ref_stack->insert(rname).second) {
                throw std::runtime_error("cyclic $defs reference detected: " + rname);
            }
            if (const auto* lf = fj.find("length_field")) {
                f.length_field = lf->as_string();
            }
            Json sub_obj = Json::object();
            sub_obj["name"] = f.name;
            sub_obj["max_frame_size"] = spec.max_frame_size;
            sub_obj["fields"] = active_defs->at(rname);
            try {
                f.sub_spec = std::make_shared<FrameSpec>(parse_frame_spec_impl(sub_obj, depth + 1, false, active_defs,
                                                                               active_ref_stack, total_fields_count));
            } catch (...) {
                active_ref_stack->erase(rname);
                throw;
            }
            active_ref_stack->erase(rname);
            f.ref_name = rname;
        } else {
            throw std::runtime_error("unknown field type '" + type + "' on field: " + f.name);
        }

        spec.fields.push_back(std::move(f));
    }

    // Cross-field semantic validation
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        if (!f.length_field.empty()) {
            auto ref = spec.find_length_source(f.length_field);
            if (!ref.has_value() || ref->field_idx >= i) {
                throw std::runtime_error("length_field '" + f.length_field + "' must refer to an earlier field");
            }
            if (!ref->bit_part_idx.has_value()) {
                const auto lk = spec.fields[ref->field_idx].kind;
                if (!is_scalar_source_kind(lk)) {
                    throw std::runtime_error("length_field '" + f.length_field +
                                             "' must refer to a uint/length_of/count_of/varint/bitfield part");
                }
            }
        }
        if (!f.count_field.empty()) {
            auto ref = spec.find_length_source(f.count_field);
            if (!ref.has_value() || ref->field_idx >= i) {
                throw std::runtime_error("count_field '" + f.count_field + "' must refer to an earlier field");
            }
            if (!ref->bit_part_idx.has_value()) {
                const auto lk = spec.fields[ref->field_idx].kind;
                if (!is_scalar_source_kind(lk)) {
                    throw std::runtime_error("count_field '" + f.count_field +
                                             "' must refer to a uint/length_of/count_of/varint/bitfield part");
                }
            }
        }
        if (f.kind == FieldKind::Switch) {
            auto ref = spec.find_length_source(f.switch_discriminator);
            if (!ref.has_value() || ref->field_idx >= i) {
                throw std::runtime_error("switch discriminator '" + f.switch_discriminator +
                                         "' must refer to an earlier field");
            }
            uint64_t disc_cap = UINT64_MAX;
            if (!ref->bit_part_idx.has_value()) {
                const auto& df = spec.fields[ref->field_idx];
                if (!is_scalar_source_kind(df.kind)) {
                    throw std::runtime_error("switch discriminator '" + f.switch_discriminator +
                                             "' must refer to a uint/length_of/count_of/varint/bitfield part");
                }
                disc_cap = (df.kind == FieldKind::VarInt) ? varint_max_value(df.varint_encoding) : width_mask(df.width);
            } else {
                disc_cap = bit_mask(spec.fields[ref->field_idx].bit_parts[*ref->bit_part_idx].bits);
            }
            for (const auto& sc : f.switch_cases) {
                for (uint64_t wv : sc.when) {
                    check_uint_capacity(wv, disc_cap, "switch 'when' value", f.name);
                }
            }
        }
        if (f.kind == FieldKind::CountOf) {
            auto tidx = spec.find_field(f.targets[0]);
            if (!tidx.has_value()) {
                throw std::runtime_error("count_of target '" + f.targets[0] + "' not found for field: " + f.name);
            }
            const auto tk = spec.fields[*tidx].kind;
            if (tk != FieldKind::Repeat && tk != FieldKind::TlvList && tk != FieldKind::ChunkList) {
                throw std::runtime_error("count_of target '" + f.targets[0] +
                                         "' must be repeat, tlv_list, or chunk_list: " + f.name);
            }
        } else {
            for (const auto& t : f.targets) {
                if (!spec.find_field(t).has_value()) {
                    throw std::runtime_error("length_of target '" + t + "' not found for field: " + f.name);
                }
            }
        }
        if (f.kind == FieldKind::BitField) {
            for (const auto& bp : f.bit_parts) {
                if (!bp.length_of_target.empty() && !spec.find_field(bp.length_of_target).has_value()) {
                    throw std::runtime_error("bitfield part '" + bp.name +
                                             "' length_of target not found: " + bp.length_of_target);
                }
                if (!bp.count_of_target.empty()) {
                    auto tidx = spec.find_field(bp.count_of_target);
                    if (!tidx.has_value()) {
                        throw std::runtime_error("bitfield part '" + bp.name +
                                                 "' count_of target not found: " + bp.count_of_target);
                    }
                    const auto tk = spec.fields[*tidx].kind;
                    if (tk != FieldKind::Repeat && tk != FieldKind::TlvList && tk != FieldKind::ChunkList) {
                        throw std::runtime_error("bitfield part '" + bp.name +
                                                 "' count_of target must be repeat, tlv_list, or chunk_list");
                    }
                }
            }
        }
        if (f.kind == FieldKind::OffsetOf) {
            if (!spec.find_field(f.offset_target).has_value()) {
                throw std::runtime_error("offset_of target '" + f.offset_target + "' not found for field: " + f.name);
            }
            if (!f.offset_relative_to.empty() && !spec.find_field(f.offset_relative_to).has_value()) {
                throw std::runtime_error("offset_of relative_to '" + f.offset_relative_to +
                                         "' not found for field: " + f.name);
            }
        }
        if (f.kind == FieldKind::Align && f.alignment == 0) {
            throw std::runtime_error("align field '" + f.name + "' must have alignment >= 1");
        }
        if ((f.kind == FieldKind::LengthOf || f.kind == FieldKind::CountOf || f.kind == FieldKind::OffsetOf) &&
            (f.length_bias < -1048576 || f.length_bias > 1048576)) {
            throw std::runtime_error("bias out of range [-1048576, 1048576] on field: " + f.name);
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
        if (!is_self_delimited_field(f)) {
            for (size_t j = i + 1; j < spec.fields.size(); ++j) {
                if (!fixed_field_size(spec.fields[j]).has_value()) {
                    throw std::runtime_error("ambiguous grammar: unbounded field '" + f.name +
                                             "' followed by variable-length field '" + spec.fields[j].name +
                                             "'; add 'length_field' or 'count_field' to disambiguate");
                }
            }
        }
    }

    return spec;
}

} // namespace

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
    size_t total_fields_count = 0;
    auto spec = parse_frame_spec_impl(j, 0, false, nullptr, nullptr, total_fields_count);
    const size_t min_sz = min_encoded_size(spec);
    if (min_sz > spec.max_frame_size) {
        throw std::runtime_error("FrameSpec '" + spec.name + "' minimum encoded size (" + std::to_string(min_sz) +
                                 " bytes) exceeds max_frame_size (" + std::to_string(spec.max_frame_size) + " bytes)");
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

size_t min_encoded_size(const FrameSpec& spec) noexcept {
    auto sat_add = [](size_t a, size_t b) noexcept -> size_t {
        constexpr size_t kMax = std::numeric_limits<size_t>::max();
        return (b > kMax - a) ? kMax : (a + b);
    };
    auto sat_mul = [](size_t a, size_t b) noexcept -> size_t {
        constexpr size_t kMax = std::numeric_limits<size_t>::max();
        if (a == 0 || b == 0) {
            return 0;
        }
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
        case FieldKind::CountOf:
        case FieldKind::Checksum:
        case FieldKind::BitField:
            fmin = f.width;
            break;
        case FieldKind::LengthOf:
            fmin = (f.varint_encoding == VarIntEncoding::Fixed) ? f.width : 1;
            break;
        case FieldKind::VarInt:
            fmin = 1;
            break;
        case FieldKind::CString:
            fmin = sat_add(f.min_len, 1);
            break;
        case FieldKind::Bytes:
            fmin = f.min_len;
            break;
        case FieldKind::Align:
            fmin = 0;
            break;
        case FieldKind::OffsetOf:
            fmin = f.width;
            break;
        case FieldKind::JsonBlock:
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
        case FieldKind::Repeat: {
            const size_t item_min = f.sub_spec ? min_encoded_size(*f.sub_spec) : 0;
            fmin = sat_mul(f.min_items, item_min);
            break;
        }
        case FieldKind::Struct: {
            fmin = f.sub_spec ? min_encoded_size(*f.sub_spec) : 0;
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
                fmin = 0;
            }
            break;
        }
        }
        total = sat_add(total, fmin);
    }
    return total;
}

std::pair<int, const FrameSpec*> resolve_switch_branch(const FieldSpec& f, uint64_t disc_val) noexcept {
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

namespace internal {

bool is_self_delimited_field(const FieldSpec& f) noexcept {
    if (fixed_field_size(f).has_value()) {
        return true;
    }
    if (!f.length_field.empty()) {
        return true;
    }
    switch (f.kind) {
    case FieldKind::CString:
    case FieldKind::VarInt:
    case FieldKind::Align:
        return true;
    case FieldKind::Repeat:
        return !f.count_field.empty();
    case FieldKind::Struct:
        return f.sub_spec && is_prefix_self_delimited_spec(*f.sub_spec);
    case FieldKind::LengthOf:
        return true; // varint length_of is self-delimited
    case FieldKind::Switch:
        if (f.switch_cases.empty()) {
            return false;
        }
        for (const auto& sc : f.switch_cases) {
            if (sc.branch_spec && !is_prefix_self_delimited_spec(*sc.branch_spec)) {
                return false;
            }
        }
        if (f.switch_default && !is_prefix_self_delimited_spec(*f.switch_default)) {
            return false;
        }
        return true;
    default:
        return false;
    }
}

bool is_prefix_self_delimited_spec(const FrameSpec& spec) noexcept {
    for (const auto& f : spec.fields) {
        if (!is_self_delimited_field(f)) {
            return false;
        }
    }
    return !spec.fields.empty();
}

std::shared_ptr<const CompiledSpec> CompiledSpec::compile(FrameSpec spec_in) {
    auto plan = std::make_shared<CompiledSpec>();
    plan->spec = std::move(spec_in);
    const auto& spec = plan->spec;
    const size_t n = spec.fields.size();
    plan->fields.resize(n);
    plan->is_discriminator_field.assign(n, 0);

    for (size_t i = 0; i < n; ++i) {
        const auto& f = spec.fields[i];
        auto& cf = plan->fields[i];

        // Trailing fixed size (only up to first non-fixed field after i).
        size_t tail = 0;
        for (size_t j = i + 1; j < n; ++j) {
            auto sz = fixed_field_size(spec.fields[j]);
            if (!sz.has_value()) {
                break;
            }
            tail += *sz;
        }
        cf.trailing_fixed_bytes = tail;

        // Length source binding
        if (!f.length_field.empty()) {
            if (auto ref = spec.find_length_source(f.length_field); ref && ref->field_idx < i) {
                cf.length_source_field = static_cast<int>(ref->field_idx);
                cf.length_source_bit_part = ref->bit_part_idx ? static_cast<int>(*ref->bit_part_idx) : -1;
            }
        }

        // Count source binding (Repeat)
        if (!f.count_field.empty()) {
            if (auto ref = spec.find_length_source(f.count_field); ref && ref->field_idx < i) {
                cf.count_source_field = static_cast<int>(ref->field_idx);
                cf.count_source_bit_part = ref->bit_part_idx ? static_cast<int>(*ref->bit_part_idx) : -1;
            }
        }

        // LengthOf targets & varint flag
        if (f.kind == FieldKind::LengthOf) {
            if (f.varint_encoding != VarIntEncoding::Fixed) {
                plan->has_varint_length_of = true;
            }
            for (const auto& t : f.targets) {
                if (auto tidx = spec.find_field(t)) {
                    cf.length_targets.push_back(*tidx);
                }
            }
        }

        // CountOf target
        if (f.kind == FieldKind::CountOf && !f.targets.empty()) {
            if (auto tidx = spec.find_field(f.targets[0])) {
                cf.count_target_field = static_cast<int>(*tidx);
            }
        }

        // Repeat item / Struct sub-plan
        if ((f.kind == FieldKind::Repeat || f.kind == FieldKind::Struct) && f.sub_spec) {
            cf.sub_plan = CompiledSpec::compile(*f.sub_spec);
        }

        // BitField length_of / count_of targets & mutable parts
        if (f.kind == FieldKind::BitField) {
            cf.bit_part_length_targets.assign(f.bit_parts.size(), -1);
            cf.bit_part_count_targets.assign(f.bit_parts.size(), -1);
            for (size_t p = 0; p < f.bit_parts.size(); ++p) {
                const auto& bp = f.bit_parts[p];
                if (!bp.length_of_target.empty()) {
                    cf.has_bit_length_parts = true;
                    if (auto tidx = spec.find_field(bp.length_of_target)) {
                        cf.bit_part_length_targets[p] = static_cast<int>(*tidx);
                    }
                } else if (!bp.count_of_target.empty()) {
                    cf.has_bit_count_parts = true;
                    if (auto tidx = spec.find_field(bp.count_of_target)) {
                        cf.bit_part_count_targets[p] = static_cast<int>(*tidx);
                    }
                } else if (!bp.has_const) {
                    cf.mutable_bit_parts.push_back(p);
                }
            }
            if (!cf.mutable_bit_parts.empty()) {
                plan->mutable_fields.push_back(i);
            }
            if (cf.has_bit_length_parts || cf.has_bit_count_parts) {
                plan->pass2_fields.push_back(i);
            }
        } else if (f.kind == FieldKind::LengthOf || f.kind == FieldKind::CountOf) {
            plan->pass2_fields.push_back(i);
        } else if (f.kind == FieldKind::OffsetOf) {
            if (auto tidx = spec.find_field(f.offset_target)) {
                cf.offset_target_idx = static_cast<int>(*tidx);
            }
            if (!f.offset_relative_to.empty()) {
                if (auto bidx = spec.find_field(f.offset_relative_to)) {
                    cf.offset_base_idx = static_cast<int>(*bidx);
                }
            }
            plan->pass2_fields.push_back(i);
        } else if (f.kind == FieldKind::Align) {
            if (plan->has_varint_length_of) {
                throw std::runtime_error("align field '" + f.name + "' cannot follow a varint length_of");
            }
        } else if (f.kind == FieldKind::Checksum) {
            plan->pass3_checksum_fields.push_back(i);
        } else if (f.kind == FieldKind::UInt || f.kind == FieldKind::Bytes || f.kind == FieldKind::CString ||
                   f.kind == FieldKind::VarInt || f.kind == FieldKind::TlvList || f.kind == FieldKind::ChunkList ||
                   f.kind == FieldKind::Switch || f.kind == FieldKind::Repeat || f.kind == FieldKind::JsonBlock) {
            plan->mutable_fields.push_back(i);
        } else if (f.kind == FieldKind::Struct) {
            if (cf.sub_plan && !cf.sub_plan->mutable_fields.empty()) {
                plan->mutable_fields.push_back(i);
            }
        }

        // Checksum field range
        if (f.kind == FieldKind::OffsetOf) {
            if (!spec.find_field(f.offset_target).has_value()) {
                throw std::runtime_error("offset_of target '" + f.offset_target + "' not found for field: " + f.name);
            }
            if (!f.offset_relative_to.empty() && !spec.find_field(f.offset_relative_to).has_value()) {
                throw std::runtime_error("offset_of relative_to '" + f.offset_relative_to +
                                         "' not found for field: " + f.name);
            }
        }
        if (f.kind == FieldKind::Align && f.alignment == 0) {
            throw std::runtime_error("align field '" + f.name + "' must have alignment >= 1");
        }
        if ((f.kind == FieldKind::LengthOf || f.kind == FieldKind::CountOf || f.kind == FieldKind::OffsetOf) &&
            (f.length_bias < -1048576 || f.length_bias > 1048576)) {
            throw std::runtime_error("bias out of range [-1048576, 1048576] on field: " + f.name);
        }
        if (f.kind == FieldKind::Checksum) {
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
            if (start_idx <= end_idx && end_idx < n) {
                cf.checksum_start_idx = static_cast<int>(start_idx);
                cf.checksum_end_idx = static_cast<int>(end_idx);
            }
        }

        // Switch discriminator, lookup table, and recursively compiled branch plans
        if (f.kind == FieldKind::Switch) {
            plan->switch_fields.push_back(i);
            uint64_t disc_cap = UINT64_MAX;
            if (auto ref = spec.find_length_source(f.switch_discriminator); ref && ref->field_idx < i) {
                cf.switch_source_field = static_cast<int>(ref->field_idx);
                cf.switch_source_bit_part = ref->bit_part_idx ? static_cast<int>(*ref->bit_part_idx) : -1;
                plan->is_discriminator_field[ref->field_idx] = 1;
                if (ref->bit_part_idx) {
                    disc_cap = bit_mask(spec.fields[ref->field_idx].bit_parts[*ref->bit_part_idx].bits);
                } else if (spec.fields[ref->field_idx].kind == FieldKind::VarInt) {
                    disc_cap = varint_max_value(spec.fields[ref->field_idx].varint_encoding);
                } else {
                    disc_cap = width_mask(spec.fields[ref->field_idx].width);
                }
            }
            cf.switch_case_plans.reserve(f.switch_cases.size());
            for (const auto& sc : f.switch_cases) {
                if (sc.branch_spec) {
                    cf.switch_case_plans.push_back(CompiledSpec::compile(*sc.branch_spec));
                } else {
                    cf.switch_case_plans.push_back(nullptr);
                }
            }
            if (f.switch_default) {
                cf.switch_default_plan = CompiledSpec::compile(*f.switch_default);
            }
            if (disc_cap <= 255U && f.switch_cases.size() <= 32767U) {
                const int16_t fallback_idx =
                    cf.switch_default_plan ? static_cast<int16_t>(-1) : static_cast<int16_t>(-2);
                cf.switch_lookup.assign(static_cast<size_t>(disc_cap + 1U), fallback_idx);
                for (size_t c = 0; c < f.switch_cases.size(); ++c) {
                    for (uint64_t wv : f.switch_cases[c].when) {
                        if (wv <= disc_cap) {
                            cf.switch_lookup[static_cast<size_t>(wv)] = static_cast<int16_t>(c);
                        }
                    }
                }
            }
        }
    }

    // Mark fields safe for zero-allocation in-place mutation (length-preserving, non-discriminator, non-constraint).
    std::vector<uint8_t> is_constraint_field(n, 0);
    for (size_t i = 0; i < n; ++i) {
        const auto& cf = plan->fields[i];
        if (cf.length_source_field >= 0 && static_cast<size_t>(cf.length_source_field) < n) {
            is_constraint_field[static_cast<size_t>(cf.length_source_field)] = 1;
        }
        if (cf.count_source_field >= 0 && static_cast<size_t>(cf.count_source_field) < n) {
            is_constraint_field[static_cast<size_t>(cf.count_source_field)] = 1;
        }
    }
    for (size_t i = 0; i < n; ++i) {
        const auto& f = spec.fields[i];
        auto& cf = plan->fields[i];
        const bool is_disc = (plan->is_discriminator_field[i] != 0);
        const bool is_constrained = (is_constraint_field[i] != 0);
        if (f.kind == FieldKind::UInt && !is_disc && !is_constrained) {
            cf.is_inplace_safe = true;
            plan->has_inplace_safe = true;
        } else if (f.kind == FieldKind::BitField && !is_disc && !is_constrained && !cf.mutable_bit_parts.empty()) {
            cf.is_inplace_safe = true;
            plan->has_inplace_safe = true;
        } else if (f.kind == FieldKind::Bytes || f.kind == FieldKind::CString) {
            cf.is_inplace_safe = true;
            plan->has_inplace_safe = true;
        } else if (f.kind == FieldKind::Struct && cf.sub_plan && cf.sub_plan->has_inplace_safe) {
            plan->has_inplace_safe = true;
        } else if (f.kind == FieldKind::Repeat && cf.sub_plan && cf.sub_plan->has_inplace_safe) {
            plan->has_inplace_safe = true;
        } else if (f.kind == FieldKind::TlvList || f.kind == FieldKind::ChunkList) {
            plan->has_inplace_safe = true;
        } else if (f.kind == FieldKind::Switch) {
            for (const auto& scp : cf.switch_case_plans) {
                if (scp && scp->has_inplace_safe) {
                    plan->has_inplace_safe = true;
                    break;
                }
            }
            if (!plan->has_inplace_safe && cf.switch_default_plan && cf.switch_default_plan->has_inplace_safe) {
                plan->has_inplace_safe = true;
            }
        }
    }

    // Propagate length_align_step from single-target LengthOf fields with scale_div > 1.
    for (size_t i = 0; i < n; ++i) {
        const auto& sf = spec.fields[i];
        const auto& scf = plan->fields[i];
        if (sf.kind == FieldKind::LengthOf && sf.scale_div > 1 && scf.length_targets.size() == 1) {
            const size_t tidx = scf.length_targets[0];
            if (tidx < n) {
                const uint32_t cur = plan->fields[tidx].length_align_step;
                const uint64_t g = std::gcd(cur, sf.scale_div);
                const uint64_t l = (static_cast<uint64_t>(cur) / g) * sf.scale_div;
                if (l > 0 && l <= 4096) {
                    plan->fields[tidx].length_align_step = static_cast<uint32_t>(l);
                }
            }
        }
    }

    // Precompute checksum cover masks (bit k set when pass3_checksum_fields[k] covers field i).
    for (size_t k = 0; k < plan->pass3_checksum_fields.size() && k < 64; ++k) {
        const size_t cidx = plan->pass3_checksum_fields[k];
        const auto& ccf = plan->fields[cidx];
        if (ccf.checksum_start_idx < 0 || ccf.checksum_end_idx < 0) {
            continue;
        }
        const size_t s = static_cast<size_t>(ccf.checksum_start_idx);
        const size_t e = static_cast<size_t>(ccf.checksum_end_idx);
        for (size_t i = s; i <= e && i < n; ++i) {
            plan->fields[i].checksum_cover_mask |= (uint64_t{1} << k);
        }
    }

    // Assign dense global_field_id values across this plan and nested sub-plans (for OH-CRA attribution).
    auto assign_ids = [](auto&& self, CompiledSpec& cur, std::vector<std::string>& names,
                         const std::string& prefix) -> void {
        for (size_t i = 0; i < cur.spec.fields.size(); ++i) {
            auto& f = cur.spec.fields[i];
            auto& cf = cur.fields[i];
            const std::string full = prefix.empty() ? f.name : (prefix + "." + f.name);
            if (names.size() < 65000U) {
                cf.global_field_id = static_cast<uint16_t>(names.size());
                names.push_back(full);
            } else {
                cf.global_field_id = 0;
            }
            if (cf.sub_plan) {
                self(self, const_cast<CompiledSpec&>(*cf.sub_plan), names, full);
            }
            for (auto& scp : cf.switch_case_plans) {
                if (scp) {
                    self(self, const_cast<CompiledSpec&>(*scp), names, full);
                }
            }
            if (cf.switch_default_plan) {
                self(self, const_cast<CompiledSpec&>(*cf.switch_default_plan), names, full);
            }
        }
    };
    // Compile session mode frame plans and cross-frame bindings when mode == Session.
    if (spec.mode == FrameMode::Session) {
        std::unordered_map<std::string, size_t> frame_idx_by_name;
        for (size_t k = 0; k < spec.session_frames.size(); ++k) {
            frame_idx_by_name[spec.session_frames[k].first] = k;
            plan->session_frame_plans.push_back(CompiledSpec::compile(*spec.session_frames[k].second));
        }
        for (const auto& nm : spec.session_initial) {
            auto it = frame_idx_by_name.find(nm);
            if (it == frame_idx_by_name.end()) {
                throw std::runtime_error("session sequence initial references unknown frame: " + nm);
            }
            plan->session_initial_indices.push_back(it->second);
        }
        for (const auto& b : spec.session_bindings) {
            auto it_to = frame_idx_by_name.find(b.to_frame);
            auto it_fr = frame_idx_by_name.find(b.from_frame);
            if (it_to == frame_idx_by_name.end() || it_fr == frame_idx_by_name.end()) {
                throw std::runtime_error("session binding references unknown frame");
            }
            auto f_to = spec.session_frames[it_to->second].second->find_field(b.to_field);
            auto f_fr = spec.session_frames[it_fr->second].second->find_field(b.from_field);
            if (!f_to || !f_fr) {
                throw std::runtime_error("session binding references unknown field");
            }
            plan->session_compiled_bindings.push_back({it_to->second, *f_to, it_fr->second, *f_fr});
        }
    }

    plan->global_field_names.clear();
    assign_ids(assign_ids, *plan, plan->global_field_names, "");

    return plan;
}

std::string resolve_builtin_spec_path(std::string_view name_or_path) {
    namespace fs = std::filesystem;
    if (name_or_path.empty()) {
        return "";
    }
    std::error_code ec;
    const fs::path direct(name_or_path);
    if (fs::exists(direct, ec) && fs::is_regular_file(direct, ec)) {
        return std::string(name_or_path);
    }
    auto norm = [](std::string_view s) {
        std::string r(s);
        for (char& c : r) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (c == '-') {
                c = '_';
            }
        }
        return r;
    };
    const std::string target = norm(name_or_path);

    std::vector<fs::path> spec_roots;
    if (const char* env_dir = std::getenv("MUTFORGE_SPECS_DIR"); env_dir && *env_dir) {
        spec_roots.emplace_back(env_dir);
    }
    {
        fs::path exe_dir;
#ifdef __APPLE__
        char buf[4096];
        uint32_t sz = sizeof(buf);
        if (_NSGetExecutablePath(buf, &sz) == 0) {
            exe_dir = fs::path(buf).parent_path();
        }
#else
        char buf[4096];
        const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
        if (n > 0) {
            buf[n] = '\0';
            exe_dir = fs::path(buf).parent_path();
        }
#endif
        if (!exe_dir.empty()) {
            spec_roots.push_back((exe_dir / ".." / "share" / "mutforge" / "specs").lexically_normal());
            spec_roots.push_back((exe_dir / "specs").lexically_normal());
        }
    }
    spec_roots.emplace_back("/usr/local/share/mutforge/specs");
    if (const char* home = std::getenv("HOME"); home && *home) {
        spec_roots.push_back(fs::path(home) / ".local" / "share" / "mutforge" / "specs");
    }
#ifdef MUTFORGE_SOURCE_DIR
    spec_roots.push_back(fs::path(MUTFORGE_SOURCE_DIR) / "specs");
#endif

    constexpr std::string_view kSuffix = ".spec.json";
    for (const auto& root : spec_roots) {
        std::error_code dec;
        if (!fs::exists(root, dec) || !fs::is_directory(root, dec)) {
            continue;
        }
        for (const auto& entry : fs::recursive_directory_iterator(root, dec)) {
            if (!entry.is_regular_file()) {
                continue;
            }
            const std::string fname = entry.path().filename().string();
            if (fname.size() <= kSuffix.size() ||
                fname.compare(fname.size() - kSuffix.size(), kSuffix.size(), kSuffix) != 0) {
                continue;
            }
            const std::string short_name = fname.substr(0, fname.size() - kSuffix.size());
            const fs::path rel = fs::relative(entry.path().parent_path(), root, dec);
            const std::string cat = rel.empty() || rel == "." ? "general" : rel.generic_string();
            if (norm(short_name) == target || norm(cat + "/" + short_name) == target) {
                return entry.path().string();
            }
        }
    }
    return std::string(name_or_path);
}

} // namespace internal

} // namespace mutforge
