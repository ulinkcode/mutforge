#include "cli_common.hpp"

#include <mutforge/frame_spec.hpp>
#include <mutforge/json.hpp>
#include <mutforge/proto_extract.hpp>

#include <algorithm>
#include <iostream>
#include <optional>
#include <sstream>
#include <unordered_set>

namespace mutforge::cli {

namespace {

void print_draft_help() {
    std::cout << "Usage: mutforge draft <source.c> [options]\n\n"
              << "Scaffold an editable FrameSpec skeleton from a C/C++ struct extracted via Clang AST.\n"
              << "Scalar integers and fixed byte arrays are mapped to FrameSpec fields; a trailing\n"
              << "`payload` bytes field is appended. Review magic constants, endianness, length_of\n"
              << "bindings, and checksums before fuzzing.\n\n"
              << "Options:\n"
              << "  --struct <Name>           Struct name to scaffold (default: first non-empty struct)\n"
              << "  --endian <be|le>          Default endianness for multi-byte integers (default: be)\n"
              << "  --no-payload              Do not append a trailing variable-length `payload` field\n"
              << "  --compile-db <file>       Load include/define flags from compile_commands.json\n"
              << "  --arg <clang_flag>        Pass extra compiler flag to clang (repeatable)\n"
              << "  -o, --out <spec.json>     Write FrameSpec draft to file instead of stdout\n"
              << "  -h, --help                Show this help\n";
}

struct DraftFieldMapping {
    Json field_json;
    std::string note;
};

std::optional<std::pair<std::string, size_t>> parse_fixed_array_type(const std::string& type_str) {
    const size_t lb = type_str.rfind('[');
    const size_t rb = type_str.rfind(']');
    if (lb == std::string::npos || rb == std::string::npos || rb <= lb + 1) {
        return std::nullopt;
    }
    const std::string count_s = trim_copy(std::string_view(type_str).substr(lb + 1, rb - lb - 1));
    size_t pos = 0;
    unsigned long long n = 0;
    try {
        n = std::stoull(count_s, &pos, 10);
    } catch (const std::exception&) {
        return std::nullopt;
    }
    if (pos != count_s.size() || n == 0 || n > 65536) {
        return std::nullopt;
    }
    return std::make_pair(trim_copy(std::string_view(type_str).substr(0, lb)), static_cast<size_t>(n));
}

size_t scalar_type_bytes(const std::string& t_in) {
    std::string t = to_lower_copy(trim_copy(t_in));
    for (const char* q : {"const ", "volatile "}) {
        while (t.rfind(q, 0) == 0) {
            t = trim_copy(std::string_view(t).substr(std::string_view(q).size()));
        }
    }
    if (t == "uint8_t" || t == "int8_t" || t == "unsigned char" || t == "signed char" || t == "char" || t == "_bool" ||
        t == "bool") {
        return 1;
    }
    if (t == "uint16_t" || t == "int16_t" || t == "unsigned short" || t == "short" || t == "short int" ||
        t == "unsigned short int") {
        return 2;
    }
    if (t == "uint32_t" || t == "int32_t" || t == "unsigned int" || t == "int" || t == "unsigned") {
        return 4;
    }
    if (t == "uint64_t" || t == "int64_t" || t == "unsigned long" || t == "long" || t == "unsigned long long" ||
        t == "long long" || t == "size_t" || t == "ssize_t") {
        return 8;
    }
    return 0;
}

DraftFieldMapping map_ir_field(const FieldIR& f, const std::string& endian, size_t& out_size, size_t& out_align) {
    DraftFieldMapping m;
    Json obj = Json::object();
    obj["name"] = f.name;
    const std::string& type_for_size = !f.desugared_type.empty() ? f.desugared_type : f.type;
    const std::string lname = to_lower_copy(f.name);
    out_size = 0;
    out_align = 1;

    if (type_for_size.find('*') != std::string::npos) {
        obj["type"] = "u64";
        obj["endian"] = endian;
        out_size = 8;
        out_align = 8;
        m.note = "WARNING: field '" + f.name + "' is a pointer (" + f.type +
                 ") — pointers are not wire data; replace with inline length_of/bytes";
        m.field_json = std::move(obj);
        return m;
    }

    if (auto arr = parse_fixed_array_type(type_for_size)) {
        const size_t elem_sz = scalar_type_bytes(arr->first);
        const size_t total_bytes = elem_sz > 0 ? arr->second * elem_sz : arr->second;
        obj["type"] = "bytes";
        obj["min_len"] = total_bytes;
        obj["max_len"] = total_bytes;
        out_size = total_bytes;
        out_align = elem_sz > 0 ? elem_sz : 1;
        if (lname.find("magic") != std::string::npos || lname.find("sig") != std::string::npos) {
            m.note = "field '" + f.name + "' looks like a magic/signature: consider replacing with const_bytes";
        } else if (elem_sz == 0) {
            m.note = "WARNING: field '" + f.name + "' (" + f.type + ") has non-scalar element type; verify wire layout";
        }
        m.field_json = std::move(obj);
        return m;
    }

    size_t sz = scalar_type_bytes(type_for_size);
    if (sz == 0) {
        sz = scalar_type_bytes(f.type);
    }
    if (sz == 1) {
        obj["type"] = "u8";
        out_size = 1;
        out_align = 1;
    } else if (sz == 2) {
        obj["type"] = "u16";
        obj["endian"] = endian;
        out_size = 2;
        out_align = 2;
    } else if (sz == 4) {
        obj["type"] = "u32";
        obj["endian"] = endian;
        out_size = 4;
        out_align = 4;
    } else if (sz == 8) {
        obj["type"] = "u64";
        obj["endian"] = endian;
        out_size = 8;
        out_align = 8;
    } else {
        obj["type"] = "bytes";
        obj["min_len"] = 4;
        obj["max_len"] = 4;
        out_size = 4;
        out_align = 4;
        m.note = "WARNING: field '" + f.name + "' has nested/non-scalar type '" + f.type +
                 "' -> placeholder 4-byte field (manually expand nested struct/union)";
    }

    if (m.note.empty()) {
        if (lname.find("magic") != std::string::npos || lname.find("sig") != std::string::npos) {
            m.note = "field '" + f.name + "' looks like a magic value: consider const_bytes or fixed min/max";
        } else if (lname.find("len") != std::string::npos || lname.find("size") != std::string::npos) {
            m.note = "field '" + f.name + "' looks like a length field: consider converting to length_of";
        } else if (lname.find("crc") != std::string::npos || lname.find("csum") != std::string::npos ||
                   lname.find("checksum") != std::string::npos) {
            m.note = "field '" + f.name + "' looks like a checksum: consider converting to checksum";
        }
    }
    m.field_json = std::move(obj);
    return m;
}

} // namespace

int cmd_draft(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_draft_help();
        return 0;
    }
    if (args.empty() || (!args[0].empty() && args[0][0] == '-')) {
        throw CliUsageError("draft requires <source.c> (see `mutforge draft --help`)");
    }
    const std::string src = args[0];
    std::string struct_name;
    std::string endian = "be";
    std::string compile_db;
    std::string out_path;
    bool append_payload = true;
    bool json_output = false;
    std::vector<std::string> clang_args;

    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "--struct") {
            struct_name = require_value(args, i, "--struct");
        } else if (args[i] == "--endian") {
            endian = require_value(args, i, "--endian");
        } else if (args[i] == "--no-payload") {
            append_payload = false;
        } else if (args[i] == "--compile-db") {
            compile_db = require_value(args, i, "--compile-db");
        } else if (args[i] == "--arg") {
            clang_args.push_back(require_value(args, i, "--arg"));
        } else if (args[i] == "-o" || args[i] == "--out") {
            out_path = require_value(args, i, args[i]);
        } else if (args[i] == "--json") {
            json_output = true;
        } else {
            throw CliUsageError("unknown option for draft: " + args[i]);
        }
    }
    if (endian != "be" && endian != "le") {
        throw CliUsageError("--endian must be 'be' or 'le'");
    }

    auto ir = extract_protocol_ir(src, "", clang_args, compile_db);
    const StructIR* chosen = nullptr;
    if (!struct_name.empty()) {
        for (const auto& s : ir.structs) {
            if (s.name == struct_name) {
                chosen = &s;
                break;
            }
        }
        if (!chosen) {
            std::ostringstream oss;
            oss << "struct '" << struct_name << "' not found in " << src;
            if (!ir.structs.empty()) {
                oss << "; available structs:";
                for (const auto& s : ir.structs) {
                    if (!s.name.empty()) {
                        oss << " " << s.name;
                    }
                }
            }
            throw std::runtime_error(oss.str());
        }
    } else {
        for (const auto& s : ir.structs) {
            if (!s.fields.empty()) {
                chosen = &s;
                break;
            }
        }
        if (!chosen) {
            throw std::runtime_error("no non-empty structs found in " + src +
                                     " (run `mutforge extract` to inspect AST IR)");
        }
    }

    Json spec = Json::object();
    spec["name"] = chosen->name.empty() ? "draft_protocol" : to_lower_copy(chosen->name);
    spec["description"] =
        "Draft FrameSpec scaffolded from " + std::string(chosen->is_packed ? "packed " : "UNPACKED ") + chosen->tag +
        " " + chosen->name + " in " + src +
        " (wire-order skeleton; verify host padding, bitfield bit order, endianness, magic, length_of, checksums)";
    spec["max_frame_size"] = 4096;

    Json fields = Json::array();
    std::vector<std::string> notes;
    std::unordered_set<std::string> used_names;
    size_t host_offset = 0;
    size_t max_align = 1;
    size_t bf_group_idx = 0;

    if (chosen->tag == "union") {
        notes.push_back("WARNING: '" + chosen->name +
                        "' is a C union, not a sequential struct — model alternatives with `switch` instead");
    }

    for (size_t fi = 0; fi < chosen->fields.size();) {
        const auto& f = chosen->fields[fi];
        if (f.is_bitfield && f.bit_width > 0) {
            const std::string& base_ty = !f.desugared_type.empty() ? f.desugared_type : f.type;
            size_t storage_bytes = scalar_type_bytes(base_ty);
            if (storage_bytes == 0) {
                storage_bytes = 4;
            }
            const size_t storage_bits = storage_bytes * 8;
            size_t total_bits = 0;
            bool mixed_storage = false;
            bool has_anonymous = false;
            Json parts = Json::array();
            while (fi < chosen->fields.size() && chosen->fields[fi].is_bitfield && chosen->fields[fi].bit_width > 0) {
                const auto& bf = chosen->fields[fi];
                const std::string& cur_ty = !bf.desugared_type.empty() ? bf.desugared_type : bf.type;
                const size_t cur_bytes = scalar_type_bytes(cur_ty);
                if (cur_bytes != 0 && cur_bytes != storage_bytes) {
                    mixed_storage = true;
                    break;
                }
                if (total_bits + bf.bit_width > storage_bits) {
                    break;
                }
                if (bf.name.empty()) {
                    has_anonymous = true;
                }
                std::string pname = bf.name.empty() ? ("anon_bits_" + std::to_string(fi)) : bf.name;
                while (!used_names.insert(pname).second) {
                    pname += "_" + std::to_string(fi);
                }
                Json pj = Json::object();
                pj["name"] = pname;
                pj["bits"] = bf.bit_width;
                parts.as_array().push_back(std::move(pj));
                total_bits += bf.bit_width;
                ++fi;
                if (total_bits == storage_bits) {
                    break;
                }
            }
            const size_t width_bytes = storage_bytes;
            if (total_bits < width_bytes * 8) {
                Json pad = Json::object();
                std::string pad_name = "bf_pad_" + std::to_string(bf_group_idx);
                used_names.insert(pad_name);
                pad["name"] = pad_name;
                pad["bits"] = width_bytes * 8 - total_bits;
                parts.as_array().push_back(std::move(pad));
            }
            std::string grp_name = "bitfield_" + std::to_string(bf_group_idx++);
            while (!used_names.insert(grp_name).second) {
                grp_name += "_x";
            }
            if (!chosen->is_packed && width_bytes > 1 && (host_offset % width_bytes) != 0) {
                const size_t pad = width_bytes - (host_offset % width_bytes);
                notes.push_back("WARNING: unpacked struct '" + chosen->name + "' has " + std::to_string(pad) +
                                "-byte C host alignment padding before bitfield group '" + grp_name + "'");
                host_offset += pad;
            }
            Json bfj = Json::object();
            bfj["name"] = grp_name;
            bfj["type"] = "bitfield";
            bfj["width"] = width_bytes;
            if (width_bytes > 1) {
                bfj["endian"] = endian;
            }
            bfj["parts"] = std::move(parts);
            fields.as_array().push_back(std::move(bfj));
            notes.push_back("WARNING: grouped C bitfields into '" + grp_name + "' (" + std::to_string(width_bytes) +
                            "B storage unit from '" + base_ty +
                            "') — C bitfield MSB/LSB order and packing are compiler/ABI-dependent; verify against wire "
                            "captures");
            if (mixed_storage) {
                notes.push_back("WARNING: consecutive C bitfields in '" + chosen->name +
                                "' mix underlying storage types — verify exact byte boundaries");
            }
            if (has_anonymous) {
                notes.push_back("WARNING: struct '" + chosen->name +
                                "' contains anonymous C bitfield padding — verify wire bits");
            }
            host_offset += width_bytes;
            max_align = std::max(max_align, width_bytes);
            continue;
        }
        if (f.is_bitfield && f.bit_width == 0) {
            const std::string& base_ty = !f.desugared_type.empty() ? f.desugared_type : f.type;
            size_t align_bytes = scalar_type_bytes(base_ty);
            if (align_bytes == 0) {
                align_bytes = 4;
            }
            if (!chosen->is_packed && align_bytes > 1 && (host_offset % align_bytes) != 0) {
                host_offset += align_bytes - (host_offset % align_bytes);
            }
            max_align = std::max(max_align, align_bytes);
            notes.push_back("WARNING: struct '" + chosen->name + "' contains zero-width bitfield alignment barrier ('" +
                            base_ty + " : 0') — verify wire byte boundary");
            ++fi;
            continue;
        }

        ++fi;
        if (f.name.empty()) {
            notes.push_back("WARNING: struct '" + chosen->name + "' contains unnamed/anonymous field ('" + f.type +
                            "') — skipped; manually model nested fields");
            continue;
        }
        if (!used_names.insert(f.name).second) {
            continue;
        }
        size_t fsize = 0;
        size_t falign = 1;
        auto mapped = map_ir_field(f, endian, fsize, falign);
        if (!chosen->is_packed && falign > 1 && (host_offset % falign) != 0) {
            const size_t pad = falign - (host_offset % falign);
            notes.push_back("WARNING: unpacked struct '" + chosen->name + "' has " + std::to_string(pad) +
                            "-byte C host alignment padding before '" + f.name + "' (wire spec omits host padding)");
            host_offset += pad;
        }
        host_offset += fsize;
        max_align = std::max(max_align, falign);
        fields.as_array().push_back(std::move(mapped.field_json));
        if (!mapped.note.empty()) {
            notes.push_back(std::move(mapped.note));
        }
    }
    if (!chosen->is_packed && max_align > 1 && (host_offset % max_align) != 0) {
        const size_t tail_pad = max_align - (host_offset % max_align);
        notes.push_back("WARNING: unpacked struct '" + chosen->name + "' has " + std::to_string(tail_pad) +
                        "-byte trailing C host padding (sizeof != packed wire size)");
    }
    if (!chosen->is_packed) {
        notes.insert(notes.begin(),
                     "WARNING: struct '" + chosen->name +
                         "' is NOT marked packed — draft assumes contiguous wire fields, NOT C in-memory layout");
    }

    if (append_payload && used_names.find("payload") == used_names.end()) {
        Json payload = Json::object();
        payload["name"] = "payload";
        payload["type"] = "bytes";
        payload["min_len"] = 0;
        payload["max_len"] = 256;
        fields.as_array().push_back(std::move(payload));
    }
    spec["fields"] = std::move(fields);

    (void)FrameSpec::from_json(spec);

    const std::string out_txt = spec.dump(2) + "\n";
    if (!out_path.empty()) {
        write_text_file(out_path, out_txt);
        if (json_output) {
            Json j = Json::object();
            j["ok"] = true;
            j["struct"] = chosen->name;
            j["out_path"] = out_path;
            Json notes_arr = Json::array();
            for (const auto& n : notes) {
                notes_arr.as_array().push_back(n);
            }
            j["notes"] = std::move(notes_arr);
            std::cout << j.dump(2) << "\n";
        } else {
            std::cerr << "[mutforge] wrote draft FrameSpec for struct '" << chosen->name << "' to " << out_path << "\n";
        }
    } else {
        std::cout << out_txt;
    }
    if (!notes.empty() && !(json_output && !out_path.empty())) {
        std::cerr << "[mutforge] review TODOs for drafted spec:\n";
        for (const auto& n : notes) {
            std::cerr << "  - " << n << "\n";
        }
    }
    return 0;
}

} // namespace mutforge::cli
