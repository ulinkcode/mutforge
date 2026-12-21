#include <mutforge/checksum.hpp>
#include <mutforge/cov_frontier.hpp>
#include <mutforge/crash_prover.hpp>
#include <mutforge/frame_spec.hpp>
#include <mutforge/json.hpp>
#include <mutforge/mutator.hpp>
#include <mutforge/process.hpp>
#include <mutforge/proto_extract.hpp>

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace fs = std::filesystem;
using namespace mutforge;

namespace {

struct CliUsageError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

constexpr int64_t kMaxSeedCount = 100000;

bool has_help_flag(const std::vector<std::string>& args) {
    for (const auto& a : args) {
        if (a == "-h" || a == "--help")
            return true;
    }
    return false;
}

const std::string& require_value(const std::vector<std::string>& args, size_t& i, std::string_view opt) {
    if (i + 1 >= args.size()) {
        throw CliUsageError("missing value for option: " + std::string(opt));
    }
    return args[++i];
}

int64_t parse_int_strict(const std::string& s, std::string_view opt, int64_t min_val, int64_t max_val) {
    if (s.empty()) {
        throw CliUsageError("empty integer value for " + std::string(opt));
    }
    size_t pos = 0;
    long long v = 0;
    try {
        v = std::stoll(s, &pos, 10);
    } catch (const std::exception&) {
        throw CliUsageError("invalid integer for " + std::string(opt) + ": " + s);
    }
    if (pos != s.size()) {
        throw CliUsageError("invalid integer for " + std::string(opt) + ": " + s);
    }
    if (v < min_val || v > max_val) {
        throw CliUsageError(std::string(opt) + " out of range [" + std::to_string(min_val) + ", " +
                            std::to_string(max_val) + "]: " + s);
    }
    return static_cast<int64_t>(v);
}

void print_usage() {
    std::cout << "MutForge v0.4.0 - C++20 Structure-Aware Fuzzing & Crash-Proving Engine\n\n"
              << "Usage:\n"
              << "  mutforge --version\n"
              << "  mutforge <command> --help\n\n"
              << "Commands:\n"
              << "  extract       Extract Clang AST IR (functions, structs, enums) from C/C++ source\n"
              << "  draft         Scaffold an editable FrameSpec skeleton from a C/C++ struct\n"
              << "  validate      Validate FrameSpec schema, self-roundtrip, and optional --sample files\n"
              << "  seed          Generate structured seed inputs into a corpus directory\n"
              << "  fuzz          Run a fail-closed LibFuzzer campaign in an isolated run directory\n"
              << "  frontier      Find stuck coverage frontier branches from llvm-cov profdata\n"
              << "  prove         Reproduce a crash (sanitizer or fatal signal), minimize PoC, emit C harness\n"
              << "  verify-patch  Verify a PoC crashes --before and exits cleanly on --after\n"
              << "  bench         Fair A/B benchmark (identical initial corpus & time budget) of Plain vs MutForge\n";
}

void write_text_file(const std::string& path, const std::string& content) {
    std::ofstream ofs(path);
    if (!ofs)
        throw std::runtime_error("cannot write file: " + path);
    ofs << content;
}

void write_bytes_file(const fs::path& path, const std::vector<uint8_t>& bytes) {
    std::ofstream ofs(path, std::ios::binary);
    if (!ofs)
        throw std::runtime_error("cannot write file: " + path.string());
    if (!bytes.empty()) {
        ofs.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
}

std::vector<uint8_t> read_bytes_file(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs)
        throw std::runtime_error("cannot read file: " + path);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

double monotonic_sec() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
}

fs::path make_default_run_dir(std::string_view prefix) {
    const std::time_t now = std::time(nullptr);
    struct tm tm_buf {};
    localtime_r(&now, &tm_buf);
    char ts[32];
    std::strftime(ts, sizeof(ts), "%Y%m%d_%H%M%S", &tm_buf);
    std::string dir_name = std::string(prefix) + "_" + ts + "_" + std::to_string(static_cast<long>(getpid()));
    return fs::path("mutforge_runs") / dir_name;
}

bool dir_has_entries(const fs::path& dir) {
    if (!fs::exists(dir) || !fs::is_directory(dir))
        return false;
    return fs::directory_iterator(dir) != fs::directory_iterator{};
}

void ensure_executable_file(const std::string& path, std::string_view label) {
    if (path.empty()) {
        throw std::runtime_error(std::string(label) + " path is empty");
    }
    std::error_code ec;
    if (!fs::exists(path, ec) || !fs::is_regular_file(path, ec)) {
        throw std::runtime_error(std::string(label) + " not found: " + path);
    }
    if (::access(path.c_str(), X_OK) != 0) {
        throw std::runtime_error(std::string(label) + " is not executable: " + path);
    }
}

void ensure_regular_file(const std::string& path, std::string_view label) {
    std::error_code ec;
    if (!fs::exists(path, ec) || !fs::is_regular_file(path, ec)) {
        throw std::runtime_error(std::string(label) + " not found: " + path);
    }
}

void clear_managed_campaign_outputs(const fs::path& work_dir) {
    const fs::path managed_dirs[] = {work_dir / "corpus", work_dir / "artifacts", work_dir / "job_logs"};
    for (const auto& d : managed_dirs) {
        if (fs::exists(d))
            fs::remove_all(d);
    }
    const fs::path managed_files[] = {
        work_dir / "fuzzer.log",     work_dir / "campaign.profraw",       work_dir / "campaign.profdata",
        work_dir / "replay.profraw", work_dir / ".mutforge_rt_handshake", work_dir / ".mutforge_rt_handshake.tmp",
        work_dir / "run.json"};
    for (const auto& f : managed_files) {
        std::error_code ec;
        fs::remove(f, ec);
    }
    if (fs::exists(work_dir) && fs::is_directory(work_dir)) {
        for (const auto& entry : fs::directory_iterator(work_dir)) {
            const std::string name = entry.path().filename().string();
            if (name.rfind("replay_art_", 0) == 0 && name.size() > 8 &&
                name.compare(name.size() - 8, 8, ".profraw") == 0) {
                std::error_code ec;
                fs::remove(entry.path(), ec);
            }
        }
    }
}

std::string hash_directory_sha256(const fs::path& dir) {
    if (!fs::exists(dir) || !fs::is_directory(dir))
        return "";
    std::vector<fs::path> files;
    for (const auto& entry : fs::directory_iterator(dir)) {
        if (entry.is_regular_file()) {
            files.push_back(entry.path());
        }
    }
    std::sort(files.begin(), files.end());
    std::string index;
    for (const auto& f : files) {
        index += f.filename().string() + ":" + sha256_file_hex(f.string()) + "\n";
    }
    return sha256_hex(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(index.data()), index.size()));
}

std::string generate_nonce_hex() {
    uint64_t v = 0;
    std::ifstream urand("/dev/urandom", std::ios::binary);
    if (urand && urand.read(reinterpret_cast<char*>(&v), sizeof(v))) {
        // filled from OS CSPRNG
    } else {
        struct timespec ts {};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        v = static_cast<uint64_t>(ts.tv_nsec) ^ (static_cast<uint64_t>(ts.tv_sec) << 21U) ^
            (static_cast<uint64_t>(getpid()) << 43U);
    }
    char hex[17];
    std::snprintf(hex, sizeof(hex), "%016llx", static_cast<unsigned long long>(v));
    return std::string(hex);
}

std::string read_env_or(const char* name, std::string_view fallback) {
    if (const char* v = std::getenv(name); v && *v)
        return std::string(v);
    return std::string(fallback);
}

std::string current_utc_iso8601() {
    const std::time_t now = std::time(nullptr);
    struct tm tm_buf {};
    gmtime_r(&now, &tm_buf);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
    return std::string(buf);
}

std::string to_lower_copy(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

std::string trim_copy(std::string_view sv) {
    size_t a = 0;
    while (a < sv.size() && std::isspace(static_cast<unsigned char>(sv[a])))
        ++a;
    size_t b = sv.size();
    while (b > a && std::isspace(static_cast<unsigned char>(sv[b - 1])))
        --b;
    return std::string(sv.substr(a, b - a));
}

// ============================================================================
// extract
// ============================================================================

void print_extract_help() {
    std::cout << "Usage: mutforge extract <source.c> [options]\n\n"
              << "Extract Clang AST IR (functions, structs, enums) from a C/C++ source file.\n"
              << "Note: `extract` outputs AST IR only; use `mutforge draft` to scaffold a FrameSpec.\n\n"
              << "Options:\n"
              << "  --symbol <fn>             Filter functions to matching symbol name\n"
              << "  --compile-db <file>       Load include/define flags from compile_commands.json\n"
              << "  --arg <clang_flag>        Pass extra compiler flag to clang (repeatable)\n"
              << "  -o, --out <ir.json>       Write JSON IR to file instead of stdout\n"
              << "  -h, --help                Show this help\n";
}

int cmd_extract(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_extract_help();
        return 0;
    }
    if (args.empty() || (!args[0].empty() && args[0][0] == '-')) {
        throw CliUsageError("extract requires <source.c> (see `mutforge extract --help`)");
    }
    const std::string src = args[0];
    std::string symbol;
    std::string compile_db;
    std::string out_path;
    std::vector<std::string> clang_args;

    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "--symbol")
            symbol = require_value(args, i, "--symbol");
        else if (args[i] == "--compile-db")
            compile_db = require_value(args, i, "--compile-db");
        else if (args[i] == "-o" || args[i] == "--out")
            out_path = require_value(args, i, args[i]);
        else if (args[i] == "--arg")
            clang_args.push_back(require_value(args, i, "--arg"));
        else
            throw CliUsageError("unknown option for extract: " + args[i]);
    }

    auto ir = extract_protocol_ir(src, symbol, clang_args, compile_db);
    std::string txt = ir.to_json().dump(2) + "\n";
    if (!out_path.empty()) {
        write_text_file(out_path, txt);
        std::cerr << "Wrote Protocol IR to " << out_path << " (" << ir.functions.size() << " functions, "
                  << ir.structs.size() << " structs, " << ir.enums.size() << " enums)\n";
    } else {
        std::cout << txt;
    }
    return 0;
}

// ============================================================================
// draft
// ============================================================================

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
    if (lb == std::string::npos || rb == std::string::npos || rb <= lb + 1)
        return std::nullopt;
    const std::string count_s = trim_copy(std::string_view(type_str).substr(lb + 1, rb - lb - 1));
    size_t pos = 0;
    unsigned long long n = 0;
    try {
        n = std::stoull(count_s, &pos, 10);
    } catch (const std::exception&) {
        return std::nullopt;
    }
    if (pos != count_s.size() || n == 0 || n > 65536)
        return std::nullopt;
    return std::make_pair(trim_copy(std::string_view(type_str).substr(0, lb)), static_cast<size_t>(n));
}

size_t scalar_type_bytes(const std::string& t_in) {
    std::string t = to_lower_copy(trim_copy(t_in));
    // Strip leading const/volatile qualifiers.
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
    if (sz == 0)
        sz = scalar_type_bytes(f.type);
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
    std::vector<std::string> clang_args;

    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "--struct")
            struct_name = require_value(args, i, "--struct");
        else if (args[i] == "--endian")
            endian = require_value(args, i, "--endian");
        else if (args[i] == "--no-payload")
            append_payload = false;
        else if (args[i] == "--compile-db")
            compile_db = require_value(args, i, "--compile-db");
        else if (args[i] == "--arg")
            clang_args.push_back(require_value(args, i, "--arg"));
        else if (args[i] == "-o" || args[i] == "--out")
            out_path = require_value(args, i, args[i]);
        else
            throw CliUsageError("unknown option for draft: " + args[i]);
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
                    if (!s.name.empty())
                        oss << " " << s.name;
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
            if (storage_bytes == 0)
                storage_bytes = 4; // conservative default when storage unit is unknown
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
                if (total_bits + bf.bit_width > storage_bits)
                    break;
                if (bf.name.empty())
                    has_anonymous = true;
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
            if (width_bytes > 1)
                bfj["endian"] = endian;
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

        ++fi;
        if (f.name.empty() || !used_names.insert(f.name).second)
            continue;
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
        if (!mapped.note.empty())
            notes.push_back(std::move(mapped.note));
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

    // Self-check that the drafted spec parses strictly under FrameSpec::from_json.
    (void)FrameSpec::from_json(spec);

    const std::string out_txt = spec.dump(2) + "\n";
    if (!out_path.empty()) {
        write_text_file(out_path, out_txt);
        std::cerr << "[mutforge] wrote draft FrameSpec for struct '" << chosen->name << "' to " << out_path << "\n";
    } else {
        std::cout << out_txt;
    }
    if (!notes.empty()) {
        std::cerr << "[mutforge] review TODOs for drafted spec:\n";
        for (const auto& n : notes) {
            std::cerr << "  - " << n << "\n";
        }
    }
    return 0;
}

// ============================================================================
// validate
// ============================================================================

void print_validate_help() {
    std::cout << "Usage: mutforge validate <spec.json> [--sample <file>]...\n\n"
              << "Strictly validate FrameSpec schema (rejects unknown keys and out-of-range values),\n"
              << "verify 16 self-generated round-trip seeds, and optionally parse real capture files.\n\n"
              << "Options:\n"
              << "  --sample <file>           Parse a real binary sample against the spec (repeatable)\n"
              << "  -h, --help                Show this help\n";
}

int cmd_validate(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_validate_help();
        return 0;
    }
    if (args.empty() || (!args[0].empty() && args[0][0] == '-')) {
        throw CliUsageError("validate requires <spec.json> (see `mutforge validate --help`)");
    }
    const std::string spec_path = args[0];
    std::vector<std::string> sample_paths;
    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "--sample")
            sample_paths.push_back(require_value(args, i, "--sample"));
        else
            throw CliUsageError("unknown option for validate: " + args[i]);
    }

    auto spec = FrameSpec::load_file(spec_path);
    StructureMutator mut(spec);

    bool self_roundtrip_ok = true;
    std::string self_err;
    for (uint64_t s = 1; s <= 16; ++s) {
        auto bytes = mut.generate_bytes(s, spec.max_frame_size);
        std::string reason;
        if (!validate_sample_strict(spec, bytes, &reason)) {
            self_roundtrip_ok = false;
            self_err = "FAILED strict self-roundtrip on generated seed #" + std::to_string(s) + ": " + reason;
            break;
        }
    }

    size_t samples_passed = 0;
    size_t samples_failed = 0;
    Json sample_arr = Json::array();
    for (const auto& sp : sample_paths) {
        auto raw = read_bytes_file(sp);
        std::string reason;
        const bool pass = validate_sample_strict(spec, raw, &reason);
        if (pass)
            ++samples_passed;
        else
            ++samples_failed;
        Json sr = Json::object();
        sr["path"] = sp;
        sr["bytes"] = raw.size();
        sr["strict_valid"] = pass;
        sr["ok"] = pass;
        if (!pass && !reason.empty()) {
            sr["error"] = reason;
        }
        sample_arr.as_array().push_back(std::move(sr));
    }

    const bool all_ok = self_roundtrip_ok && samples_failed == 0;
    Json out = Json::object();
    out["schema_valid"] = true;
    out["self_roundtrip_ok"] = self_roundtrip_ok;
    out["valid"] = all_ok;
    out["name"] = spec.name;
    out["field_count"] = spec.fields.size();
    out["max_frame_size"] = spec.max_frame_size;
    out["roundtrip_seeds_verified"] = self_roundtrip_ok ? 16 : 0;
    out["samples_checked"] = sample_paths.size();
    out["samples_passed"] = samples_passed;
    out["samples_failed"] = samples_failed;
    if (!sample_paths.empty()) {
        out["samples"] = std::move(sample_arr);
    }
    if (!self_err.empty()) {
        out["error"] = self_err;
    }
    std::cout << out.dump(2) << "\n";
    return all_ok ? 0 : 1;
}

// ============================================================================
// seed
// ============================================================================

void print_seed_help() {
    std::cout << "Usage: mutforge seed <spec.json> -o <corpus_dir> [--count <N>]\n\n"
              << "Generate valid structured seed inputs from a FrameSpec.\n\n"
              << "Options:\n"
              << "  -o, --out <dir>           Output corpus directory (required)\n"
              << "  --count <N>               Number of seeds to generate (1..100000, default: 16)\n"
              << "  -h, --help                Show this help\n";
}

int cmd_seed(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_seed_help();
        return 0;
    }
    if (args.empty() || (!args[0].empty() && args[0][0] == '-')) {
        throw CliUsageError("seed requires <spec.json> -o <corpus_dir> (see `mutforge seed --help`)");
    }
    const std::string spec_path = args[0];
    std::string out_dir;
    size_t count = 16;

    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "-o" || args[i] == "--out")
            out_dir = require_value(args, i, args[i]);
        else if (args[i] == "--count")
            count =
                static_cast<size_t>(parse_int_strict(require_value(args, i, "--count"), "--count", 1, kMaxSeedCount));
        else
            throw CliUsageError("unknown option for seed: " + args[i]);
    }
    if (out_dir.empty()) {
        throw CliUsageError("seed requires -o <corpus_dir>");
    }

    auto spec = FrameSpec::load_file(spec_path);
    StructureMutator mut(spec);
    std::vector<std::vector<uint8_t>> generated;
    generated.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        auto bytes = mut.generate_bytes(0x1000ULL + i, spec.max_frame_size);
        std::string reason;
        if (!validate_sample_strict(spec, bytes, &reason)) {
            throw std::runtime_error("generated seed #" + std::to_string(i) + " failed strict validation: " + reason);
        }
        generated.push_back(std::move(bytes));
    }
    fs::create_directories(out_dir);
    for (size_t i = 0; i < generated.size(); ++i) {
        char fname[64];
        std::snprintf(fname, sizeof(fname), "seed_%05zu.bin", i);
        write_bytes_file(fs::path(out_dir) / fname, generated[i]);
    }
    std::cout << "Generated " << count << " strictly validated structured seeds in " << out_dir << "\n";
    return 0;
}

// ============================================================================
// fuzz / bench campaign engine
// ============================================================================

struct CampaignOptions {
    std::string bin_path;
    std::string spec_path;
    std::string dict_path;
    int duration_sec = 15;
    int jobs = 1;
    int workers = 0; // 0 means LibFuzzer auto worker selection
    fs::path work_dir;
    std::string target_cwd;
    std::string path_filter;
    std::string seed_corpus;
    size_t auto_seed_count = 0; // Explicit only; default 0 for fair comparison
    bool resume = false;
    bool overwrite = false;
    std::vector<std::string> extra_fuzzer_args;
};

struct CampaignStats {
    bool ok = false;
    bool runtime_verified = false;
    std::string stop_reason; // time_budget, crash_found, launch_error, runtime_error, runtime_not_loaded,
                             // hard_timeout, no_fuzzer_stats, nonzero_exit, signal
    std::string error;
    std::string run_dir;
    std::string manifest_path; // empty if manifest was not created (e.g. failed pre-flight)
    int time_budget_sec = 0;
    int hard_timeout_sec = 0;
    size_t initial_seeds = 0;
    int exit_code = -1;
    int term_signal = 0;
    double elapsed_sec = 0.0;
    uint64_t total_runs = 0;
    uint64_t execs_per_sec = 0;
    size_t new_crash_files = 0;
    size_t crash_files = 0;
    size_t unique_crashes = 0;
    size_t undeduplicated_crashes = 0;
    bool dedup_complete = true;
    std::string first_crash;
    bool coverage_ok = false;
    bool coverage_complete = false;
    std::string coverage_scope = "none"; // campaign, corpus_and_artifacts, corpus_only, none
    std::string coverage_note;
    std::string coverage_error;
    FrontierReport frontier;
};

std::optional<uint64_t> parse_stat_value(std::string_view log, std::string_view key) {
    size_t pos = log.rfind(key);
    if (pos == std::string_view::npos)
        return std::nullopt;
    pos += key.size();
    while (pos < log.size() && (log[pos] == ' ' || log[pos] == ':'))
        ++pos;
    if (pos >= log.size() || log[pos] < '0' || log[pos] > '9')
        return std::nullopt;
    uint64_t v = 0;
    while (pos < log.size() && log[pos] >= '0' && log[pos] <= '9') {
        v = v * 10 + static_cast<uint64_t>(log[pos] - '0');
        ++pos;
    }
    return v;
}

std::string extract_last_nonempty_line(std::string_view text) {
    size_t end = text.size();
    while (end > 0 && (text[end - 1] == '\n' || text[end - 1] == '\r' || text[end - 1] == ' '))
        --end;
    if (end == 0)
        return "";
    size_t start = text.rfind('\n', end - 1);
    start = (start == std::string_view::npos) ? 0 : start + 1;
    std::string line(text.substr(start, end - start));
    if (line.size() > 240)
        line.resize(240);
    return line;
}

bool verify_handshake_json(const fs::path& hs_path, const std::string& expected_nonce,
                           const std::string& expected_spec_sha256, const std::string& expected_spec_name) {
    if (!fs::exists(hs_path))
        return false;
    std::ifstream ifs(hs_path);
    if (!ifs)
        return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    try {
        Json j = Json::parse(oss.str());
        if (!j.is_object())
            return false;
        const auto* ready = j.find("ready");
        const auto* nonce = j.find("nonce");
        const auto* sh = j.find("spec_sha256");
        const auto* sn = j.find("spec_name");
        return ready && ready->is_bool() && ready->as_bool() && nonce && nonce->is_string() &&
               nonce->as_string() == expected_nonce && sh && sh->is_string() &&
               sh->as_string() == expected_spec_sha256 && sn && sn->is_string() &&
               sn->as_string() == expected_spec_name;
    } catch (...) {
        return false;
    }
}

// Fast startup probe (-runs=0, ~15ms) verifying mutforge_fuzzer_rt loaded the exact spec with a fresh nonce
// BEFORE spending any fuzzing budget (or running the Plain side of `bench`).
bool preflight_runtime_handshake(const std::string& bin_path, const std::string& spec_path,
                                 const std::string& spec_sha256, const std::string& spec_name,
                                 const fs::path& probe_hs_path, const std::string& target_cwd, std::string& out_reason,
                                 std::string& out_error) {
    std::error_code ec;
    fs::remove(probe_hs_path, ec);
    const std::string nonce = generate_nonce_hex();
    auto probe = run_process({bin_path, "-runs=0"},
                             {{"MUTFORGE_SPEC", spec_path},
                              {"MUTFORGE_HANDSHAKE_FILE", probe_hs_path.string()},
                              {"MUTFORGE_HANDSHAKE_NONCE", nonce},
                              {"ASAN_OPTIONS", "detect_leaks=0:abort_on_error=0"}},
                             10, true, true, {}, target_cwd);
    const bool ok = verify_handshake_json(probe_hs_path, nonce, spec_sha256, spec_name);
    fs::remove(probe_hs_path, ec);
    if (ok) {
        return true;
    }
    if (probe.launch_failed) {
        out_reason = "launch_error";
        out_error = "failed to execute fuzzer binary: " + bin_path;
    } else if (probe.output.find("[mutforge_rt] fatal:") != std::string::npos) {
        out_reason = "runtime_error";
        out_error = "MutForge runtime aborted during startup probe: " + extract_last_nonempty_line(probe.output);
    } else {
        out_reason = "runtime_not_loaded";
        out_error = "fast startup probe failed: '" + bin_path +
                    "' did not load mutforge_fuzzer_rt for MUTFORGE_SPEC (did you pass a plain LibFuzzer binary or "
                    "forget to link mutforge::fuzzer_rt?)";
    }
    return false;
}

Json current_mutator_env_json() {
    Json m = Json::object();
    m["MUTFORGE_BAD_LENGTH_PCT"] = read_env_or("MUTFORGE_BAD_LENGTH_PCT", "3");
    m["MUTFORGE_BAD_CHECKSUM_PCT"] = read_env_or("MUTFORGE_BAD_CHECKSUM_PCT", "3");
    m["MUTFORGE_RAW_FALLBACK_PCT"] = read_env_or("MUTFORGE_RAW_FALLBACK_PCT", "5");
    return m;
}

Json extra_args_json(const std::vector<std::string>& extra_args) {
    Json fa = Json::array();
    for (const auto& a : extra_args) {
        fa.as_array().push_back(a);
    }
    return fa;
}

int extract_effective_flag_int(const std::vector<std::string>& extra_args, std::string_view prefix, int fallback) {
    int val = fallback;
    for (const auto& a : extra_args) {
        if (a.size() > prefix.size() && std::string_view(a).substr(0, prefix.size()) == prefix) {
            try {
                const std::string value = a.substr(prefix.size());
                size_t used = 0;
                int parsed = std::stoi(value, &used);
                if (used != value.size())
                    continue;
                if (parsed >= 1)
                    val = parsed;
            } catch (...) {
            }
        }
    }
    return val;
}

Json build_run_manifest(const CampaignOptions& opt, const std::string& bin_sha256, const std::string& spec_sha256,
                        const std::string& dict_sha256, const std::string& input_corpus_sha256,
                        const std::string& initial_corpus_sha256, int effective_jobs, int configured_workers,
                        const std::string& target_cwd_abs, const std::string& abs_binary, const std::string& abs_spec,
                        const std::string& abs_dict, const std::string& abs_input_corpus) {
    Json j = Json::object();
    j["schema_version"] = 3;
    j["hash_algorithm"] = "sha256";
    j["created_utc"] = current_utc_iso8601();
    j["binary_path"] = opt.bin_path;
    j["binary_path_abs"] = abs_binary;
    j["binary_sha256"] = bin_sha256;
    j["spec_path"] = opt.spec_path;
    j["spec_path_abs"] = abs_spec;
    j["spec_sha256"] = spec_sha256;
    j["dict_path"] = opt.dict_path;
    j["dict_path_abs"] = abs_dict;
    j["dict_sha256"] = dict_sha256;
    j["input_corpus_path"] = opt.seed_corpus;
    j["input_corpus_path_abs"] = abs_input_corpus;
    j["input_corpus_sha256"] = input_corpus_sha256;
    j["initial_corpus_sha256"] = initial_corpus_sha256;
    j["auto_seed_count"] = static_cast<uint64_t>(opt.auto_seed_count);
    j["jobs"] = effective_jobs;
    j["workers"] = configured_workers;
    j["workers_mode"] = configured_workers > 0 ? "fixed" : "auto";
    j["target_cwd"] = opt.target_cwd;
    j["target_cwd_abs"] = target_cwd_abs;
    j["job_logs_path_abs"] = (fs::absolute(opt.work_dir) / "job_logs").lexically_normal().string();
    j["mutator_env"] = current_mutator_env_json();
    j["extra_fuzzer_args"] = extra_args_json(opt.extra_fuzzer_args);
    j["llvm_profdata"] = read_env_or("MUTFORGE_LLVM_PROFDATA", "llvm-profdata");
    j["llvm_cov"] = read_env_or("MUTFORGE_LLVM_COV", "llvm-cov");
    j["runs"] = Json::array();
    return j;
}

Json load_and_verify_resume_manifest(const fs::path& manifest_path, const CampaignOptions& opt,
                                     const std::string& bin_sha256, const std::string& spec_sha256,
                                     const std::string& dict_sha256, const std::string& input_corpus_sha256,
                                     int effective_jobs, int configured_workers, const std::string& target_cwd_abs) {
    if (!fs::exists(manifest_path)) {
        throw std::runtime_error("--resume requires an existing run.json manifest to verify experiment identity: " +
                                 manifest_path.string());
    }
    std::ifstream ifs(manifest_path);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    Json prev = Json::parse(oss.str());
    if (!prev.is_object()) {
        throw std::runtime_error("corrupt run.json manifest in " + manifest_path.string());
    }
    auto check_str = [&](const char* key, const std::string& expected, const char* label) {
        const auto* v = prev.find(key);
        const std::string got = (v && v->is_string()) ? v->as_string() : "";
        if (got != expected) {
            throw std::runtime_error(std::string("--resume mismatch: ") + label + " changed (recorded '" + got +
                                     "', current '" + expected + "'); use a fresh --out or --overwrite");
        }
    };
    check_str("binary_sha256", bin_sha256, "target binary");
    check_str("spec_sha256", spec_sha256, "FrameSpec");
    check_str("dict_sha256", dict_sha256, "dictionary");
    if (!opt.seed_corpus.empty()) {
        check_str("input_corpus_sha256", input_corpus_sha256, "input corpus");
    }

    if (const auto* auto_seed = prev.find("auto_seed_count"); auto_seed && auto_seed->is_number()) {
        if (auto_seed->as_uint() != static_cast<uint64_t>(opt.auto_seed_count)) {
            throw std::runtime_error("--resume mismatch: auto-seed count changed (recorded " +
                                     std::to_string(auto_seed->as_uint()) + ", current " +
                                     std::to_string(opt.auto_seed_count) + ")");
        }
    } else if (opt.auto_seed_count != 0) {
        throw std::runtime_error("--resume mismatch: manifest has no auto-seed count but --auto-seed is set");
    }

    const auto* prev_env = prev.find("mutator_env");
    const Json cur_env = current_mutator_env_json();
    if (!prev_env || !prev_env->is_object() || prev_env->dump() != cur_env.dump()) {
        throw std::runtime_error("--resume mismatch: mutator environment (MUTFORGE_*_PCT) changed since original run");
    }

    const auto* prev_args = prev.find("extra_fuzzer_args");
    const Json cur_args = extra_args_json(opt.extra_fuzzer_args);
    if (!prev_args || !prev_args->is_array() || prev_args->dump() != cur_args.dump()) {
        throw std::runtime_error("--resume mismatch: fuzzer arguments (extra_fuzzer_args) changed since original run");
    }

    const auto* prev_jobs = prev.find("jobs");
    const auto* prev_workers = prev.find("workers");
    const auto* prev_workers_mode = prev.find("workers_mode");
    const int rec_jobs = (prev_jobs && prev_jobs->is_number()) ? static_cast<int>(prev_jobs->as_int()) : 1;
    const int rec_workers = (prev_workers && prev_workers->is_number()) ? static_cast<int>(prev_workers->as_int()) : 0;
    const std::string rec_workers_mode =
        (prev_workers_mode && prev_workers_mode->is_string()) ? prev_workers_mode->as_string() : "auto";
    const std::string cur_workers_mode = configured_workers > 0 ? "fixed" : "auto";
    if (rec_jobs != effective_jobs || rec_workers != configured_workers || rec_workers_mode != cur_workers_mode) {
        throw std::runtime_error("--resume mismatch: jobs/workers changed (recorded " + std::to_string(rec_jobs) + "/" +
                                 std::to_string(rec_workers) + ", current " + std::to_string(effective_jobs) + "/" +
                                 std::to_string(configured_workers) + ", workers_mode " + rec_workers_mode + " -> " +
                                 cur_workers_mode + ")");
    }
    check_str("target_cwd_abs", target_cwd_abs, "target working directory");
    return prev;
}

CampaignStats run_campaign(const CampaignOptions& opt) {
    CampaignStats stats;
    stats.run_dir = opt.work_dir.string();
    stats.time_budget_sec = opt.duration_sec;

    ensure_executable_file(opt.bin_path, "fuzzer binary");
    const fs::path caller_cwd = fs::current_path().lexically_normal();
    const fs::path abs_work_dir = fs::absolute(opt.work_dir).lexically_normal();
    const fs::path abs_binary_path = fs::absolute(opt.bin_path).lexically_normal();
    const std::string abs_binary = abs_binary_path.string();
    const std::string abs_spec = opt.spec_path.empty() ? "" : fs::absolute(opt.spec_path).lexically_normal().string();
    const std::string abs_dict = opt.dict_path.empty() ? "" : fs::absolute(opt.dict_path).lexically_normal().string();
    const std::string abs_input_corpus =
        opt.seed_corpus.empty() ? "" : fs::absolute(opt.seed_corpus).lexically_normal().string();
    const std::string bin_sha256 = sha256_file_hex(opt.bin_path);
    std::optional<FrameSpec> loaded_spec;
    std::string spec_sha256;
    if (!opt.spec_path.empty()) {
        loaded_spec = FrameSpec::load_file(opt.spec_path);
        spec_sha256 = sha256_file_hex(opt.spec_path);
    }
    std::string dict_sha256;
    if (!opt.dict_path.empty()) {
        ensure_regular_file(opt.dict_path, "dictionary file");
        dict_sha256 = sha256_file_hex(opt.dict_path);
    }
    std::string input_corpus_sha256;
    if (!opt.seed_corpus.empty()) {
        if (!fs::exists(opt.seed_corpus) || !fs::is_directory(opt.seed_corpus)) {
            throw std::runtime_error("seed corpus directory not found: " + opt.seed_corpus);
        }
        input_corpus_sha256 = hash_directory_sha256(opt.seed_corpus);
    }
    const int effective_jobs = std::max(1, extract_effective_flag_int(opt.extra_fuzzer_args, "-jobs=", opt.jobs));
    const int configured_workers =
        std::max(0, extract_effective_flag_int(opt.extra_fuzzer_args, "-workers=", std::max(0, opt.workers)));

    const fs::path corpus_dir = opt.work_dir / "corpus";
    const fs::path artifact_dir = opt.work_dir / "artifacts";
    const fs::path job_log_dir = opt.work_dir / "job_logs";
    const fs::path handshake_file = opt.work_dir / ".mutforge_rt_handshake";
    const fs::path manifest_path = opt.work_dir / "run.json";
    const fs::path abs_job_log_dir = abs_work_dir / "job_logs";
    const fs::path abs_corpus_dir = abs_work_dir / "corpus";
    const fs::path abs_artifact_dir = abs_work_dir / "artifacts";
    const fs::path abs_handshake_file = abs_work_dir / ".mutforge_rt_handshake";
    const fs::path abs_profraw = abs_work_dir / "campaign.profraw";
    std::string target_cwd_abs;
    if (!opt.target_cwd.empty()) {
        if (!fs::exists(opt.target_cwd) || !fs::is_directory(opt.target_cwd)) {
            throw std::runtime_error("target working directory not found: " + opt.target_cwd);
        }
        target_cwd_abs = fs::absolute(opt.target_cwd).lexically_normal().string();
    } else if (effective_jobs > 1) {
        target_cwd_abs = abs_job_log_dir.string();
    } else {
        target_cwd_abs = caller_cwd.string();
    }
    Json manifest = Json::object();

    if (opt.resume) {
        const bool has_prior_run = fs::exists(opt.work_dir) && fs::is_directory(opt.work_dir) &&
                                   (fs::exists(corpus_dir) || fs::exists(opt.work_dir / "fuzzer.log"));
        if (!has_prior_run) {
            throw std::runtime_error(
                "--resume requires an existing MutForge run directory with corpus/ or fuzzer.log: " +
                opt.work_dir.string());
        }
        manifest =
            load_and_verify_resume_manifest(manifest_path, opt, bin_sha256, spec_sha256, dict_sha256,
                                            input_corpus_sha256, effective_jobs, configured_workers, target_cwd_abs);
    } else if (dir_has_entries(corpus_dir) || dir_has_entries(artifact_dir)) {
        if (opt.overwrite) {
            clear_managed_campaign_outputs(opt.work_dir);
        } else {
            throw std::runtime_error(
                "output directory already contains previous run corpus/artifacts: " + opt.work_dir.string() +
                " (use a fresh --out, or pass --resume / --overwrite explicitly)");
        }
    }

    fs::create_directories(corpus_dir);
    fs::create_directories(artifact_dir);
    fs::create_directories(job_log_dir);

    // Fast pre-flight handshake probe (~15ms) BEFORE creating run.json or spending fuzzing budget!
    if (!opt.spec_path.empty() && loaded_spec) {
        std::string pre_reason;
        std::string pre_err;
        if (!preflight_runtime_handshake(abs_binary, abs_spec, spec_sha256, loaded_spec->name, abs_handshake_file,
                                         target_cwd_abs, pre_reason, pre_err)) {
            stats.ok = false;
            stats.runtime_verified = false;
            stats.stop_reason = pre_reason;
            stats.error = pre_err;
            return stats;
        }
    }

    // Preserve previous diagnostic logs until pre-flight succeeds, then start this invocation with a clean directory.
    {
        std::error_code ec;
        fs::remove_all(job_log_dir, ec);
        fs::create_directories(job_log_dir);
    }

    {
        std::error_code ec;
        fs::remove(handshake_file, ec);
    }

    if (!opt.seed_corpus.empty()) {
        for (const auto& entry : fs::directory_iterator(opt.seed_corpus)) {
            if (entry.is_regular_file()) {
                fs::copy_file(entry.path(), corpus_dir / entry.path().filename(), fs::copy_options::overwrite_existing);
            }
        }
    }

    if (opt.auto_seed_count > 0) {
        if (!loaded_spec) {
            throw CliUsageError("--auto-seed requires --spec <spec.json>");
        }
        StructureMutator mut(*loaded_spec);
        for (size_t i = 0; i < opt.auto_seed_count; ++i) {
            auto bytes = mut.generate_bytes(100 + i, loaded_spec->max_frame_size);
            std::string reason;
            if (!validate_sample_strict(*loaded_spec, bytes, &reason)) {
                throw std::runtime_error("auto-seed #" + std::to_string(i) + " failed strict validation: " + reason);
            }
            char fname[32];
            std::snprintf(fname, sizeof(fname), "init_%04zu.bin", i);
            write_bytes_file(corpus_dir / fname, bytes);
        }
    }

    // Count actual initial corpus files (including any resumed corpus).
    for (const auto& entry : fs::directory_iterator(corpus_dir)) {
        if (entry.is_regular_file())
            ++stats.initial_seeds;
    }
    const std::string corpus_sha256_at_start = hash_directory_sha256(corpus_dir);

    // Snapshot existing artifacts before run so new_crash_files is strictly scoped to THIS run.
    std::unordered_set<std::string> prior_artifacts;
    for (const auto& entry : fs::directory_iterator(artifact_dir)) {
        if (entry.is_regular_file()) {
            prior_artifacts.insert(entry.path().filename().string());
        }
    }

    if (!opt.resume) {
        manifest = build_run_manifest(opt, bin_sha256, spec_sha256, dict_sha256, input_corpus_sha256,
                                      corpus_sha256_at_start, effective_jobs, configured_workers, target_cwd_abs,
                                      abs_binary, abs_spec, abs_dict, abs_input_corpus);
        write_text_file(manifest_path.string(), manifest.dump(2) + "\n");
    }
    stats.manifest_path = manifest_path.string();

    const fs::path profraw = opt.work_dir / "campaign.profraw";
    const fs::path profdata = opt.work_dir / "campaign.profdata";
    const std::string campaign_nonce = generate_nonce_hex();

    std::vector<std::pair<std::string, std::string>> env = {
        {"LLVM_PROFILE_FILE", abs_profraw.string()},
        {"ASAN_OPTIONS", "detect_leaks=0:symbolize=1:abort_on_error=0"},
        {"UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1"},
    };
    if (!opt.spec_path.empty()) {
        env.emplace_back("MUTFORGE_SPEC", abs_spec);
        env.emplace_back("MUTFORGE_HANDSHAKE_FILE", abs_handshake_file.string());
        env.emplace_back("MUTFORGE_HANDSHAKE_NONCE", campaign_nonce);
    }

    std::vector<std::string> argv = {
        abs_binary,
        "-max_total_time=" + std::to_string(opt.duration_sec),
        "-artifact_prefix=" + abs_artifact_dir.string() + "/",
        "-print_final_stats=1",
    };
    for (const auto& extra : opt.extra_fuzzer_args) {
        constexpr std::string_view dict_prefix = "-dict=";
        if (extra.size() > dict_prefix.size() && std::string_view(extra).substr(0, dict_prefix.size()) == dict_prefix) {
            argv.push_back(std::string(dict_prefix) +
                           fs::absolute(extra.substr(dict_prefix.size())).lexically_normal().string());
        } else {
            argv.push_back(extra);
        }
    }
    argv.push_back(abs_corpus_dir.string());

    // Auto workers are machine dependent. Assuming one worker for the outer timeout is conservative and
    // never kills a valid auto-parallel campaign early.
    const int timeout_workers = configured_workers > 0 ? configured_workers : 1;
    const int waves = (effective_jobs + timeout_workers - 1) / timeout_workers;
    const int hard_timeout_sec = waves * opt.duration_sec + std::max(20, waves * 5 + 15);
    stats.hard_timeout_sec = hard_timeout_sec;

    const std::string run_started_utc = current_utc_iso8601();
    std::cerr << "[mutforge] running " << opt.bin_path << " (budget=" << opt.duration_sec
              << "s, jobs=" << effective_jobs
              << ", workers=" << (configured_workers > 0 ? std::to_string(configured_workers) : std::string("auto"))
              << ", initial_seeds=" << stats.initial_seeds << ", out=" << opt.work_dir.string() << ")...\n";

    const double t0 = monotonic_sec();
    double last_progress_t = t0;
    constexpr size_t kMaxFuzzerLogBytes = 2ULL * 1024ULL * 1024ULL;
    std::string fuzzer_log;
    std::string pending_line;

    const std::string child_cwd = target_cwd_abs;
    const fs::path multi_job_log_source = fs::path(target_cwd_abs);
    if (effective_jobs > 1 && multi_job_log_source.lexically_normal() != abs_job_log_dir.lexically_normal()) {
        for (int j = 0; j < effective_jobs; ++j) {
            const fs::path existing = multi_job_log_source / ("fuzz-" + std::to_string(j) + ".log");
            if (fs::exists(existing)) {
                throw std::runtime_error("target working directory already contains LibFuzzer job log '" +
                                         existing.string() + "'; move it before using --target-cwd with multi-job");
            }
        }
    }
    auto proc = run_process(
        argv, env, hard_timeout_sec, true, true,
        [&](std::string_view chunk) {
            if (chunk.size() >= kMaxFuzzerLogBytes) {
                fuzzer_log.assign(chunk.substr(chunk.size() - kMaxFuzzerLogBytes));
            } else {
                if (fuzzer_log.size() + chunk.size() > kMaxFuzzerLogBytes) {
                    const size_t drop = (fuzzer_log.size() + chunk.size()) - kMaxFuzzerLogBytes;
                    fuzzer_log.erase(0, drop);
                }
                fuzzer_log.append(chunk);
            }

            // Emit throttled LibFuzzer progress lines to stderr so long campaigns stay responsive.
            pending_line.append(chunk);
            size_t nl = 0;
            while ((nl = pending_line.find('\n')) != std::string::npos) {
                std::string line = pending_line.substr(0, nl);
                pending_line.erase(0, nl + 1);
                if (!line.empty() && line[0] == '#') {
                    const double now = monotonic_sec();
                    if (now - last_progress_t >= 2.0) {
                        std::cerr << "[mutforge] " << line << "\n";
                        last_progress_t = now;
                    }
                }
            }
            if (pending_line.size() > 4096) {
                pending_line.erase(0, pending_line.size() - 1024);
            }
        },
        child_cwd);
    const double t1 = monotonic_sec();

    stats.elapsed_sec = t1 - t0;
    stats.exit_code = proc.exit_code;
    stats.term_signal = proc.term_signal;

    const auto parsed_runs = parse_stat_value(fuzzer_log, "stat::number_of_executed_units:");
    const auto parsed_eps = parse_stat_value(fuzzer_log, "stat::average_exec_per_sec:");
    stats.total_runs = parsed_runs.value_or(0);
    stats.execs_per_sec = parsed_eps.value_or(0);
    // In multi-job mode (-jobs > 1), LibFuzzer writes one fuzz-N.log per job into its working directory.
    // The parent log may contain only the last job's stats, so always replace it with the sum of every job log.
    bool multi_job_stats_ok = false;
    std::string multi_job_stats_error;
    if (effective_jobs > 1) {
        uint64_t summed_runs = 0;
        std::vector<std::string> missing_jobs;
        for (int j = 0; j < effective_jobs; ++j) {
            const fs::path log_name = "fuzz-" + std::to_string(j) + ".log";
            const fs::path jlog = multi_job_log_source / log_name;
            if (!fs::exists(jlog)) {
                missing_jobs.push_back(std::to_string(j));
                continue;
            }
            std::ifstream jfs(jlog);
            std::ostringstream jss;
            jss << jfs.rdbuf();
            const std::string txt = jss.str();
            if (auto jr = parse_stat_value(txt, "stat::number_of_executed_units:")) {
                summed_runs += *jr;
            } else {
                missing_jobs.push_back(std::to_string(j) + "(no stats)");
            }
            if (jlog.lexically_normal() != (abs_job_log_dir / log_name).lexically_normal()) {
                std::error_code ec;
                fs::rename(jlog, job_log_dir / log_name, ec);
            }
        }
        stats.total_runs = summed_runs;
        if (stats.elapsed_sec > 0.0) {
            stats.execs_per_sec = static_cast<uint64_t>(static_cast<double>(stats.total_runs) / stats.elapsed_sec);
        }
        if (missing_jobs.empty()) {
            multi_job_stats_ok = true;
        } else {
            multi_job_stats_error = "multi-job stats incomplete; missing/unparseable job logs: ";
            for (size_t k = 0; k < missing_jobs.size(); ++k) {
                if (k)
                    multi_job_stats_error += ", ";
                multi_job_stats_error += missing_jobs[k];
            }
        }
    }
    write_text_file((opt.work_dir / "fuzzer.log").string(), fuzzer_log);

    // Deduplicate and verify ONLY real crashes in artifacts/.
    std::unordered_set<std::string> seen_hashes;
    std::vector<fs::path> artifact_paths;
    for (const auto& entry : fs::directory_iterator(artifact_dir)) {
        if (!entry.is_regular_file())
            continue;
        ++stats.crash_files;
        if (prior_artifacts.find(entry.path().filename().string()) == prior_artifacts.end()) {
            ++stats.new_crash_files;
        }
        artifact_paths.push_back(entry.path());
        auto cr = prove_crash(opt.bin_path, entry.path().string(), 10);
        if (cr.crashed) {
            if (stats.first_crash.empty()) {
                stats.first_crash = entry.path().string();
            }
            if (cr.deduplicated && !cr.stack_hash.empty()) {
                seen_hashes.insert(cr.stack_hash);
            } else {
                ++stats.undeduplicated_crashes;
            }
        }
    }
    stats.unique_crashes = seen_hashes.size();
    stats.dedup_complete = (stats.undeduplicated_crashes == 0);

    // Verify campaign handshake JSON (matching nonce + spec_sha256 + spec_name).
    if (!opt.spec_path.empty() && loaded_spec) {
        stats.runtime_verified = verify_handshake_json(handshake_file, campaign_nonce, spec_sha256, loaded_spec->name);
    }

    // Fail-closed outcome classification.
    const bool has_rt_fatal = fuzzer_log.find("[mutforge_rt] fatal:") != std::string::npos;
    const bool has_fuzzer_evidence = effective_jobs > 1 ? multi_job_stats_ok : parsed_runs.has_value();
    if (proc.launch_failed) {
        stats.ok = false;
        stats.stop_reason = "launch_error";
        stats.error = "failed to execute fuzzer binary: " + opt.bin_path;
    } else if (has_rt_fatal) {
        stats.ok = false;
        stats.stop_reason = "runtime_error";
        stats.error = "MutForge runtime aborted: " + extract_last_nonempty_line(fuzzer_log);
    } else if (!opt.spec_path.empty() && !stats.runtime_verified) {
        stats.ok = false;
        stats.stop_reason = "runtime_not_loaded";
        stats.error = "MUTFORGE_SPEC was provided, but '" + opt.bin_path +
                      "' did not produce a valid campaign runtime handshake (nonce/spec_sha256 mismatch)";
    } else if (proc.timed_out) {
        stats.ok = false;
        stats.stop_reason = "hard_timeout";
        stats.error = "fuzzer process exceeded hard timeout (" + std::to_string(hard_timeout_sec) + "s)";
    } else if (stats.unique_crashes > 0 || stats.undeduplicated_crashes > 0) {
        stats.ok = true;
        stats.stop_reason = "crash_found";
    } else if (has_fuzzer_evidence && proc.exit_code == 0 && proc.term_signal == 0) {
        stats.ok = true;
        stats.stop_reason = "time_budget";
    } else if (!has_fuzzer_evidence) {
        stats.ok = false;
        stats.stop_reason = "no_fuzzer_stats";
        stats.error = "target did not emit LibFuzzer execution stats (is it a LibFuzzer binary? exit=" +
                      std::to_string(proc.exit_code) + ", signal=" + std::to_string(proc.term_signal) + ")";
        if (!multi_job_stats_error.empty())
            stats.error += "; " + multi_job_stats_error;
        const std::string tail = extract_last_nonempty_line(fuzzer_log);
        if (!tail.empty())
            stats.error += "; last output: " + tail;
    } else if (proc.term_signal != 0) {
        stats.ok = false;
        stats.stop_reason = "signal";
        stats.error = "fuzzer terminated by signal " + std::to_string(proc.term_signal) + " without crash artifact";
    } else {
        stats.ok = false;
        stats.stop_reason = "nonzero_exit";
        stats.error = "fuzzer exited with code " + std::to_string(proc.exit_code) + " without a verified crash";
    }

    // Collect source-based coverage and explicitly record coverage_scope / coverage_complete.
    if (stats.ok) {
        std::vector<std::string> profraw_inputs;
        uint64_t cov_min_hits = 5;

        if (fs::exists(profraw) && fs::file_size(profraw) > 0) {
            profraw_inputs.push_back(profraw.string());
            stats.coverage_scope = "campaign";
            stats.coverage_complete = true;
        } else {
            const fs::path replay_profraw = opt.work_dir / "replay.profraw";
            auto replay = run_process(
                {opt.bin_path, "-runs=0", corpus_dir.string()},
                {{"LLVM_PROFILE_FILE", replay_profraw.string()}, {"ASAN_OPTIONS", "detect_leaks=0"}}, 30, true, true);
            if (!replay.launch_failed && fs::exists(replay_profraw) && fs::file_size(replay_profraw) > 0) {
                profraw_inputs.push_back(replay_profraw.string());
                cov_min_hits = 1;
            }
            // Attempt to also capture coverage for crashing artifacts.
            size_t art_flushed = 0;
            for (size_t ai = 0; ai < artifact_paths.size(); ++ai) {
                const fs::path art_profraw = opt.work_dir / ("replay_art_" + std::to_string(ai) + ".profraw");
                (void)run_process(
                    {opt.bin_path, artifact_paths[ai].string()},
                    {{"LLVM_PROFILE_FILE", art_profraw.string()}, {"ASAN_OPTIONS", "detect_leaks=0:abort_on_error=0"}},
                    10, true, true);
                if (fs::exists(art_profraw) && fs::file_size(art_profraw) > 0) {
                    profraw_inputs.push_back(art_profraw.string());
                    ++art_flushed;
                }
            }
            if (artifact_paths.empty()) {
                stats.coverage_scope = profraw_inputs.empty() ? "none" : "corpus_only";
                stats.coverage_complete = !profraw_inputs.empty();
            } else if (art_flushed == artifact_paths.size()) {
                stats.coverage_scope = "corpus_and_artifacts";
                stats.coverage_complete = true;
            } else {
                stats.coverage_scope = profraw_inputs.empty() ? "none" : "corpus_only";
                stats.coverage_complete = false;
                stats.coverage_note =
                    "crashing process exited before LLVM profile flush; coverage reflects corpus replay only and "
                    "excludes " +
                    std::to_string(artifact_paths.size() - art_flushed) + " crashing artifact(s)";
            }
        }

        if (profraw_inputs.empty()) {
            stats.coverage_ok = false;
            stats.coverage_complete = false;
            stats.coverage_scope = "none";
            stats.coverage_error = "no LLVM profile data produced (binary may lack -fcoverage-mapping)";
        } else {
            const std::string profdata_bin = read_env_or("MUTFORGE_LLVM_PROFDATA", "llvm-profdata");
            std::vector<std::string> merge_argv = {profdata_bin, "merge", "-sparse"};
            for (const auto& p : profraw_inputs) {
                merge_argv.push_back(p);
            }
            merge_argv.push_back("-o");
            merge_argv.push_back(profdata.string());
            auto merge = run_process(merge_argv, {}, 30, true);
            if (merge.launch_failed || merge.exit_code != 0 || !fs::exists(profdata)) {
                stats.coverage_ok = false;
                stats.coverage_complete = false;
                stats.coverage_error = profdata_bin + " merge failed (exit=" + std::to_string(merge.exit_code) +
                                       "): " + extract_last_nonempty_line(merge.output);
                std::cerr << "[mutforge] warning: " << stats.coverage_error << "\n";
            } else {
                try {
                    FrontierOptions fopts;
                    fopts.min_hits = cov_min_hits;
                    fopts.top_k = 10;
                    fopts.path_filter = opt.path_filter;
                    stats.frontier = analyze_profdata(opt.bin_path, profdata.string(), fopts);
                    stats.coverage_ok = true;
                } catch (const std::exception& e) {
                    stats.coverage_ok = false;
                    stats.coverage_complete = false;
                    stats.coverage_error = std::string("llvm-cov export failed: ") + e.what();
                    std::cerr << "[mutforge] warning: " << stats.coverage_error << "\n";
                }
            }
        }
    }

    // Append this invocation's execution record to run.json["runs"].
    if (!stats.manifest_path.empty() && manifest.is_object()) {
        if (!manifest.contains("runs") || !manifest.at("runs").is_array()) {
            manifest["runs"] = Json::array();
        }
        Json rec = Json::object();
        rec["started_utc"] = run_started_utc;
        rec["resumed"] = opt.resume;
        rec["effective_jobs"] = effective_jobs;
        rec["configured_workers"] = configured_workers;
        rec["workers_mode"] = configured_workers > 0 ? "fixed" : "auto";
        rec["target_cwd_abs"] = target_cwd_abs;
        rec["input_corpus_sha256"] = input_corpus_sha256;
        rec["corpus_sha256_at_start"] = corpus_sha256_at_start;
        rec["time_budget_sec"] = opt.duration_sec;
        rec["hard_timeout_sec"] = hard_timeout_sec;
        rec["elapsed_sec"] = stats.elapsed_sec;
        rec["total_runs"] = stats.total_runs;
        rec["stop_reason"] = stats.stop_reason;
        rec["ok"] = stats.ok;
        rec["new_crash_files"] = stats.new_crash_files;
        rec["coverage_scope"] = stats.coverage_scope;
        rec["coverage_complete"] = stats.coverage_complete;
        manifest["runs"].as_array().push_back(std::move(rec));
        write_text_file(manifest_path.string(), manifest.dump(2) + "\n");
    }

    std::cerr << "[mutforge] finished in " << std::fixed << std::setprecision(2) << stats.elapsed_sec
              << "s (execs=" << stats.total_runs << ", stop_reason=" << stats.stop_reason
              << ", coverage_scope=" << stats.coverage_scope << ", unique_crashes=" << stats.unique_crashes << ")\n";
    return stats;
}

// ============================================================================
// fuzz
// ============================================================================

void print_fuzz_help() {
    std::cout
        << "Usage: mutforge fuzz <fuzzer_bin> [options]\n\n"
        << "Run a fail-closed LibFuzzer campaign in an isolated run directory.\n\n"
        << "Options:\n"
        << "  --spec <spec.json>        FrameSpec for MutForge structure-aware mutator\n"
        << "  --time <sec>              Fuzzing time budget in seconds (1..86400, default: 15)\n"
        << "  --corpus <dir>            Copy initial seeds from an existing corpus directory\n"
        << "  --auto-seed <N>           Explicitly generate N initial seeds from --spec (0..100000, default: 0)\n"
        << "  --dict <file>             Pass LibFuzzer dictionary (-dict=<file>)\n"
        << "  --jobs <N>                Pass LibFuzzer -jobs=<N>\n"
        << "  --workers <N>             Pass LibFuzzer -workers=<N>\n"
        << "  --rss-limit-mb <MB>       Pass LibFuzzer -rss_limit_mb=<MB>\n"
        << "  --timeout-per-input <sec> Pass LibFuzzer -timeout=<sec>\n"
        << "  --fuzzer-arg <flag>       Pass an extra raw LibFuzzer flag (repeatable)\n"
        << "  --target-cwd <dir>        Run the target with this cwd (default: caller cwd; multi-job: job_logs/)\n"
        << "  -o, --out <dir>           Output directory (default: ./mutforge_runs/fuzz_<timestamp>_<pid>)\n"
        << "  --resume                  Resume existing run in --out (verifies run.json identity)\n"
        << "  --overwrite               Clear managed corpus/artifacts/logs in --out before starting\n"
        << "  --filter <substr>         Filename substring filter for coverage summary\n"
        << "  -h, --help                Show this help\n";
}

int cmd_fuzz(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_fuzz_help();
        return 0;
    }
    if (args.empty() || (!args[0].empty() && args[0][0] == '-')) {
        throw CliUsageError("fuzz requires <fuzzer_bin> (see `mutforge fuzz --help`)");
    }

    CampaignOptions opt;
    opt.bin_path = args[0];
    std::string out_dir;

    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "--spec")
            opt.spec_path = require_value(args, i, "--spec");
        else if (args[i] == "--time")
            opt.duration_sec = static_cast<int>(parse_int_strict(require_value(args, i, "--time"), "--time", 1, 86400));
        else if (args[i] == "--out" || args[i] == "-o")
            out_dir = require_value(args, i, args[i]);
        else if (args[i] == "--filter")
            opt.path_filter = require_value(args, i, "--filter");
        else if (args[i] == "--corpus")
            opt.seed_corpus = require_value(args, i, "--corpus");
        else if (args[i] == "--auto-seed")
            opt.auto_seed_count = static_cast<size_t>(
                parse_int_strict(require_value(args, i, "--auto-seed"), "--auto-seed", 0, kMaxSeedCount));
        else if (args[i] == "--dict") {
            const std::string dict_path = require_value(args, i, "--dict");
            ensure_regular_file(dict_path, "dictionary file");
            opt.dict_path = dict_path;
            opt.extra_fuzzer_args.push_back("-dict=" + dict_path);
        } else if (args[i] == "--jobs") {
            const auto j = parse_int_strict(require_value(args, i, "--jobs"), "--jobs", 1, 1024);
            opt.jobs = static_cast<int>(j);
            opt.extra_fuzzer_args.push_back("-jobs=" + std::to_string(j));
        } else if (args[i] == "--workers") {
            const auto w = parse_int_strict(require_value(args, i, "--workers"), "--workers", 1, 1024);
            opt.workers = static_cast<int>(w);
            opt.extra_fuzzer_args.push_back("-workers=" + std::to_string(w));
        } else if (args[i] == "--rss-limit-mb") {
            const auto mb = parse_int_strict(require_value(args, i, "--rss-limit-mb"), "--rss-limit-mb", 0, 1048576);
            opt.extra_fuzzer_args.push_back("-rss_limit_mb=" + std::to_string(mb));
        } else if (args[i] == "--timeout-per-input") {
            const auto to =
                parse_int_strict(require_value(args, i, "--timeout-per-input"), "--timeout-per-input", 1, 3600);
            opt.extra_fuzzer_args.push_back("-timeout=" + std::to_string(to));
        } else if (args[i] == "--fuzzer-arg") {
            opt.extra_fuzzer_args.push_back(require_value(args, i, "--fuzzer-arg"));
        } else if (args[i] == "--target-cwd") {
            opt.target_cwd = require_value(args, i, "--target-cwd");
        } else if (args[i] == "--resume")
            opt.resume = true;
        else if (args[i] == "--overwrite")
            opt.overwrite = true;
        else
            throw CliUsageError("unknown option for fuzz: " + args[i]);
    }

    if (opt.resume && opt.overwrite) {
        throw CliUsageError("--resume and --overwrite are mutually exclusive");
    }
    opt.work_dir = out_dir.empty() ? make_default_run_dir("fuzz") : fs::path(out_dir);

    auto st = run_campaign(opt);

    Json report = Json::object();
    report["ok"] = st.ok;
    report["stop_reason"] = st.stop_reason;
    if (!opt.spec_path.empty())
        report["runtime_verified"] = st.runtime_verified;
    if (!st.error.empty())
        report["error"] = st.error;
    report["run_dir"] = st.run_dir;
    if (!st.manifest_path.empty())
        report["manifest_path"] = st.manifest_path;
    report["time_budget_sec"] = st.time_budget_sec;
    report["hard_timeout_sec"] = st.hard_timeout_sec;
    report["initial_seeds"] = st.initial_seeds;
    report["elapsed_sec"] = st.elapsed_sec;
    report["total_runs"] = st.total_runs;
    report["execs_per_sec"] = st.execs_per_sec;
    report["crash_files"] = st.crash_files;
    report["new_crash_files"] = st.new_crash_files;
    report["unique_crashes"] = st.unique_crashes;
    report["undeduplicated_crashes"] = st.undeduplicated_crashes;
    report["dedup_complete"] = st.dedup_complete;
    report["first_crash"] = st.first_crash;
    Json run_stats = Json::object();
    run_stats["elapsed_sec"] = st.elapsed_sec;
    run_stats["total_runs"] = st.total_runs;
    run_stats["execs_per_sec"] = st.execs_per_sec;
    run_stats["new_crash_files"] = st.new_crash_files;
    run_stats["corpus_seeds_at_start"] = st.initial_seeds;
    report["run_stats"] = std::move(run_stats);
    Json art_store = Json::object();
    art_store["total_crash_files"] = st.crash_files;
    art_store["unique_crashes"] = st.unique_crashes;
    art_store["undeduplicated_crashes"] = st.undeduplicated_crashes;
    art_store["dedup_complete"] = st.dedup_complete;
    art_store["first_crash"] = st.first_crash;
    report["artifact_store"] = std::move(art_store);
    report["coverage_ok"] = st.coverage_ok;
    report["coverage_complete"] = st.coverage_complete;
    report["coverage_scope"] = st.coverage_scope;
    if (!st.coverage_note.empty())
        report["coverage_note"] = st.coverage_note;
    if (!st.coverage_error.empty())
        report["coverage_error"] = st.coverage_error;
    report["coverage"] = st.frontier.to_json();
    std::cout << report.dump(2) << "\n";
    return st.ok ? 0 : 1;
}

// ============================================================================
// frontier
// ============================================================================

void print_frontier_help() {
    std::cout << "Usage: mutforge frontier --binary <bin> --profdata <file.profdata> [options]\n\n"
              << "Find top stuck frontier branches (high hits on one side, 0 on the other).\n\n"
              << "Options:\n"
              << "  --binary <bin>            Coverage-instrumented binary (required)\n"
              << "  --profdata <file>         Merged .profdata file (required)\n"
              << "  --min-hits <N>            Minimum taken-side hits (default: 5)\n"
              << "  --top <K>                 Maximum branches to return (default: 10)\n"
              << "  --filter <substr>         Filename substring filter\n"
              << "  -o, --out <out.json>      Write JSON report to file instead of stdout\n"
              << "  -h, --help                Show this help\n";
}

int cmd_frontier(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_frontier_help();
        return 0;
    }
    std::string bin_path;
    std::string profdata_path;
    std::string out_path;
    FrontierOptions opts;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--binary")
            bin_path = require_value(args, i, "--binary");
        else if (args[i] == "--profdata")
            profdata_path = require_value(args, i, "--profdata");
        else if (args[i] == "--min-hits")
            opts.min_hits = static_cast<uint64_t>(
                parse_int_strict(require_value(args, i, "--min-hits"), "--min-hits", 0, 1000000000));
        else if (args[i] == "--top")
            opts.top_k = static_cast<size_t>(parse_int_strict(require_value(args, i, "--top"), "--top", 1, 10000));
        else if (args[i] == "--filter")
            opts.path_filter = require_value(args, i, "--filter");
        else if (args[i] == "-o" || args[i] == "--out")
            out_path = require_value(args, i, args[i]);
        else
            throw CliUsageError("unknown option for frontier: " + args[i]);
    }
    if (bin_path.empty() || profdata_path.empty()) {
        throw CliUsageError("frontier requires --binary and --profdata");
    }
    ensure_executable_file(bin_path, "binary");
    ensure_regular_file(profdata_path, "profdata file");

    auto rep = analyze_profdata(bin_path, profdata_path, opts);
    std::string txt = rep.to_json().dump(2) + "\n";
    if (!out_path.empty()) {
        write_text_file(out_path, txt);
    } else {
        std::cout << txt;
    }
    return 0;
}

// ============================================================================
// prove
// ============================================================================

void print_prove_help() {
    std::cout << "Usage: mutforge prove --binary <bin> --crash <input> [options]\n\n"
              << "Reproduce a crash under ASan/UBSan or fatal signal, compute normalized stack hash\n"
              << "(including file:line), optionally minimize the PoC, and emit a C reproducer harness.\n"
              << "Ordinary non-zero exits, timeouts, and launch errors are NOT classified as crashes.\n\n"
              << "Options:\n"
              << "  --binary <bin>            Sanitizer-instrumented target binary (required)\n"
              << "  --crash <input>           Crashing input file (required)\n"
              << "  --minimize <out_poc>      Minimize crash input using LibFuzzer -minimize_crash=1\n"
              << "  --emit-repro <out.c>      Emit C reproducer harness embedding PoC bytes\n"
              << "  --target-fn <fn>          Entry function name for C harness (default: LLVMFuzzerTestOneInput)\n"
              << "  -h, --help                Show this help\n";
}

int cmd_prove(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_prove_help();
        return 0;
    }
    std::string bin_path;
    std::string crash_path;
    std::string min_out;
    std::string repro_c;
    std::string target_fn = "LLVMFuzzerTestOneInput";

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--binary")
            bin_path = require_value(args, i, "--binary");
        else if (args[i] == "--crash")
            crash_path = require_value(args, i, "--crash");
        else if (args[i] == "--minimize")
            min_out = require_value(args, i, "--minimize");
        else if (args[i] == "--emit-repro")
            repro_c = require_value(args, i, "--emit-repro");
        else if (args[i] == "--target-fn")
            target_fn = require_value(args, i, "--target-fn");
        else
            throw CliUsageError("unknown option for prove: " + args[i]);
    }
    if (bin_path.empty() || crash_path.empty()) {
        throw CliUsageError("prove requires --binary and --crash");
    }
    ensure_regular_file(crash_path, "crash input");

    auto rep = prove_crash(bin_path, crash_path);
    std::string effective_poc = crash_path;
    bool minimized = false;
    std::string minimize_note;
    if (rep.crashed && !min_out.empty()) {
        if (minimize_crash_input(bin_path, crash_path, min_out)) {
            auto min_rep = prove_crash(bin_path, min_out);
            const bool same_crash = min_rep.crashed && (!rep.deduplicated ||
                                                        (min_rep.deduplicated && min_rep.stack_hash == rep.stack_hash));
            if (same_crash) {
                minimized = true;
                effective_poc = min_out;
                rep = std::move(min_rep);
            } else {
                std::error_code ec;
                fs::remove(min_out, ec);
                minimize_note = "minimized input drifted to a different crash (expected stack_hash " + rep.stack_hash +
                                ", got " + min_rep.stack_hash + "); keeping original PoC";
                std::cerr << "[mutforge] warning: " << minimize_note << "\n";
            }
        }
    }
    if (rep.crashed && !repro_c.empty()) {
        emit_c_reproducer(effective_poc, repro_c, target_fn);
    }

    Json out = rep.to_json();
    out["poc_path"] = effective_poc;
    out["poc_bytes"] = fs::exists(effective_poc) ? static_cast<uint64_t>(fs::file_size(effective_poc)) : uint64_t{0};
    out["minimized"] = minimized;
    if (!minimize_note.empty()) {
        out["minimize_note"] = minimize_note;
    }
    if (!repro_c.empty() && rep.crashed) {
        out["reproducer_c"] = repro_c;
    }
    std::cout << out.dump(2) << "\n";
    return rep.crashed ? 0 : 1;
}

// ============================================================================
// verify-patch
// ============================================================================

void print_verify_patch_help() {
    std::cout << "Usage: mutforge verify-patch --before <bin_old> --after <bin_new> --poc <input>\n\n"
              << "Verify that a PoC triggers a real crash (sanitizer or fatal signal) on --before\n"
              << "and exits cleanly (code 0, no signal, no timeout) on --after.\n\n"
              << "Options:\n"
              << "  --before <bin_old>        Vulnerable target binary (required)\n"
              << "  --after <bin_new>         Patched target binary (required)\n"
              << "  --poc <input>             PoC input file (required)\n"
              << "  -h, --help                Show this help\n";
}

int cmd_verify_patch(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_verify_patch_help();
        return 0;
    }
    std::string before_bin;
    std::string after_bin;
    std::string poc_path;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--before")
            before_bin = require_value(args, i, "--before");
        else if (args[i] == "--after")
            after_bin = require_value(args, i, "--after");
        else if (args[i] == "--poc")
            poc_path = require_value(args, i, "--poc");
        else
            throw CliUsageError("unknown option for verify-patch: " + args[i]);
    }
    if (before_bin.empty() || after_bin.empty() || poc_path.empty()) {
        throw CliUsageError("verify-patch requires --before, --after, and --poc");
    }
    ensure_regular_file(poc_path, "PoC input");

    auto res = verify_patch(before_bin, after_bin, poc_path);
    std::cout << res.to_json().dump(2) << "\n";
    return res.status == PatchStatus::Fixed ? 0 : 1;
}

// ============================================================================
// bench
// ============================================================================

void print_bench_help() {
    std::cout << "Usage: mutforge bench --plain <plain_bin> --mutforge <mf_bin> --spec <spec.json> [options]\n\n"
              << "Fair A/B comparison between Plain LibFuzzer and MutForge using identical initial\n"
              << "corpus (empty by default, or identical --corpus) and identical time budget.\n\n"
              << "Options:\n"
              << "  --plain <bin>             Plain LibFuzzer binary (required)\n"
              << "  --mutforge <bin>          MutForge-linked LibFuzzer binary (required)\n"
              << "  --spec <spec.json>        FrameSpec JSON for MutForge (required)\n"
              << "  --time <sec>              Time budget per engine in seconds (1..86400, default: 15)\n"
              << "  --seed <N>                Pass the same LibFuzzer random seed to both engines\n"
              << "  --corpus <dir>            Shared initial corpus copied identically to both engines\n"
              << "  --filter <substr>               Filename substring filter for coverage summary\n"
              << "  --require-complete-coverage     Fail non-zero if either side lacks complete campaign coverage\n"
              << "  --json                          Emit stable machine-readable benchmark JSON instead of Markdown\n"
              << "  -o, --out <dir>                 Output dir (default: ./mutforge_runs/bench_<timestamp>_<pid>)\n"
              << "  --overwrite                     Clear managed plain/ and mutforge/ subdirs inside --out\n"
              << "  -h, --help                      Show this help\n";
}

int cmd_bench(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_bench_help();
        return 0;
    }
    std::string plain_bin;
    std::string mf_bin;
    std::string spec_path;
    std::string path_filter;
    std::string seed_corpus;
    std::string out_dir;
    bool overwrite = false;
    bool require_complete_cov = false;
    bool json_output = false;
    std::string random_seed;
    int duration = 15;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--plain")
            plain_bin = require_value(args, i, "--plain");
        else if (args[i] == "--mutforge")
            mf_bin = require_value(args, i, "--mutforge");
        else if (args[i] == "--spec")
            spec_path = require_value(args, i, "--spec");
        else if (args[i] == "--time")
            duration = static_cast<int>(parse_int_strict(require_value(args, i, "--time"), "--time", 1, 86400));
        else if (args[i] == "--corpus")
            seed_corpus = require_value(args, i, "--corpus");
        else if (args[i] == "--filter")
            path_filter = require_value(args, i, "--filter");
        else if (args[i] == "--require-complete-coverage")
            require_complete_cov = true;
        else if (args[i] == "--json")
            json_output = true;
        else if (args[i] == "--seed")
            random_seed = require_value(args, i, "--seed");
        else if (args[i] == "--out" || args[i] == "-o")
            out_dir = require_value(args, i, args[i]);
        else if (args[i] == "--overwrite")
            overwrite = true;
        else
            throw CliUsageError("unknown option for bench: " + args[i]);
    }
    if (plain_bin.empty() || mf_bin.empty() || spec_path.empty()) {
        throw CliUsageError("bench requires --plain, --mutforge, and --spec");
    }

    const fs::path base_dir = out_dir.empty() ? make_default_run_dir("bench") : fs::path(out_dir);

    CampaignOptions plain_opt;
    plain_opt.bin_path = plain_bin;
    plain_opt.duration_sec = duration;
    plain_opt.work_dir = base_dir / "plain";
    plain_opt.path_filter = path_filter;
    plain_opt.seed_corpus = seed_corpus;
    plain_opt.auto_seed_count = 0; // Strictly identical initial conditions!
    plain_opt.overwrite = overwrite;
    if (!random_seed.empty())
        plain_opt.extra_fuzzer_args.push_back("-seed=" + random_seed);

    CampaignOptions mf_opt;
    mf_opt.bin_path = mf_bin;
    mf_opt.spec_path = spec_path;
    mf_opt.duration_sec = duration;
    mf_opt.work_dir = base_dir / "mutforge";
    mf_opt.path_filter = path_filter;
    mf_opt.seed_corpus = seed_corpus;
    mf_opt.auto_seed_count = 0; // Strictly identical initial conditions!
    mf_opt.overwrite = overwrite;
    if (!random_seed.empty())
        mf_opt.extra_fuzzer_args.push_back("-seed=" + random_seed);

    // Fast pre-flight validation of both binaries and MutForge runtime handshake BEFORE spending Plain's time budget!
    ensure_executable_file(plain_bin, "plain fuzzer binary");
    ensure_executable_file(mf_bin, "mutforge fuzzer binary");
    auto mf_spec = FrameSpec::load_file(spec_path);
    const std::string mf_spec_sha256 = sha256_file_hex(spec_path);
    fs::create_directories(base_dir);
    {
        const fs::path caller_cwd = fs::current_path().lexically_normal();
        std::string pre_reason;
        std::string pre_err;
        if (!preflight_runtime_handshake(
                fs::absolute(mf_bin).lexically_normal().string(), fs::absolute(spec_path).lexically_normal().string(),
                mf_spec_sha256, mf_spec.name, fs::absolute(base_dir / ".mutforge_bench_preflight").lexically_normal(),
                caller_cwd.string(), pre_reason, pre_err)) {
            std::cerr << "bench preflight failed on mutforge engine (" << pre_reason << "): " << pre_err << "\n";
            return 1;
        }
    }

    auto plain_st = run_campaign(plain_opt);
    if (!plain_st.ok) {
        std::cerr << "bench failed on plain engine (" << plain_st.stop_reason << "): " << plain_st.error << "\n";
        return 1;
    }
    auto mf_st = run_campaign(mf_opt);
    if (!mf_st.ok) {
        std::cerr << "bench failed on mutforge engine (" << mf_st.stop_reason << "): " << mf_st.error << "\n";
        return 1;
    }
    if (!plain_st.coverage_ok || !mf_st.coverage_ok) {
        if (!plain_st.coverage_ok) {
            std::cerr << "bench coverage failed on plain engine: " << plain_st.coverage_error << "\n";
        }
        if (!mf_st.coverage_ok) {
            std::cerr << "bench coverage failed on mutforge engine: " << mf_st.coverage_error << "\n";
        }
        std::cerr << "bench aborted: source coverage is required for A/B comparison (ensure llvm-profdata/llvm-cov "
                     "are in PATH and targets were built with -fprofile-instr-generate -fcoverage-mapping)\n";
        return 1;
    }
    if (require_complete_cov && (!plain_st.coverage_complete || !mf_st.coverage_complete)) {
        std::cerr << "bench aborted (--require-complete-coverage): coverage is incomplete on one or both engines "
                     "(plain="
                  << plain_st.coverage_scope << ", mutforge=" << mf_st.coverage_scope << ")\n";
        return 1;
    }

    auto fmt_crashes = [](const CampaignStats& s) -> std::string {
        if (s.undeduplicated_crashes == 0)
            return std::to_string(s.unique_crashes);
        return std::to_string(s.unique_crashes) + " (+" + std::to_string(s.undeduplicated_crashes) + " undedup)";
    };

    auto pct = [](uint64_t cov, uint64_t tot) -> double {
        return tot == 0 ? 0.0 : (100.0 * static_cast<double>(cov) / static_cast<double>(tot));
    };

    auto fmt_cov_cell = [&](const CampaignStats& s, uint64_t cov, uint64_t tot) -> std::string {
        if (!s.coverage_complete) {
            return "N/A (" + s.coverage_scope + ")";
        }
        std::ostringstream oss;
        oss << cov << "/" << tot << " (" << std::fixed << std::setprecision(1) << pct(cov, tot) << "%)";
        return oss.str();
    };

    if (json_output) {
        auto engine_json = [](const CampaignStats& s) {
            Json j = Json::object();
            j["ok"] = s.ok;
            j["stop_reason"] = s.stop_reason;
            j["elapsed_sec"] = s.elapsed_sec;
            j["time_budget_sec"] = s.time_budget_sec;
            j["hard_timeout_sec"] = s.hard_timeout_sec;
            j["total_runs"] = s.total_runs;
            j["execs_per_sec"] = s.execs_per_sec;
            j["coverage_ok"] = s.coverage_ok;
            j["coverage_complete"] = s.coverage_complete;
            j["coverage_scope"] = s.coverage_scope;
            j["coverage_note"] = s.coverage_note;
            j["crash_files"] = static_cast<uint64_t>(s.crash_files);
            j["new_crash_files"] = static_cast<uint64_t>(s.new_crash_files);
            j["unique_crashes"] = static_cast<uint64_t>(s.unique_crashes);
            j["undeduplicated_crashes"] = static_cast<uint64_t>(s.undeduplicated_crashes);
            j["dedup_complete"] = s.dedup_complete;
            j["coverage"] = s.frontier.to_json();
            return j;
        };

        Json report = Json::object();
        report["schema_version"] = 1;
        Json config = Json::object();
        config["run_dir"] = base_dir.string();
        config["time_budget_sec"] = duration;
        config["initial_seeds"] = static_cast<uint64_t>(plain_st.initial_seeds);
        config["initial_seeds_identical"] = plain_st.initial_seeds == mf_st.initial_seeds;
        config["spec_path"] = spec_path;
        config["spec_sha256"] = mf_spec_sha256;
        config["target_filter"] = path_filter;
        config["plain_binary_sha256"] = sha256_file_hex(plain_bin);
        config["mutforge_binary_sha256"] = sha256_file_hex(mf_bin);
        config["require_complete_coverage"] = require_complete_cov;
        report["configuration"] = std::move(config);

        const bool comparable =
            plain_st.coverage_ok && mf_st.coverage_ok && plain_st.coverage_complete && mf_st.coverage_complete;
        const double plain_branch =
            pct(plain_st.frontier.summary.branches_covered, plain_st.frontier.summary.branches_total);
        const double mf_branch = pct(mf_st.frontier.summary.branches_covered, mf_st.frontier.summary.branches_total);
        const double plain_line = pct(plain_st.frontier.summary.lines_covered, plain_st.frontier.summary.lines_total);
        const double mf_line = pct(mf_st.frontier.summary.lines_covered, mf_st.frontier.summary.lines_total);

        Json comparison = Json::object();
        comparison["coverage_comparable"] = comparable;
        if (comparable) {
            comparison["branch_delta_pp"] = mf_branch - plain_branch;
            comparison["line_delta_pp"] = mf_line - plain_line;
            comparison["branch_winner"] =
                mf_branch > plain_branch ? "mutforge" : (plain_branch > mf_branch ? "plain" : "tie");
            comparison["line_winner"] = mf_line > plain_line ? "mutforge" : (plain_line > mf_line ? "plain" : "tie");
        } else {
            comparison["branch_delta_pp"] = nullptr;
            comparison["line_delta_pp"] = nullptr;
            comparison["branch_winner"] = nullptr;
            comparison["line_winner"] = nullptr;
        }
        report["comparison"] = std::move(comparison);

        Json engines = Json::object();
        engines["plain_libfuzzer"] = engine_json(plain_st);
        engines["mutforge"] = engine_json(mf_st);
        report["engines"] = std::move(engines);
        std::cout << report.dump(2) << "\n";
        return 0;
    }

    std::cout << "Run directory: " << base_dir.string() << " | Budget: " << duration
              << "s | Initial seeds: " << plain_st.initial_seeds << " (identical for both engines)\n";
    if (!plain_st.coverage_complete) {
        std::cout << "Note (Plain): " << plain_st.coverage_note
                  << " (partial corpus_only: " << plain_st.frontier.summary.branches_covered << "/"
                  << plain_st.frontier.summary.branches_total << " branches, "
                  << plain_st.frontier.summary.lines_covered << "/" << plain_st.frontier.summary.lines_total
                  << " lines)\n";
    }
    if (!mf_st.coverage_complete) {
        std::cout << "Note (MutForge): " << mf_st.coverage_note
                  << " (partial corpus_only: " << mf_st.frontier.summary.branches_covered << "/"
                  << mf_st.frontier.summary.branches_total << " branches, " << mf_st.frontier.summary.lines_covered
                  << "/" << mf_st.frontier.summary.lines_total << " lines)\n";
    }
    std::cout << std::fixed << std::setprecision(1);
    std::cout << "\n| Engine | Elapsed (s) | Stop Reason | Coverage Scope | Execs | Branch Coverage | Line Coverage | "
                 "Unique Crashes |\n";
    std::cout << "| :--- | ---: | :--- | :--- | ---: | ---: | ---: | ---: |\n";
    std::cout << "| Plain LibFuzzer | " << plain_st.elapsed_sec << " | " << plain_st.stop_reason << " | "
              << plain_st.coverage_scope << " | " << plain_st.total_runs << " | "
              << fmt_cov_cell(plain_st, plain_st.frontier.summary.branches_covered,
                              plain_st.frontier.summary.branches_total)
              << " | "
              << fmt_cov_cell(plain_st, plain_st.frontier.summary.lines_covered, plain_st.frontier.summary.lines_total)
              << " | " << fmt_crashes(plain_st) << " |\n";
    std::cout << "| **MutForge** | " << mf_st.elapsed_sec << " | " << mf_st.stop_reason << " | " << mf_st.coverage_scope
              << " | " << mf_st.total_runs << " | "
              << fmt_cov_cell(mf_st, mf_st.frontier.summary.branches_covered, mf_st.frontier.summary.branches_total)
              << " | " << fmt_cov_cell(mf_st, mf_st.frontier.summary.lines_covered, mf_st.frontier.summary.lines_total)
              << " | " << fmt_crashes(mf_st) << " |\n\n";
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc < 2) {
            print_usage();
            return 2;
        }
        const std::string cmd = argv[1];
        std::vector<std::string> args;
        for (int i = 2; i < argc; ++i)
            args.emplace_back(argv[i]);

        if (cmd == "-h" || cmd == "--help" || cmd == "help") {
            print_usage();
            return 0;
        }
        if (cmd == "-V" || cmd == "--version" || cmd == "version") {
            std::cout << "mutforge 0.4.0\n";
            return 0;
        }
        if (cmd == "extract")
            return cmd_extract(args);
        if (cmd == "draft")
            return cmd_draft(args);
        if (cmd == "validate")
            return cmd_validate(args);
        if (cmd == "seed")
            return cmd_seed(args);
        if (cmd == "fuzz")
            return cmd_fuzz(args);
        if (cmd == "frontier")
            return cmd_frontier(args);
        if (cmd == "prove")
            return cmd_prove(args);
        if (cmd == "verify-patch")
            return cmd_verify_patch(args);
        if (cmd == "bench")
            return cmd_bench(args);

        std::cerr << "unknown command: " << cmd << "\n";
        print_usage();
        return 2;
    } catch (const CliUsageError& e) {
        std::cerr << "mutforge usage error: " << e.what() << "\n";
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "mutforge error: " << e.what() << "\n";
        return 1;
    }
}
