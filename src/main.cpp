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
    std::cout << "MutForge v0.3.0 - C++20 Structure-Aware Fuzzing & Crash-Proving Engine\n\n"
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
    const fs::path managed_dirs[] = {work_dir / "corpus", work_dir / "artifacts"};
    for (const auto& d : managed_dirs) {
        if (fs::exists(d))
            fs::remove_all(d);
    }
    const fs::path managed_files[] = {work_dir / "fuzzer.log", work_dir / "campaign.profraw",
                                      work_dir / "campaign.profdata", work_dir / "replay.profraw"};
    for (const auto& f : managed_files) {
        std::error_code ec;
        fs::remove(f, ec);
    }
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

DraftFieldMapping map_ir_field(const FieldIR& f, const std::string& endian) {
    DraftFieldMapping m;
    Json obj = Json::object();
    obj["name"] = f.name;
    const std::string& type_for_size = !f.desugared_type.empty() ? f.desugared_type : f.type;
    const std::string lname = to_lower_copy(f.name);

    if (auto arr = parse_fixed_array_type(type_for_size)) {
        const size_t elem_sz = scalar_type_bytes(arr->first);
        const size_t total_bytes = elem_sz > 0 ? arr->second * elem_sz : arr->second;
        obj["type"] = "bytes";
        obj["min_len"] = total_bytes;
        obj["max_len"] = total_bytes;
        if (lname.find("magic") != std::string::npos || lname.find("sig") != std::string::npos) {
            m.note = "field '" + f.name + "' looks like a magic/signature: consider replacing with const_bytes";
        } else if (elem_sz == 0) {
            m.note = "field '" + f.name + "' (" + f.type + ") approximated as fixed bytes";
        }
        m.field_json = std::move(obj);
        return m;
    }

    size_t sz = scalar_type_bytes(type_for_size);
    if (sz == 0)
        sz = scalar_type_bytes(f.type);
    if (sz == 1) {
        obj["type"] = "u8";
    } else if (sz == 2) {
        obj["type"] = "u16";
        obj["endian"] = endian;
    } else if (sz == 4) {
        obj["type"] = "u32";
        obj["endian"] = endian;
    } else if (sz == 8) {
        obj["type"] = "u64";
        obj["endian"] = endian;
    } else {
        obj["type"] = "bytes";
        obj["min_len"] = 4;
        obj["max_len"] = 4;
        m.note = "field '" + f.name + "' has non-scalar type '" + f.type + "' -> placeholder 4-byte field";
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
    spec["description"] = "Draft FrameSpec scaffolded from struct " + chosen->name + " in " + src +
                          " (review endianness, magic constants, length_of, and checksums)";
    spec["max_frame_size"] = 4096;

    Json fields = Json::array();
    std::vector<std::string> notes;
    std::unordered_set<std::string> used_names;
    for (const auto& f : chosen->fields) {
        if (f.name.empty() || !used_names.insert(f.name).second)
            continue;
        auto mapped = map_ir_field(f, endian);
        fields.as_array().push_back(std::move(mapped.field_json));
        if (!mapped.note.empty())
            notes.push_back(std::move(mapped.note));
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
        FrameInstance parsed;
        if (!parse_frame(spec, bytes, parsed)) {
            self_roundtrip_ok = false;
            self_err = "FAILED round-trip parse on generated seed #" + std::to_string(s);
            break;
        }
        auto reser = serialize_frame(spec, parsed, true);
        if (reser.bytes != bytes) {
            self_roundtrip_ok = false;
            self_err = "FAILED round-trip serialization invariants on seed #" + std::to_string(s);
            break;
        }
    }

    size_t samples_passed = 0;
    size_t samples_failed = 0;
    Json sample_arr = Json::array();
    for (const auto& sp : sample_paths) {
        auto raw = read_bytes_file(sp);
        FrameInstance parsed;
        const bool ok = parse_frame(spec, raw, parsed);
        bool reser_ok = false;
        if (ok) {
            auto reser = serialize_frame(spec, parsed, true);
            reser_ok = !reser.bytes.empty() || raw.empty();
        }
        const bool pass = ok && reser_ok;
        if (pass)
            ++samples_passed;
        else
            ++samples_failed;
        Json sr = Json::object();
        sr["path"] = sp;
        sr["bytes"] = raw.size();
        sr["parsed"] = ok;
        sr["ok"] = pass;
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
    fs::create_directories(out_dir);
    for (size_t i = 0; i < count; ++i) {
        auto bytes = mut.generate_bytes(0x1000ULL + i, spec.max_frame_size);
        char fname[64];
        std::snprintf(fname, sizeof(fname), "seed_%05zu.bin", i);
        write_bytes_file(fs::path(out_dir) / fname, bytes);
    }
    std::cout << "Generated " << count << " structured seeds in " << out_dir << "\n";
    return 0;
}

// ============================================================================
// fuzz / bench campaign engine
// ============================================================================

struct CampaignOptions {
    std::string bin_path;
    std::string spec_path;
    int duration_sec = 15;
    fs::path work_dir;
    std::string path_filter;
    std::string seed_corpus;
    size_t auto_seed_count = 0; // Explicit only; default 0 for fair comparison
    bool resume = false;
    bool overwrite = false;
};

struct CampaignStats {
    bool ok = false;
    std::string stop_reason; // time_budget, crash_found, launch_error, runtime_error, hard_timeout, no_fuzzer_stats,
                             // nonzero_exit, signal
    std::string error;
    std::string run_dir;
    int time_budget_sec = 0;
    size_t initial_seeds = 0;
    int exit_code = -1;
    int term_signal = 0;
    double elapsed_sec = 0.0;
    uint64_t total_runs = 0;
    uint64_t execs_per_sec = 0;
    size_t crash_files = 0;
    size_t unique_crashes = 0;
    std::string first_crash;
    bool coverage_ok = false;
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

CampaignStats run_campaign(const CampaignOptions& opt) {
    CampaignStats stats;
    stats.run_dir = opt.work_dir.string();
    stats.time_budget_sec = opt.duration_sec;

    ensure_executable_file(opt.bin_path, "fuzzer binary");
    std::optional<FrameSpec> loaded_spec;
    if (!opt.spec_path.empty()) {
        loaded_spec = FrameSpec::load_file(opt.spec_path);
    }
    if (!opt.seed_corpus.empty()) {
        if (!fs::exists(opt.seed_corpus) || !fs::is_directory(opt.seed_corpus)) {
            throw std::runtime_error("seed corpus directory not found: " + opt.seed_corpus);
        }
    }

    const fs::path corpus_dir = opt.work_dir / "corpus";
    const fs::path artifact_dir = opt.work_dir / "artifacts";

    if (!opt.resume && (dir_has_entries(corpus_dir) || dir_has_entries(artifact_dir))) {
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
            char fname[32];
            std::snprintf(fname, sizeof(fname), "init_%04zu.bin", i);
            write_bytes_file(corpus_dir / fname, mut.generate_bytes(100 + i, loaded_spec->max_frame_size));
        }
    }

    // Count actual initial corpus files (including any resumed corpus).
    for (const auto& entry : fs::directory_iterator(corpus_dir)) {
        if (entry.is_regular_file())
            ++stats.initial_seeds;
    }

    const fs::path profraw = opt.work_dir / "campaign.profraw";
    const fs::path profdata = opt.work_dir / "campaign.profdata";

    std::vector<std::pair<std::string, std::string>> env = {
        {"LLVM_PROFILE_FILE", profraw.string()},
        {"ASAN_OPTIONS", "detect_leaks=0:symbolize=1:abort_on_error=0"},
        {"UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1"},
    };
    if (!opt.spec_path.empty()) {
        env.emplace_back("MUTFORGE_SPEC", opt.spec_path);
    }

    std::cerr << "[mutforge] running " << opt.bin_path << " (budget=" << opt.duration_sec
              << "s, initial_seeds=" << stats.initial_seeds << ", out=" << opt.work_dir.string() << ")...\n";

    const double t0 = monotonic_sec();
    double last_progress_t = t0;
    constexpr size_t kMaxFuzzerLogBytes = 2ULL * 1024ULL * 1024ULL;
    std::string fuzzer_log;
    std::string pending_line;

    auto proc =
        run_process({opt.bin_path, "-max_total_time=" + std::to_string(opt.duration_sec),
                     "-artifact_prefix=" + artifact_dir.string() + "/", "-print_final_stats=1", corpus_dir.string()},
                    env, opt.duration_sec + 15, true, true, [&](std::string_view chunk) {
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
                    });
    const double t1 = monotonic_sec();

    stats.elapsed_sec = t1 - t0;
    stats.exit_code = proc.exit_code;
    stats.term_signal = proc.term_signal;

    const auto parsed_runs = parse_stat_value(fuzzer_log, "stat::number_of_executed_units:");
    const auto parsed_eps = parse_stat_value(fuzzer_log, "stat::average_exec_per_sec:");
    stats.total_runs = parsed_runs.value_or(0);
    stats.execs_per_sec = parsed_eps.value_or(0);
    write_text_file((opt.work_dir / "fuzzer.log").string(), fuzzer_log);

    // Deduplicate and verify ONLY real crashes in artifacts/.
    std::unordered_set<std::string> seen_hashes;
    for (const auto& entry : fs::directory_iterator(artifact_dir)) {
        if (!entry.is_regular_file())
            continue;
        ++stats.crash_files;
        auto cr = prove_crash(opt.bin_path, entry.path().string(), 10);
        if (cr.crashed && !cr.stack_hash.empty()) {
            if (stats.first_crash.empty()) {
                stats.first_crash = entry.path().string();
            }
            seen_hashes.insert(cr.stack_hash);
        }
    }
    stats.unique_crashes = seen_hashes.size();

    // Fail-closed outcome classification.
    const bool has_rt_fatal = fuzzer_log.find("[mutforge_rt] fatal:") != std::string::npos;
    if (proc.launch_failed) {
        stats.ok = false;
        stats.stop_reason = "launch_error";
        stats.error = "failed to execute fuzzer binary: " + opt.bin_path;
    } else if (has_rt_fatal) {
        stats.ok = false;
        stats.stop_reason = "runtime_error";
        stats.error = "MutForge runtime aborted: " + extract_last_nonempty_line(fuzzer_log);
    } else if (proc.timed_out) {
        stats.ok = false;
        stats.stop_reason = "hard_timeout";
        stats.error = "fuzzer process exceeded hard timeout (" + std::to_string(opt.duration_sec + 15) + "s)";
    } else if (stats.unique_crashes > 0) {
        stats.ok = true;
        stats.stop_reason = "crash_found";
    } else if (parsed_runs.has_value() && proc.exit_code == 0 && proc.term_signal == 0) {
        stats.ok = true;
        stats.stop_reason = "time_budget";
    } else if (!parsed_runs.has_value()) {
        stats.ok = false;
        stats.stop_reason = "no_fuzzer_stats";
        stats.error = "target did not emit LibFuzzer execution stats (is it a LibFuzzer binary? exit=" +
                      std::to_string(proc.exit_code) + ", signal=" + std::to_string(proc.term_signal) + ")";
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

    // Collect source-based coverage only when campaign itself ran cleanly or found a crash.
    if (stats.ok) {
        const fs::path replay_profraw = opt.work_dir / "replay.profraw";
        fs::path active_profraw;
        uint64_t cov_min_hits = 5;

        if (fs::exists(profraw) && fs::file_size(profraw) > 0) {
            active_profraw = profraw;
        } else {
            auto replay = run_process(
                {opt.bin_path, "-runs=0", corpus_dir.string()},
                {{"LLVM_PROFILE_FILE", replay_profraw.string()}, {"ASAN_OPTIONS", "detect_leaks=0"}}, 30, true, true);
            if (!replay.launch_failed && fs::exists(replay_profraw) && fs::file_size(replay_profraw) > 0) {
                active_profraw = replay_profraw;
                cov_min_hits = 1;
            }
        }

        if (active_profraw.empty()) {
            stats.coverage_ok = false;
            stats.coverage_error = "no LLVM profile data produced (binary may lack -fcoverage-mapping)";
        } else {
            auto merge = run_process(
                {"llvm-profdata", "merge", "-sparse", active_profraw.string(), "-o", profdata.string()}, {}, 30, true);
            if (merge.launch_failed || merge.exit_code != 0 || !fs::exists(profdata)) {
                stats.coverage_ok = false;
                stats.coverage_error = "llvm-profdata merge failed (exit=" + std::to_string(merge.exit_code) +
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
                    stats.coverage_error = std::string("llvm-cov export failed: ") + e.what();
                    std::cerr << "[mutforge] warning: " << stats.coverage_error << "\n";
                }
            }
        }
    }

    std::cerr << "[mutforge] finished in " << std::fixed << std::setprecision(2) << stats.elapsed_sec
              << "s (execs=" << stats.total_runs << ", stop_reason=" << stats.stop_reason
              << ", unique_crashes=" << stats.unique_crashes << ")\n";
    return stats;
}

// ============================================================================
// fuzz
// ============================================================================

void print_fuzz_help() {
    std::cout << "Usage: mutforge fuzz <fuzzer_bin> [options]\n\n"
              << "Run a fail-closed LibFuzzer campaign in an isolated run directory.\n\n"
              << "Options:\n"
              << "  --spec <spec.json>        FrameSpec for MutForge structure-aware mutator\n"
              << "  --time <sec>              Fuzzing time budget in seconds (1..86400, default: 15)\n"
              << "  --corpus <dir>            Copy initial seeds from an existing corpus directory\n"
              << "  --auto-seed <N>           Explicitly generate N initial seeds from --spec (0..100000, default: 0)\n"
              << "  -o, --out <dir>           Output directory (default: ./mutforge_runs/fuzz_<timestamp>_<pid>)\n"
              << "  --resume                  Reuse existing corpus/artifacts in --out\n"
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
        else if (args[i] == "--resume")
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
    if (!st.error.empty())
        report["error"] = st.error;
    report["run_dir"] = st.run_dir;
    report["time_budget_sec"] = st.time_budget_sec;
    report["initial_seeds"] = st.initial_seeds;
    report["elapsed_sec"] = st.elapsed_sec;
    report["total_runs"] = st.total_runs;
    report["execs_per_sec"] = st.execs_per_sec;
    report["crash_files"] = st.crash_files;
    report["unique_crashes"] = st.unique_crashes;
    report["first_crash"] = st.first_crash;
    report["coverage_ok"] = st.coverage_ok;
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
    if (rep.crashed && !min_out.empty()) {
        minimized = minimize_crash_input(bin_path, crash_path, min_out);
        if (minimized) {
            effective_poc = min_out;
            rep = prove_crash(bin_path, effective_poc);
        }
    }
    if (rep.crashed && !repro_c.empty()) {
        emit_c_reproducer(effective_poc, repro_c, target_fn);
    }

    Json out = rep.to_json();
    out["poc_path"] = effective_poc;
    out["poc_bytes"] = fs::exists(effective_poc) ? static_cast<uint64_t>(fs::file_size(effective_poc)) : uint64_t{0};
    out["minimized"] = minimized;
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
              << "  --corpus <dir>            Shared initial corpus copied identically to both engines\n"
              << "  --filter <substr>         Filename substring filter for coverage summary\n"
              << "  -o, --out <dir>           Output dir (default: ./mutforge_runs/bench_<timestamp>_<pid>)\n"
              << "  --overwrite               Clear managed plain/ and mutforge/ subdirs inside --out\n"
              << "  -h, --help                Show this help\n";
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

    CampaignOptions mf_opt;
    mf_opt.bin_path = mf_bin;
    mf_opt.spec_path = spec_path;
    mf_opt.duration_sec = duration;
    mf_opt.work_dir = base_dir / "mutforge";
    mf_opt.path_filter = path_filter;
    mf_opt.seed_corpus = seed_corpus;
    mf_opt.auto_seed_count = 0; // Strictly identical initial conditions!
    mf_opt.overwrite = overwrite;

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

    auto pct = [](uint64_t cov, uint64_t tot) -> double {
        return tot == 0 ? 0.0 : (100.0 * static_cast<double>(cov) / static_cast<double>(tot));
    };

    std::cout << "Run directory: " << base_dir.string() << " | Budget: " << duration
              << "s | Initial seeds: " << plain_st.initial_seeds << " (identical for both engines)\n";
    std::cout << std::fixed << std::setprecision(1);
    std::cout
        << "\n| Engine | Elapsed (s) | Stop Reason | Execs | Branch Coverage | Line Coverage | Unique Crashes |\n";
    std::cout << "| :--- | ---: | :--- | ---: | ---: | ---: | ---: |\n";
    std::cout << "| Plain LibFuzzer | " << plain_st.elapsed_sec << " | " << plain_st.stop_reason << " | "
              << plain_st.total_runs << " | " << plain_st.frontier.summary.branches_covered << "/"
              << plain_st.frontier.summary.branches_total << " ("
              << pct(plain_st.frontier.summary.branches_covered, plain_st.frontier.summary.branches_total) << "%) | "
              << plain_st.frontier.summary.lines_covered << "/" << plain_st.frontier.summary.lines_total << " ("
              << pct(plain_st.frontier.summary.lines_covered, plain_st.frontier.summary.lines_total) << "%) | "
              << plain_st.unique_crashes << " |\n";
    std::cout << "| **MutForge** | " << mf_st.elapsed_sec << " | " << mf_st.stop_reason << " | " << mf_st.total_runs
              << " | " << mf_st.frontier.summary.branches_covered << "/" << mf_st.frontier.summary.branches_total
              << " (" << pct(mf_st.frontier.summary.branches_covered, mf_st.frontier.summary.branches_total) << "%) | "
              << mf_st.frontier.summary.lines_covered << "/" << mf_st.frontier.summary.lines_total << " ("
              << pct(mf_st.frontier.summary.lines_covered, mf_st.frontier.summary.lines_total) << "%) | "
              << mf_st.unique_crashes << " |\n\n";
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
            std::cout << "mutforge 0.3.0\n";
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
