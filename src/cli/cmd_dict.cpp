#include "cli_common.hpp"

#include <mutforge/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <unordered_set>

namespace mutforge::cli {

namespace {

void print_dict_help() {
    std::cout << "Usage: mutforge dict <source.c...> [options]\n\n"
              << "Extract magic bytes, string literals, and multi-byte hex/fourCC constants\n"
              << "from C/C++ source files into a standard LibFuzzer/AFL++ .dict file.\n\n"
              << "Options:\n"
              << "  -o, --out <out.dict>      Write dictionary to file instead of stdout\n"
              << "  --frontier <file.json>    Prioritize literals extracted by `mutforge frontier`\n"
              << "  --max-tokens <N>          Maximum dictionary entries to emit (1..4096, default: 256)\n"
              << "  -h, --help                Show this help\n";
}

std::string escape_dict_bytes(const std::vector<uint8_t>& bytes) {
    std::string out;
    out.reserve(bytes.size() * 4);
    for (uint8_t b : bytes) {
        if (b == '\\') {
            out += "\\\\";
        } else if (b == '"') {
            out += "\\\"";
        } else if (b == '\n') {
            out += "\\n";
        } else if (b == '\r') {
            out += "\\r";
        } else if (b == '\t') {
            out += "\\t";
        } else if (b >= 0x20U && b <= 0x7EU) {
            out.push_back(static_cast<char>(b));
        } else {
            char buf[5];
            std::snprintf(buf, sizeof(buf), "\\x%02x", b);
            out += buf;
        }
    }
    return out;
}

bool is_noise_string(std::string_view s) {
    if (s.size() < 2 || s.size() > 64) {
        return true;
    }
    // Skip C format strings and printf-like noise
    if (s.find('%') != std::string_view::npos && (s.find(' ') != std::string_view::npos || s.size() > 6)) {
        return true;
    }
    // Skip common source file / header extensions
    if (s.ends_with(".h") || s.ends_with(".c") || s.ends_with(".cpp") || s.ends_with(".hpp")) {
        return true;
    }
    return false;
}

void push_unique_token(std::vector<std::vector<uint8_t>>& out, std::unordered_set<std::string>& seen,
                       std::vector<uint8_t> tok, size_t max_tokens) {
    if (tok.empty() || out.size() >= max_tokens) {
        return;
    }
    std::string key(tok.begin(), tok.end());
    if (seen.insert(std::move(key)).second) {
        out.push_back(std::move(tok));
    }
}

bool is_known_crc_poly(uint64_t val) noexcept {
    switch (val) {
    case 0xEDB88320ULL: // CRC32 IEEE reflected
    case 0x04C11DB7ULL: // CRC32 IEEE normal
    case 0x82F63B78ULL: // CRC32C Castagnoli reflected
    case 0x1EDC6F41ULL: // CRC32C Castagnoli normal
    case 0xA001ULL:     // CRC16 Modbus/IBM reflected
    case 0x8005ULL:     // CRC16 IBM normal
    case 0x1021ULL:     // CRC16 CCITT normal
    case 0x8408ULL:     // CRC16 CCITT reflected
        return true;
    default:
        return false;
    }
}

void add_hex_literal_tokens(std::string_view hex_digits, std::vector<std::vector<uint8_t>>& out,
                            std::unordered_set<std::string>& seen, size_t max_tokens) {
    // Only emit multi-byte hex constants (3..16 hex digits -> 2..8 bytes)
    if (hex_digits.size() < 3 || hex_digits.size() > 16) {
        return;
    }
    uint64_t val = 0;
    for (char c : hex_digits) {
        val <<= 4U;
        if (c >= '0' && c <= '9') {
            val |= static_cast<uint64_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            val |= static_cast<uint64_t>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            val |= static_cast<uint64_t>(c - 'A' + 10);
        } else {
            return;
        }
    }
    if (val == 0 || val == 0xFFFFULL || val == 0xFFFFFFFFULL || val == 0xFFFFFFFFFFFFFFFFULL ||
        is_known_crc_poly(val)) {
        return;
    }
    size_t width = 2;
    if (val > 0xFFFFFFFFULL) {
        width = 8;
    } else if (val > 0xFFFFULL) {
        width = 4;
    }
    // Skip pure single-bit masks like 0x8000 / 0x1000
    if ((val & (val - 1)) == 0) {
        return;
    }
    std::vector<uint8_t> be(width), le(width);
    for (size_t i = 0; i < width; ++i) {
        be[width - 1 - i] = static_cast<uint8_t>((val >> (8U * i)) & 0xFFU);
        le[i] = static_cast<uint8_t>((val >> (8U * i)) & 0xFFU);
    }
    push_unique_token(out, seen, std::move(be), max_tokens);
    push_unique_token(out, seen, std::move(le), max_tokens);
}

void scan_source_for_tokens(const std::string& src, std::vector<std::vector<uint8_t>>& out,
                            std::unordered_set<std::string>& seen, size_t max_tokens) {
    bool in_line_comment = false;
    bool in_block_comment = false;
    bool at_line_start = true;
    bool in_include_line = false;

    // Tracks chained single-char literal comparisons (e.g. buf[0] != 'M' || buf[1] != 'F' || ...).
    std::vector<uint8_t> char_run;
    size_t gap_since_char = 0;
    auto flush_char_run = [&]() {
        if (char_run.size() >= 2 && char_run.size() <= 16) {
            size_t printable = 0;
            for (uint8_t b : char_run) {
                if (b >= 0x20U && b <= 0x7EU) {
                    ++printable;
                }
            }
            if (printable >= 2) {
                push_unique_token(out, seen, char_run, max_tokens);
            }
        }
        char_run.clear();
        gap_since_char = 0;
    };

    for (size_t i = 0; i < src.size() && out.size() < max_tokens; ++i) {
        const char c = src[i];
        const char next = (i + 1 < src.size()) ? src[i + 1] : '\0';

        if (!char_run.empty()) {
            if (c == ';' || c == '{' || c == '}' || gap_since_char > 28) {
                flush_char_run();
            } else {
                ++gap_since_char;
            }
        }

        if (c == '\n') {
            in_line_comment = false;
            in_include_line = false;
            at_line_start = true;
            continue;
        }
        if (in_line_comment) {
            continue;
        }
        if (in_block_comment) {
            if (c == '*' && next == '/') {
                in_block_comment = false;
                ++i;
            }
            continue;
        }
        if (at_line_start && (c == ' ' || c == '\t')) {
            continue;
        }
        if (at_line_start && c == '#') {
            const std::string_view tail(src.data() + i, std::min<size_t>(src.size() - i, 16));
            if (tail.starts_with("#include")) {
                in_include_line = true;
            }
        }
        at_line_start = false;
        if (in_include_line) {
            continue;
        }
        if (c == '/' && next == '/') {
            in_line_comment = true;
            ++i;
            continue;
        }
        if (c == '/' && next == '*') {
            in_block_comment = true;
            ++i;
            continue;
        }

        // Quoted string literal
        if (c == '"') {
            std::vector<uint8_t> tok;
            std::string raw_text;
            ++i;
            while (i < src.size()) {
                const char sc = src[i];
                if (sc == '"') {
                    break;
                }
                if (sc == '\\' && i + 1 < src.size()) {
                    const char e = src[++i];
                    if (e == 'n') {
                        tok.push_back('\n');
                    } else if (e == 'r') {
                        tok.push_back('\r');
                    } else if (e == 't') {
                        tok.push_back('\t');
                    } else if (e == '0') {
                        tok.push_back('\0');
                    } else if (e == 'x' && i + 2 < src.size() &&
                               std::isxdigit(static_cast<unsigned char>(src[i + 1])) &&
                               std::isxdigit(static_cast<unsigned char>(src[i + 2]))) {
                        auto nib = [](char h) -> uint8_t {
                            if (h >= '0' && h <= '9') {
                                return static_cast<uint8_t>(h - '0');
                            }
                            if (h >= 'a' && h <= 'f') {
                                return static_cast<uint8_t>(h - 'a' + 10);
                            }
                            return static_cast<uint8_t>(h - 'A' + 10);
                        };
                        tok.push_back(static_cast<uint8_t>((nib(src[i + 1]) << 4U) | nib(src[i + 2])));
                        i += 2;
                    } else {
                        tok.push_back(static_cast<uint8_t>(e));
                    }
                } else {
                    tok.push_back(static_cast<uint8_t>(sc));
                    raw_text.push_back(sc);
                }
                ++i;
            }
            if (!is_noise_string(raw_text) || (raw_text.size() < tok.size() && tok.size() >= 2 && tok.size() <= 64)) {
                push_unique_token(out, seen, std::move(tok), max_tokens);
            }
            continue;
        }

        // Single-char run (e.g. buf[0] != 'M' || buf[1] != 'F' ...) or multi-character literal (e.g. 'IHDR')
        if (c == '\'') {
            std::vector<uint8_t> tok;
            size_t j = i + 1;
            while (j < src.size() && src[j] != '\'' && src[j] != '\n' && tok.size() < 8) {
                if (src[j] == '\\' && j + 1 < src.size()) {
                    const char e = src[++j];
                    if (e == 'n') {
                        tok.push_back('\n');
                    } else if (e == 'r') {
                        tok.push_back('\r');
                    } else if (e == 't') {
                        tok.push_back('\t');
                    } else if (e == '0') {
                        tok.push_back('\0');
                    } else {
                        tok.push_back(static_cast<uint8_t>(e));
                    }
                    ++j;
                } else {
                    tok.push_back(static_cast<uint8_t>(src[j++]));
                }
            }
            if (j < src.size() && src[j] == '\'') {
                if (tok.size() == 1 && char_run.size() < 16) {
                    char_run.push_back(tok[0]);
                    gap_since_char = 0;
                    i = j;
                    continue;
                }
                if (tok.size() >= 2 && tok.size() <= 4) {
                    flush_char_run();
                    push_unique_token(out, seen, tok, max_tokens);
                    i = j;
                    continue;
                }
            }
        }

        // Hex literal (0x...)
        if (c == '0' && (next == 'x' || next == 'X')) {
            const bool prev_ident =
                (i > 0 && (std::isalnum(static_cast<unsigned char>(src[i - 1])) || src[i - 1] == '_'));
            if (!prev_ident) {
                size_t j = i + 2;
                while (j < src.size() && std::isxdigit(static_cast<unsigned char>(src[j]))) {
                    ++j;
                }
                if (j > i + 2) {
                    add_hex_literal_tokens(std::string_view(src.data() + i + 2, j - (i + 2)), out, seen, max_tokens);
                    i = j - 1;
                }
            }
        }
    }
    flush_char_run();
}

} // namespace

int cmd_dict(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        print_dict_help();
        return 0;
    }

    std::vector<std::string> sources;
    std::string out_path;
    std::string frontier_path;
    size_t max_tokens = 256;
    bool json_output = false;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "-o" || args[i] == "--out") {
            out_path = require_value(args, i, args[i]);
        } else if (args[i] == "--frontier") {
            frontier_path = require_value(args, i, "--frontier");
        } else if (args[i] == "--max-tokens") {
            max_tokens =
                static_cast<size_t>(parse_int_strict(require_value(args, i, "--max-tokens"), "--max-tokens", 1, 4096));
        } else if (args[i] == "--json") {
            json_output = true;
        } else if (!args[i].empty() && args[i][0] == '-') {
            throw CliUsageError("unknown option for dict: " + args[i]);
        } else {
            sources.push_back(args[i]);
        }
    }
    if (sources.empty() && frontier_path.empty()) {
        throw CliUsageError("dict requires at least one <source.c> or --frontier <file.json>");
    }

    std::vector<std::vector<uint8_t>> tokens;
    std::unordered_set<std::string> seen;

    // 1. Prioritize literals from stuck frontier branches first.
    if (!frontier_path.empty()) {
        const auto bytes = read_bytes_file(frontier_path);
        const std::string text(bytes.begin(), bytes.end());
        const Json fj = Json::parse(text);
        if (const auto* branches = fj.find("frontier_branches"); branches && branches->is_array()) {
            for (const auto& br : branches->as_array()) {
                if (const auto* lits = br.find("extracted_literals"); lits && lits->is_array()) {
                    for (const auto& l : lits->as_array()) {
                        if (!l.is_string()) {
                            continue;
                        }
                        const std::string& s = l.as_string();
                        if (s.starts_with("0x") || s.starts_with("0X")) {
                            add_hex_literal_tokens(std::string_view(s).substr(2), tokens, seen, max_tokens);
                        } else if (s.size() >= 2) {
                            push_unique_token(tokens, seen, std::vector<uint8_t>(s.begin(), s.end()), max_tokens);
                        }
                    }
                }
            }
        }
    }

    // 2. Scan provided C/C++ source files.
    for (const auto& sp : sources) {
        ensure_regular_file(sp, "source file");
        const auto bytes = read_bytes_file(sp);
        const std::string text(bytes.begin(), bytes.end());
        scan_source_for_tokens(text, tokens, seen, max_tokens);
    }

    std::ostringstream oss;
    oss << "# Generated by mutforge dict (" << tokens.size() << " tokens)\n";
    for (size_t i = 0; i < tokens.size(); ++i) {
        char name[32];
        std::snprintf(name, sizeof(name), "tok_%03zu", i + 1);
        oss << name << "=\"" << escape_dict_bytes(tokens[i]) << "\"\n";
    }
    const std::string output = oss.str();

    if (!out_path.empty()) {
        write_text_file(out_path, output);
        if (json_output) {
            Json j = Json::object();
            j["ok"] = true;
            j["out_path"] = out_path;
            j["token_count"] = static_cast<uint64_t>(tokens.size());
            std::cout << j.dump(2) << "\n";
        } else {
            std::cerr << "Wrote " << tokens.size() << " dictionary token(s) to " << out_path << "\n";
        }
    } else if (json_output) {
        Json j = Json::object();
        j["ok"] = true;
        j["token_count"] = static_cast<uint64_t>(tokens.size());
        Json arr = Json::array();
        for (const auto& t : tokens) {
            arr.as_array().push_back(escape_dict_bytes(t));
        }
        j["tokens"] = std::move(arr);
        std::cout << j.dump(2) << "\n";
    } else {
        std::cout << output;
    }
    return 0;
}

} // namespace mutforge::cli
