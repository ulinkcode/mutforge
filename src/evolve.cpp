#include "evolve.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <set>

namespace mutforge {

namespace {

std::string to_low(std::string_view sv) {
    std::string s(sv);
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string to_hex_string(const std::vector<uint8_t>& tok) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(tok.size() * 2);
    for (uint8_t b : tok) {
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

bool try_decode_hex_literal(std::string_view lit, uint64_t& out_val, size_t& out_width) {
    if (lit.size() < 3 || lit.size() > 18) {
        return false;
    }
    if (lit[0] != '0' || (lit[1] != 'x' && lit[1] != 'X')) {
        return false;
    }
    std::string_view digits = lit.substr(2);
    uint64_t val = 0;
    for (char c : digits) {
        int nib = -1;
        if (c >= '0' && c <= '9') {
            nib = c - '0';
        } else if (c >= 'a' && c <= 'f') {
            nib = 10 + (c - 'a');
        } else if (c >= 'A' && c <= 'F') {
            nib = 10 + (c - 'A');
        } else {
            return false;
        }
        val = (val << 4U) | static_cast<uint64_t>(nib);
    }
    const size_t nbytes = (digits.size() + 1) / 2;
    size_t w = 1;
    if (nbytes <= 1) {
        w = 1;
    } else if (nbytes <= 2) {
        w = 2;
    } else if (nbytes <= 4) {
        w = 4;
    } else {
        w = 8;
    }
    out_val = val;
    out_width = w;
    return true;
}

std::string escape_dict_token(const std::vector<uint8_t>& tok) {
    std::string out = "\"";
    static constexpr char kHex[] = "0123456789abcdef";
    for (uint8_t b : tok) {
        if (b == '\\') {
            out += "\\\\";
        } else if (b == '"') {
            out += "\\\"";
        } else if (b >= 0x20U && b <= 0x7EU) {
            out.push_back(static_cast<char>(b));
        } else {
            out += "\\x";
            out.push_back(kHex[(b >> 4U) & 0x0FU]);
            out.push_back(kHex[b & 0x0FU]);
        }
    }
    out.push_back('"');
    return out;
}

void collect_field_names(const FrameSpec& spec, const std::string& prefix, std::vector<std::string>& out) {
    for (const auto& f : spec.fields) {
        const std::string full = prefix.empty() ? f.name : (prefix + "." + f.name);
        out.push_back(full);
        if (f.sub_spec) {
            collect_field_names(*f.sub_spec, full, out);
        }
        for (const auto& sc : f.switch_cases) {
            if (sc.branch_spec) {
                collect_field_names(*sc.branch_spec, full, out);
            }
        }
        if (f.switch_default) {
            collect_field_names(*f.switch_default, full, out);
        }
    }
}

} // namespace

EvolveArtifacts synthesize_overlay(const FrameSpec& spec, const FrontierReport& report, const MutatorOverlay& prev,
                                   int wave, const std::string& out_dir) {
    namespace fs = std::filesystem;
    fs::create_directories(out_dir);

    EvolveArtifacts art;
    art.overlay = prev;
    art.overlay.wave = wave;

    std::set<std::vector<uint8_t>> seen_toks(prev.extra_dict_tokens.begin(), prev.extra_dict_tokens.end());
    std::set<uint64_t> seen_nums(prev.boundary_values.begin(), prev.boundary_values.end());

    std::vector<std::string> all_fields;
    collect_field_names(spec, "", all_fields);

    for (const auto& b : report.branches) {
        for (const auto& lit : b.extracted_literals) {
            if (lit.empty() || lit.size() > 64) {
                continue;
            }
            uint64_t hval = 0;
            size_t hwidth = 0;
            if (try_decode_hex_literal(lit, hval, hwidth)) {
                if (seen_nums.insert(hval).second) {
                    art.overlay.boundary_values.push_back(hval);
                    ++art.added_numbers;
                }
                std::vector<uint8_t> be(hwidth), le(hwidth);
                for (size_t k = 0; k < hwidth; ++k) {
                    be[hwidth - 1 - k] = static_cast<uint8_t>((hval >> (8U * k)) & 0xFFU);
                    le[k] = static_cast<uint8_t>((hval >> (8U * k)) & 0xFFU);
                }
                if (seen_toks.insert(be).second) {
                    art.overlay.extra_dict_tokens.push_back(std::move(be));
                    ++art.added_tokens;
                }
                if (hwidth > 1 && seen_toks.insert(le).second) {
                    art.overlay.extra_dict_tokens.push_back(std::move(le));
                    ++art.added_tokens;
                }
                continue;
            }
            std::vector<uint8_t> tok(lit.begin(), lit.end());
            if (seen_toks.insert(tok).second) {
                art.overlay.extra_dict_tokens.push_back(std::move(tok));
                ++art.added_tokens;
            }
        }
        const std::string snip_low = to_low(b.snippet);
        for (uint64_t num : b.extracted_numbers) {
            if (seen_nums.insert(num).second) {
                art.overlay.boundary_values.push_back(num);
                ++art.added_numbers;
            }
            if (b.blocker_hint == "enum_or_switch") {
                for (const auto& fname : all_fields) {
                    const size_t dot = fname.rfind('.');
                    const std::string leaf = to_low(dot == std::string::npos ? fname : fname.substr(dot + 1));
                    if (leaf.size() >= 3 && snip_low.find(leaf) != std::string::npos) {
                        auto& ev = art.overlay.injected_enums[fname];
                        if (std::find(ev.begin(), ev.end(), num) == ev.end() && ev.size() < 64) {
                            ev.push_back(num);
                        }
                        auto& boost = art.overlay.field_weight_boost[fname];
                        if (boost < 2.5) {
                            boost = 2.5;
                            ++art.boosted_fields;
                        }
                    }
                }
            }
        }
        if (b.blocker_hint == "length_or_bounds_check") {
            for (uint64_t num : b.extracted_numbers) {
                if (num > 0 && num <= 65536) {
                    for (uint64_t delta : {num - 1, num, num + 1}) {
                        if (seen_nums.insert(delta).second) {
                            art.overlay.boundary_values.push_back(delta);
                            ++art.added_numbers;
                        }
                    }
                }
            }
        }
    }

    // Cap growth so overlays stay compact and fast.
    if (art.overlay.extra_dict_tokens.size() > 256) {
        art.overlay.extra_dict_tokens.resize(256);
    }
    if (art.overlay.boundary_values.size() > 256) {
        art.overlay.boundary_values.resize(256);
    }

    Json j = Json::object();
    j["wave"] = wave;
    Json toks = Json::array();
    Json toks_hex = Json::array();
    for (const auto& t : art.overlay.extra_dict_tokens) {
        std::string s(t.begin(), t.end());
        bool ascii_ok = true;
        for (uint8_t c : t) {
            if (c < 0x20U || c > 0x7EU) {
                ascii_ok = false;
                break;
            }
        }
        if (ascii_ok) {
            toks.as_array().push_back(std::move(s));
        } else {
            toks_hex.as_array().push_back(to_hex_string(t));
        }
    }
    j["extra_dict_tokens"] = std::move(toks);
    if (!toks_hex.as_array().empty()) {
        j["extra_dict_tokens_hex"] = std::move(toks_hex);
    }
    Json wb = Json::object();
    for (const auto& [k, v] : art.overlay.field_weight_boost) {
        wb[k] = v;
    }
    j["field_weight_boost"] = std::move(wb);
    Json ie = Json::object();
    for (const auto& [k, vec] : art.overlay.injected_enums) {
        Json a = Json::array();
        for (uint64_t v : vec) {
            a.as_array().push_back(v);
        }
        ie[k] = std::move(a);
    }
    j["injected_enums"] = std::move(ie);
    Json bv = Json::array();
    for (uint64_t v : art.overlay.boundary_values) {
        bv.as_array().push_back(v);
    }
    j["boundary_values"] = std::move(bv);

    art.overlay_json_path = (fs::path(out_dir) / ("wave_" + std::to_string(wave) + "_overlay.json")).string();
    art.dict_path = (fs::path(out_dir) / ("wave_" + std::to_string(wave) + ".dict")).string();
    {
        std::ofstream ofs(art.overlay_json_path, std::ios::trunc);
        ofs << j.dump(2) << "\n";
    }
    {
        std::ofstream dofs(art.dict_path, std::ios::trunc);
        for (size_t i = 0; i < art.overlay.extra_dict_tokens.size(); ++i) {
            dofs << "tok_" << i << "=" << escape_dict_token(art.overlay.extra_dict_tokens[i]) << "\n";
        }
    }
    return art;
}

} // namespace mutforge
