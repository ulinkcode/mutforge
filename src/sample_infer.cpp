#include <mutforge/checksum.hpp>
#include <mutforge/sample_infer.hpp>

#include <algorithm>
#include <cstdio>
#include <set>
#include <stdexcept>

namespace mutforge {

namespace {

uint64_t read_u(const std::vector<uint8_t>& b, size_t off, size_t w, Endian e) noexcept {
    uint64_t v = 0;
    if (e == Endian::Big) {
        for (size_t i = 0; i < w; ++i) {
            v = (v << 8U) | b[off + i];
        }
    } else {
        for (size_t i = 0; i < w; ++i) {
            v |= static_cast<uint64_t>(b[off + i]) << (8U * i);
        }
    }
    return v;
}

std::string bytes_to_hex(std::span<const uint8_t> b) {
    std::string out;
    out.reserve(b.size() * 2);
    char buf[3];
    for (uint8_t x : b) {
        std::snprintf(buf, sizeof(buf), "%02x", x);
        out += buf;
    }
    return out;
}

std::string detect_charset(const std::vector<std::vector<uint8_t>>& samples, size_t start, size_t end_trim) {
    bool seen = false;
    bool all_alnum = true;
    bool all_print = true;
    bool all_ascii = true;
    for (const auto& s : samples) {
        if (s.size() <= start + end_trim) {
            continue;
        }
        const size_t stop = s.size() - end_trim;
        for (size_t i = start; i < stop; ++i) {
            const uint8_t c = s[i];
            seen = true;
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) {
                all_alnum = false;
            }
            if (!(c >= 0x20U && c <= 0x7EU)) {
                all_print = false;
            }
            if (!(c >= 0x01U && c <= 0x7FU)) {
                all_ascii = false;
            }
        }
    }
    if (!seen) {
        return "any";
    }
    if (all_alnum) {
        return "alnum";
    }
    if (all_print) {
        return "printable";
    }
    if (all_ascii) {
        return "ascii";
    }
    return "any";
}

struct ChecksumMatch {
    bool found = false;
    ChecksumKind kind = ChecksumKind::Crc32Ieee;
    Endian endian = Endian::Big;
    size_t width = 0;
    size_t start_off = 0;
};

struct LengthMatch {
    bool found = false;
    size_t off = 0;
    size_t width = 0;
    Endian endian = Endian::Big;
    int64_t bias = 0;
    double score = 0.0;
};

std::string_view checksum_algo_name(ChecksumKind k) noexcept {
    switch (k) {
    case ChecksumKind::Crc32Ieee:
        return "crc32_ieee";
    case ChecksumKind::Crc16Modbus:
        return "crc16_modbus";
    case ChecksumKind::Adler32:
        return "adler32";
    case ChecksumKind::Sum16:
        return "sum16";
    case ChecksumKind::InetCsum16:
        return "inet_csum16";
    case ChecksumKind::Xor8:
        return "xor8";
    case ChecksumKind::Crc32c:
        return "crc32c";
    case ChecksumKind::Sha256:
        return "sha256";
    }
    return "crc32_ieee";
}

} // namespace

InferResult infer_frame_spec(const std::vector<std::vector<uint8_t>>& samples, const InferOptions& opts) {
    InferResult res;
    res.sample_count = samples.size();
    if (samples.empty()) {
        throw std::runtime_error("cannot infer FrameSpec from zero samples");
    }

    size_t min_len = samples[0].size();
    size_t max_len = samples[0].size();
    for (const auto& s : samples) {
        min_len = std::min(min_len, s.size());
        max_len = std::max(max_len, s.size());
    }

    const size_t prefix_limit = std::min(min_len, opts.max_prefix_bytes);

    // Step 1: Detect exact trailing checksum across ALL samples (require >= 3 samples to avoid false positives).
    ChecksumMatch csum;
    if (samples.size() >= 3) {
        const ChecksumKind algos[] = {
            ChecksumKind::Crc32Ieee, ChecksumKind::Crc16Modbus, ChecksumKind::Adler32,
            ChecksumKind::Sum16,     ChecksumKind::InetCsum16,  ChecksumKind::Xor8,
        };
        const Endian endians[] = {Endian::Big, Endian::Little};

        // Determine candidate start offsets: always 0, and first differing byte offset if there is a fixed magic.
        std::vector<size_t> starts = {0};
        size_t magic_end = 0;
        while (magic_end < prefix_limit) {
            bool same = true;
            for (size_t i = 1; i < samples.size(); ++i) {
                if (samples[i][magic_end] != samples[0][magic_end]) {
                    same = false;
                    break;
                }
            }
            if (!same) {
                break;
            }
            ++magic_end;
        }
        if (magic_end > 0 && magic_end < min_len) {
            starts.push_back(magic_end);
        }

        for (size_t a = 0; a < 6 && !csum.found; ++a) {
            const size_t w = checksum_width(algos[a]);
            if (min_len <= w) {
                continue;
            }
            for (size_t start_off : starts) {
                if (min_len <= start_off + w) {
                    continue;
                }
                for (Endian e : endians) {
                    if (w == 1 && e == Endian::Little) {
                        continue;
                    }
                    bool all_match = true;
                    for (const auto& s : samples) {
                        const size_t c_off = s.size() - w;
                        const uint64_t expected = read_u(s, c_off, w, e);
                        const uint64_t got = compute_checksum(
                            algos[a], std::span<const uint8_t>(s.data() + start_off, c_off - start_off));
                        if (got != expected) {
                            all_match = false;
                            break;
                        }
                    }
                    if (all_match) {
                        csum = {true, algos[a], e, w, start_off};
                        break;
                    }
                }
                if (csum.found) {
                    break;
                }
            }
        }
        if (csum.found) {
            res.notes.push_back("detected trailing checksum: " + std::string(checksum_algo_name(csum.kind)) + " (" +
                                (csum.endian == Endian::Little ? "le" : "be") +
                                ", start=" + std::to_string(csum.start_off) + ")");
        }
    }

    const size_t body_end_trim = csum.found ? csum.width : 0;
    const size_t usable_min = (min_len > body_end_trim) ? (min_len - body_end_trim) : 0;
    const size_t scan_limit = std::min(usable_min, opts.max_prefix_bytes);

    // Identify constant bytes within prefix.
    std::vector<bool> is_const(scan_limit, false);
    if (samples.size() >= 2) {
        for (size_t i = 0; i < scan_limit; ++i) {
            bool same = true;
            for (size_t s = 1; s < samples.size(); ++s) {
                if (samples[s][i] != samples[0][i]) {
                    same = false;
                    break;
                }
            }
            is_const[i] = same;
        }
    } else if (scan_limit >= 2) {
        // Single sample: keep up to 2 bytes only if printable ASCII magic prefix.
        size_t m = 0;
        while (m < std::min<size_t>(scan_limit, 4) && samples[0][m] >= 0x20U && samples[0][m] <= 0x7EU) {
            is_const[m++] = true;
        }
    }

    // Step 2: Detect linear length_of field when sample lengths vary.
    LengthMatch lmatch;
    if (samples.size() >= 2 && min_len != max_len && scan_limit >= 1) {
        const size_t widths[] = {4, 2, 1};
        const Endian endians[] = {Endian::Big, Endian::Little};
        for (size_t off = 0; off < scan_limit; ++off) {
            for (size_t w : widths) {
                if (off + w > scan_limit) {
                    continue;
                }
                // Skip pure constant spans unless it's actually varying.
                bool all_same_span = true;
                for (size_t k = 0; k < w; ++k) {
                    if (!is_const[off + k]) {
                        all_same_span = false;
                        break;
                    }
                }
                if (all_same_span) {
                    continue;
                }
                for (Endian e : endians) {
                    if (w == 1 && e == Endian::Little) {
                        continue;
                    }
                    // Candidate bias from sample 0 relative to payload immediately after this length field.
                    const int64_t body0 = static_cast<int64_t>(samples[0].size() - body_end_trim - (off + w));
                    const int64_t val0 = static_cast<int64_t>(read_u(samples[0], off, w, e));
                    const int64_t bias = val0 - body0;
                    if (bias < -64 || bias > 64) {
                        continue;
                    }
                    size_t hits = 0;
                    for (const auto& s : samples) {
                        const int64_t body = static_cast<int64_t>(s.size() - body_end_trim - (off + w));
                        const int64_t val = static_cast<int64_t>(read_u(s, off, w, e));
                        if (val - body == bias) {
                            ++hits;
                        }
                    }
                    const double ratio = static_cast<double>(hits) / static_cast<double>(samples.size());
                    if (ratio >= 0.95) {
                        const double score = ratio * 100.0 + static_cast<double>(w) - static_cast<double>(off) * 0.01;
                        if (!lmatch.found || score > lmatch.score) {
                            lmatch = {true, off, w, e, bias, score};
                        }
                    }
                }
            }
        }
        if (lmatch.found) {
            res.notes.push_back("detected length_of at offset " + std::to_string(lmatch.off) + " (width=" +
                                std::to_string(lmatch.width) + ", " + (lmatch.endian == Endian::Little ? "le" : "be") +
                                ", bias=" + std::to_string(lmatch.bias) + ")");
        }
    }

    // Step 3: Emit JSON FrameSpec linearly over [0 .. header_end), payload, and optional checksum.
    size_t header_end = 0;
    if (lmatch.found) {
        header_end = std::max(header_end, lmatch.off + lmatch.width);
    }
    // Include leading magic and low-cardinality enum bytes before payload.
    size_t leading_magic_end = 0;
    while (leading_magic_end < scan_limit && is_const[leading_magic_end]) {
        ++leading_magic_end;
    }
    header_end = std::max(header_end, leading_magic_end);

    if (samples.size() >= 3) {
        size_t pos = header_end;
        while (pos < std::min<size_t>(scan_limit, 16)) {
            std::set<uint8_t> uniq;
            for (const auto& s : samples) {
                uniq.insert(s[pos]);
            }
            if (uniq.size() >= 2 && uniq.size() <= 16) {
                header_end = pos + 1;
                ++pos;
            } else {
                break;
            }
        }
    }

    Json root = Json::object();
    root["name"] = opts.spec_name;
    root["max_frame_size"] = static_cast<uint64_t>(std::max<size_t>({opts.max_frame_size, max_len * 2, 256}));
    Json fields = Json::array();

    std::string checksum_start_field;
    size_t cursor = 0;
    size_t field_seq = 0;
    while (cursor < header_end) {
        if (lmatch.found && cursor == lmatch.off) {
            Json lf = Json::object();
            lf["name"] = "length";
            lf["type"] = "length_of";
            lf["width"] = static_cast<uint64_t>(lmatch.width);
            lf["endian"] = (lmatch.endian == Endian::Little) ? "le" : "be";
            if (lmatch.bias != 0) {
                lf["bias"] = lmatch.bias;
            }
            // Measure remaining bytes up to checksum (or payload if checksum is absent).
            lf["target"] = "payload";
            if (csum.found && checksum_start_field.empty() && cursor >= csum.start_off) {
                checksum_start_field = "length";
            }
            fields.as_array().push_back(std::move(lf));
            cursor += lmatch.width;
            continue;
        }
        const size_t stop = (lmatch.found && cursor < lmatch.off) ? std::min(header_end, lmatch.off) : header_end;
        if (is_const[cursor]) {
            size_t run_end = cursor;
            while (run_end < stop && is_const[run_end]) {
                ++run_end;
            }
            const std::string fname = (cursor == 0) ? "magic" : ("const_" + std::to_string(field_seq++));
            Json cf = Json::object();
            cf["name"] = fname;
            cf["type"] = "const_bytes";
            cf["hex"] = bytes_to_hex(std::span<const uint8_t>(samples[0].data() + cursor, run_end - cursor));
            if (csum.found && checksum_start_field.empty() && cursor >= csum.start_off) {
                checksum_start_field = fname;
            }
            fields.as_array().push_back(std::move(cf));
            cursor = run_end;
            continue;
        }

        std::set<uint8_t> uniq;
        for (const auto& s : samples) {
            uniq.insert(s[cursor]);
        }
        const std::string fname = "hdr_" + std::to_string(cursor);
        Json uf = Json::object();
        uf["name"] = fname;
        uf["type"] = "u8";
        if (samples.size() >= 3 && uniq.size() >= 2 && uniq.size() <= 16) {
            Json earr = Json::array();
            for (uint8_t v : uniq) {
                earr.as_array().push_back(static_cast<uint64_t>(v));
            }
            uf["enum"] = std::move(earr);
        }
        if (csum.found && checksum_start_field.empty() && cursor >= csum.start_off) {
            checksum_start_field = fname;
        }
        fields.as_array().push_back(std::move(uf));
        ++cursor;
    }

    // If length_of appears before remaining header fields, bind it to all fields between length_of and checksum.
    std::vector<std::string> after_len_fields;
    bool seen_len = false;
    for (const auto& fj : fields.as_array()) {
        const std::string nm = fj.at("name").as_string();
        if (seen_len) {
            after_len_fields.push_back(nm);
        }
        if (nm == "length") {
            seen_len = true;
        }
    }

    // Payload field covering [header_end .. size - body_end_trim).
    size_t pay_min = (min_len > header_end + body_end_trim) ? (min_len - header_end - body_end_trim) : 0;
    size_t pay_max = (max_len > header_end + body_end_trim) ? (max_len - header_end - body_end_trim) : 0;
    if (!lmatch.found) {
        pay_min = (pay_min > 1) ? (pay_min / 2) : pay_min;
        pay_max = std::max<size_t>({pay_max * 2, pay_min, 256});
    } else {
        pay_min = 0;
        pay_max = std::max<size_t>({pay_max * 2, 256});
    }
    const size_t max_frame_sz = root.at("max_frame_size").as_uint();
    const size_t pay_cap =
        (max_frame_sz > header_end + body_end_trim) ? (max_frame_sz - header_end - body_end_trim) : 0;
    pay_max = std::min(pay_max, pay_cap);
    pay_min = std::min(pay_min, pay_max);

    Json pf = Json::object();
    pf["name"] = "payload";
    pf["type"] = "bytes";
    pf["min_len"] = static_cast<uint64_t>(pay_min);
    pf["max_len"] = static_cast<uint64_t>(pay_max);
    if (lmatch.found && after_len_fields.empty()) {
        pf["length_field"] = "length";
    }
    const std::string charset = detect_charset(samples, header_end, body_end_trim);
    if (charset != "any") {
        pf["charset"] = charset;
        res.notes.push_back("detected payload charset: " + charset);
    }
    if (csum.found && checksum_start_field.empty()) {
        checksum_start_field = "payload";
    }
    fields.as_array().push_back(std::move(pf));

    if (lmatch.found && !after_len_fields.empty()) {
        for (auto& fj : fields.as_array()) {
            if (fj.at("name").as_string() == "length") {
                Json tarr = Json::array();
                for (const auto& nm : after_len_fields) {
                    tarr.as_array().push_back(nm);
                }
                tarr.as_array().push_back("payload");
                fj["target"] = std::move(tarr);
                break;
            }
        }
    }

    if (csum.found) {
        Json cf = Json::object();
        cf["name"] = "checksum";
        cf["type"] = "checksum";
        cf["algo"] = std::string(checksum_algo_name(csum.kind));
        cf["endian"] = (csum.endian == Endian::Little) ? "le" : "be";
        if (!checksum_start_field.empty()) {
            cf["from"] = checksum_start_field;
        }
        cf["to"] = "payload";
        fields.as_array().push_back(std::move(cf));
    }

    root["fields"] = std::move(fields);
    res.spec_json = root;
    res.spec = FrameSpec::from_json(root);

    size_t passed = 0;
    for (const auto& s : samples) {
        if (validate_sample_strict(res.spec, s)) {
            ++passed;
        }
    }
    res.pass_rate = static_cast<double>(passed) / static_cast<double>(samples.size());
    return res;
}

} // namespace mutforge
