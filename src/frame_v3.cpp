#include "frame_v3.hpp"

#include <mutforge/checksum.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>

namespace mutforge::internal {

namespace {

class V3Rng {
  public:
    explicit V3Rng(uint64_t seed) noexcept : state_(seed == 0 ? 0x9E3779B97F4A7C15ULL : seed) {}
    uint64_t next() noexcept {
        uint64_t z = (state_ += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31U);
    }
    uint64_t uniform(uint64_t b) noexcept { return b <= 1 ? 0 : (next() % b); }

  private:
    uint64_t state_;
};

void collect_json_ptrs(Json& node, std::vector<Json*>& out, int depth) {
    if (depth > 6 || out.size() >= 128) {
        return;
    }
    out.push_back(&node);
    if (node.is_array()) {
        for (auto& el : node.as_array()) {
            collect_json_ptrs(el, out, depth + 1);
        }
    } else if (node.is_object()) {
        for (auto& [k, v] : node.as_object()) {
            (void)k;
            collect_json_ptrs(v, out, depth + 1);
        }
    }
}

std::string safe_ascii_string(const std::vector<uint8_t>& bytes) {
    std::string s;
    s.reserve(bytes.size());
    for (uint8_t b : bytes) {
        if (b >= 0x20U && b <= 0x7EU && b != '"' && b != '\\') {
            s.push_back(static_cast<char>(b));
        }
    }
    return s;
}

} // namespace

bool looks_like_zlib_header(std::span<const uint8_t> bytes) noexcept {
    if (bytes.size() < 6) {
        return false;
    }
    const uint8_t cmf = bytes[0];
    const uint8_t flg = bytes[1];
    if ((cmf & 0x0FU) != 8U || (cmf >> 4U) > 7U) {
        return false;
    }
    if ((flg & 0x20U) != 0U) {
        return false; // preset dictionary not unwrapped
    }
    return (((static_cast<uint16_t>(cmf) << 8U) | flg) % 31U) == 0U;
}

std::vector<uint8_t> zlib_wrap_stored(std::span<const uint8_t> raw) {
    std::vector<uint8_t> out;
    const size_t nblocks = std::max<size_t>(1, (raw.size() + 65534U) / 65535U);
    out.reserve(2 + raw.size() + nblocks * 5 + 4);
    // RFC 1950 header: CMF=0x78 (deflate, 32K window), FLG=0x01 (check bits valid, no dict, fastest)
    out.push_back(0x78);
    out.push_back(0x01);

    size_t pos = 0;
    do {
        const size_t chunk = std::min<size_t>(raw.size() - pos, 65535U);
        const bool is_final = (pos + chunk >= raw.size());
        out.push_back(is_final ? 0x01U : 0x00U); // BFINAL | BTYPE=00 (stored)
        const uint16_t len = static_cast<uint16_t>(chunk);
        const uint16_t nlen = static_cast<uint16_t>(~len);
        out.push_back(static_cast<uint8_t>(len & 0xFFU));
        out.push_back(static_cast<uint8_t>((len >> 8U) & 0xFFU));
        out.push_back(static_cast<uint8_t>(nlen & 0xFFU));
        out.push_back(static_cast<uint8_t>((nlen >> 8U) & 0xFFU));
        if (chunk > 0) {
            out.insert(out.end(), raw.data() + pos, raw.data() + pos + chunk);
        }
        pos += chunk;
    } while (pos < raw.size());

    const uint32_t ad = adler32(raw);
    out.push_back(static_cast<uint8_t>((ad >> 24U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((ad >> 16U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((ad >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>(ad & 0xFFU));
    return out;
}

bool zlib_try_unwrap_stored(std::span<const uint8_t> zbytes, std::vector<uint8_t>& out_raw) {
    if (!looks_like_zlib_header(zbytes)) {
        return false;
    }
    size_t pos = 2;
    const size_t end = zbytes.size() - 4;
    std::vector<uint8_t> decoded;
    bool saw_final = false;
    while (pos < end) {
        const uint8_t bhdr = zbytes[pos++];
        const bool is_final = (bhdr & 0x01U) != 0;
        const uint8_t btype = (bhdr >> 1U) & 0x03U;
        if (btype != 0 || (bhdr & 0xF8U) != 0) {
            return false; // Huffman or invalid stored block header
        }
        if (end - pos < 4) {
            return false;
        }
        const uint16_t len = static_cast<uint16_t>(zbytes[pos] | (static_cast<uint16_t>(zbytes[pos + 1]) << 8U));
        const uint16_t nlen = static_cast<uint16_t>(zbytes[pos + 2] | (static_cast<uint16_t>(zbytes[pos + 3]) << 8U));
        pos += 4;
        if (static_cast<uint16_t>(~len) != nlen || len > end - pos) {
            return false;
        }
        if (decoded.size() + len > 1024U * 1024U) {
            return false;
        }
        decoded.insert(decoded.end(), zbytes.data() + pos, zbytes.data() + pos + len);
        pos += len;
        if (is_final) {
            saw_final = true;
            break;
        }
    }
    if (!saw_final || pos != end) {
        return false;
    }
    const uint32_t expected_adler =
        (static_cast<uint32_t>(zbytes[end]) << 24U) | (static_cast<uint32_t>(zbytes[end + 1]) << 16U) |
        (static_cast<uint32_t>(zbytes[end + 2]) << 8U) | static_cast<uint32_t>(zbytes[end + 3]);
    if (adler32(decoded) != expected_adler) {
        return false;
    }
    out_raw = std::move(decoded);
    return true;
}

void mutate_json_ast(Json& doc, uint64_t seed, const std::vector<std::vector<uint8_t>>& dict) {
    V3Rng rng(seed);
    const size_t ops = static_cast<size_t>(1 + rng.uniform(3));
    std::vector<Json*> nodes;
    for (size_t op = 0; op < ops; ++op) {
        nodes.clear();
        collect_json_ptrs(doc, nodes, 0);
        if (nodes.empty()) {
            return;
        }
        Json& n = *nodes[static_cast<size_t>(rng.uniform(nodes.size()))];
        if (n.is_int() || n.is_uint()) {
            static constexpr int64_t kBoundaryInts[] = {0,   1,   -1,    2,       4,          16,
                                                        127, 255, 65535, 1048576, 2147483647, -2147483648LL};
            if (rng.uniform(2) == 0) {
                n = kBoundaryInts[static_cast<size_t>(rng.uniform(12))];
            } else {
                const int64_t delta = static_cast<int64_t>(rng.uniform(9)) - 4;
                if (n.is_uint()) {
                    const uint64_t base = n.as_uint();
                    if (delta < 0) {
                        const uint64_t mag = static_cast<uint64_t>(-delta);
                        n = (base < mag) ? uint64_t{0} : (base - mag);
                    } else {
                        const uint64_t add = static_cast<uint64_t>(delta);
                        n = (base > UINT64_MAX - add) ? UINT64_MAX : (base + add);
                    }
                } else {
                    const int64_t base = n.as_int();
                    if (delta < 0 && base < INT64_MIN - delta) {
                        n = INT64_MIN;
                    } else if (delta > 0 && base > INT64_MAX - delta) {
                        n = INT64_MAX;
                    } else {
                        n = base + delta;
                    }
                }
            }
        } else if (n.is_string()) {
            const size_t pick = static_cast<size_t>(rng.uniform(2));
            if (pick == 0 && !dict.empty()) {
                const std::string s = safe_ascii_string(dict[static_cast<size_t>(rng.uniform(dict.size()))]);
                if (!s.empty()) {
                    n = s;
                }
            } else {
                std::string s = n.as_string();
                const uint64_t op_k = rng.uniform(3);
                if (op_k == 0 && !s.empty()) {
                    s[static_cast<size_t>(rng.uniform(s.size()))] = static_cast<char>('a' + rng.uniform(26));
                } else if (op_k == 1 && !s.empty()) {
                    s.pop_back();
                } else {
                    s += "A";
                }
                if (s.size() > 64) {
                    s.resize(64);
                }
                n = std::move(s);
            }
        } else if (n.is_array()) {
            auto& arr = n.as_array();
            const size_t mode = static_cast<size_t>(rng.uniform(3));
            if (mode == 0 && !arr.empty() && arr.size() < 8) {
                arr.push_back(arr[static_cast<size_t>(rng.uniform(arr.size()))]);
            } else if (mode == 1 && arr.size() > 1) {
                arr.pop_back();
            } else if (!arr.empty() && (arr[0].is_int() || arr[0].is_uint())) {
                arr[static_cast<size_t>(rng.uniform(arr.size()))] = static_cast<int64_t>(rng.uniform(32));
            }
        } else if (n.is_object()) {
            auto& obj = n.as_object();
            if (rng.uniform(3) == 0 && obj.size() < 8) {
                const std::string key = "k" + std::to_string(rng.uniform(16));
                obj[key] = static_cast<int64_t>(rng.uniform(64));
            } else if (rng.uniform(4) == 0 && obj.size() > 1) {
                auto it = obj.begin();
                std::advance(it, static_cast<ptrdiff_t>(rng.uniform(obj.size())));
                obj.erase(it);
            }
        }
    }
}

} // namespace mutforge::internal
