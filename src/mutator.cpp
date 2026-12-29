#include "frame_internal.hpp"
#include "frame_v3.hpp"
#include <mutforge/mutator.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <stdexcept>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

namespace mutforge {

namespace {

inline void cpu_pause() noexcept {
#if defined(__x86_64__) || defined(_M_X64)
    _mm_pause();
#elif defined(__aarch64__) || defined(_M_ARM64)
    asm volatile("yield" ::: "memory");
#endif
}

inline void spin_lock(std::atomic_flag& flag) noexcept {
    while (flag.test_and_set(std::memory_order_acquire)) {
        while (flag.test(std::memory_order_relaxed)) {
            cpu_pause();
        }
    }
}

inline void spin_unlock(std::atomic_flag& flag) noexcept { flag.clear(std::memory_order_release); }

double gain_factor(uint64_t g) noexcept {
    if (g == 0) {
        return 1.0;
    }
    static const auto lut = []() {
        std::array<double, 64> t{};
        for (size_t i = 0; i < t.size(); ++i) {
            t[i] = 1.0 + 0.25 * std::log1p(static_cast<double>(i));
        }
        return t;
    }();
    return (g < lut.size()) ? lut[static_cast<size_t>(g)] : (1.0 + 0.25 * std::log1p(static_cast<double>(g)));
}

using internal::bit_mask;
using internal::CompiledField;
using internal::CompiledSpec;
using internal::SerializeWorkspace;
using internal::width_mask;

class Rng {
  public:
    explicit Rng(uint64_t seed) noexcept : state_(seed == 0 ? 0x9E3779B97F4A7C15ULL : seed) {}

    uint64_t next() noexcept {
        uint64_t z = (state_ += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31U);
    }

    uint64_t uniform(uint64_t bound) noexcept { return bound <= 1 ? 0 : (next() % bound); }

    uint64_t range(uint64_t lo, uint64_t hi) noexcept {
        if (hi <= lo) {
            return lo;
        }
        const uint64_t span = hi - lo;
        if (span == UINT64_MAX) {
            return next();
        }
        return lo + uniform(span + 1);
    }

  private:
    uint64_t state_;
};

constexpr std::array<uint64_t, 28> kInterestingUints = {
    0,
    1,
    2,
    3,
    4,
    7,
    8,
    15,
    16,
    31,
    32,
    64,
    127,
    128,
    255,
    256,
    512,
    1024,
    4096,
    32767,
    32768,
    65534,
    65535,
    65536,
    0x7FFFFFFFULL,
    0x80000000ULL,
    0xFFFFFFFFULL,
    0x7FFFFFFFFFFFFFFFULL,
};

constexpr std::array<uint64_t, 14> kInterestingVarInts = {
    0, 1, 127, 128, 255, 256, 16383, 16384, 65535, 2097151, 2097152, 268435455ULL, 4294967295ULL, UINT64_MAX,
};

struct MutatorWorkspace {
    std::vector<FieldValue> inst;
    std::vector<FieldValue> second;
    std::vector<FieldValue> child;
    SerializeResult serialized;
    SerializeWorkspace ser_ws;
    internal::SpanTapeWorkspace tape;
    std::vector<uint8_t> raw_scratch;
    uint32_t calls_since_bound = 0;

    static void shrink_values(std::vector<FieldValue>& vals, size_t byte_limit) {
        for (auto& v : vals) {
            if (v.bytes_val.capacity() > byte_limit) {
                std::vector<uint8_t>().swap(v.bytes_val);
            }
            for (auto& item : v.tlv_val) {
                if (item.value.capacity() > byte_limit) {
                    std::vector<uint8_t>().swap(item.value);
                }
            }
            if (!v.switch_values.empty()) {
                shrink_values(v.switch_values, byte_limit);
            }
            if (!v.struct_values.empty()) {
                shrink_values(v.struct_values, byte_limit);
            }
            for (auto& item : v.repeat_values) {
                shrink_values(item, byte_limit);
            }
        }
    }

    void shrink_if_oversized(const FrameSpec& spec) {
        const size_t byte_limit = std::max<size_t>(spec.max_frame_size * 2, 1024);
        const size_t span_limit = std::max<size_t>(spec.fields.size() * 2, 32);
        if (serialized.bytes.capacity() > byte_limit) {
            std::vector<uint8_t>().swap(serialized.bytes);
        }
        if (serialized.field_spans.capacity() > span_limit) {
            std::vector<std::pair<size_t, size_t>>().swap(serialized.field_spans);
        }
        if (raw_scratch.capacity() > byte_limit) {
            std::vector<uint8_t>().swap(raw_scratch);
        }
        ser_ws.shrink_if_oversized(spec.max_frame_size, spec.fields.size());
        tape.shrink_if_oversized(spec.max_frame_size, spec.fields.size());
        shrink_values(inst, byte_limit);
        shrink_values(second, byte_limit);
        shrink_values(child, byte_limit);
    }
};

uint64_t random_bit_part(const BitPartSpec& bp, Rng& rng, bool strict_valid = false) noexcept {
    if (bp.has_const) {
        return bp.const_val;
    }
    if (!bp.enum_values.empty() && (strict_valid || rng.uniform(10) < 8)) {
        return bp.enum_values[static_cast<size_t>(rng.uniform(bp.enum_values.size()))];
    }
    const uint64_t mask = bit_mask(bp.bits);
    return rng.range(bp.min_val & mask, bp.max_val & mask);
}

uint64_t random_uint_for_field(const FieldSpec& f, Rng& rng, bool strict_valid = false) noexcept {
    if (!f.enum_values.empty() && (strict_valid || rng.uniform(10) < 8)) {
        return f.enum_values[static_cast<size_t>(rng.uniform(f.enum_values.size()))];
    }
    const uint64_t mask = width_mask(f.width);
    const uint64_t lo = f.min_val & mask;
    const uint64_t hi = f.max_val & mask;
    if (rng.uniform(4) == 0) {
        const uint64_t c = kInterestingUints[static_cast<size_t>(rng.uniform(kInterestingUints.size()))] & mask;
        if (c >= lo && c <= hi) {
            return c;
        }
    }
    return rng.range(lo, hi);
}

uint64_t random_varint_for_field(const FieldSpec& f, Rng& rng, bool strict_valid = false) noexcept {
    if (!f.enum_values.empty() && (strict_valid || rng.uniform(10) < 8)) {
        return f.enum_values[static_cast<size_t>(rng.uniform(f.enum_values.size()))];
    }
    const uint64_t cap = internal::varint_max_value(f.varint_encoding);
    const uint64_t lo = std::min(f.min_val, cap);
    const uint64_t hi = std::min(f.max_val, cap);
    if (rng.uniform(3) == 0) {
        const uint64_t c = kInterestingVarInts[static_cast<size_t>(rng.uniform(kInterestingVarInts.size()))];
        if (c >= lo && c <= hi) {
            return c;
        }
    }
    // Bias toward smaller varints during generation so frames stay compact.
    if (hi - lo > 65535ULL && rng.uniform(2) == 0) {
        return lo + rng.uniform(4096ULL);
    }
    return rng.range(lo, hi);
}

bool byte_matches_charset(uint8_t b, StringCharset charset) noexcept {
    switch (charset) {
    case StringCharset::Any:
        return true;
    case StringCharset::Ascii:
        return b >= 0x01U && b <= 0x7FU;
    case StringCharset::Printable:
        return b >= 0x20U && b <= 0x7EU;
    case StringCharset::Alnum:
        return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z');
    case StringCharset::Hex:
        return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'F') || (b >= 'a' && b <= 'f');
    }
    return true;
}

uint8_t random_charset_byte(StringCharset charset, Rng& rng) noexcept {
    static constexpr char kAlnum[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static constexpr char kHex[] = "0123456789abcdefABCDEF";
    switch (charset) {
    case StringCharset::Printable:
        return static_cast<uint8_t>(0x20U + rng.uniform(0x5FU));
    case StringCharset::Ascii:
        return static_cast<uint8_t>(1U + rng.uniform(127U));
    case StringCharset::Alnum:
        return static_cast<uint8_t>(kAlnum[rng.uniform(sizeof(kAlnum) - 1)]);
    case StringCharset::Hex:
        return static_cast<uint8_t>(kHex[rng.uniform(sizeof(kHex) - 1)]);
    case StringCharset::Any:
        return static_cast<uint8_t>(rng.uniform(256U));
    }
    return static_cast<uint8_t>(rng.uniform(256U));
}

uint8_t random_cstring_byte(StringCharset charset, uint8_t term, Rng& rng) noexcept {
    for (int tries = 0; tries < 8; ++tries) {
        const uint8_t b = random_charset_byte(charset, rng);
        if (b != term) {
            return b;
        }
    }
    if (term != static_cast<uint8_t>('a') && byte_matches_charset(static_cast<uint8_t>('a'), charset)) {
        return static_cast<uint8_t>('a');
    }
    if (term != static_cast<uint8_t>('0') && byte_matches_charset(static_cast<uint8_t>('0'), charset)) {
        return static_cast<uint8_t>('0');
    }
    return static_cast<uint8_t>('1');
}

bool cstring_byte_allowed(uint8_t b, StringCharset charset, uint8_t term) noexcept {
    return b != term && byte_matches_charset(b, charset);
}

void maybe_apply_dict_token(std::vector<uint8_t>& buf, size_t min_len, size_t max_len,
                            const std::vector<std::vector<uint8_t>>& dict, Rng& rng) {
    if (dict.empty() || max_len == 0) {
        return;
    }
    const auto& tok = dict[static_cast<size_t>(rng.uniform(dict.size()))];
    if (tok.empty() || tok.size() > max_len) {
        return;
    }
    if (rng.uniform(2) == 0 && tok.size() >= min_len) {
        buf = tok;
    } else if (buf.size() + tok.size() <= max_len) {
        const size_t pos = buf.empty() ? 0 : static_cast<size_t>(rng.uniform(buf.size() + 1));
        buf.insert(buf.begin() + static_cast<ptrdiff_t>(pos), tok.begin(), tok.end());
    } else if (buf.size() >= tok.size()) {
        const size_t pos = static_cast<size_t>(rng.uniform(buf.size() - tok.size() + 1));
        std::memcpy(buf.data() + pos, tok.data(), tok.size());
    }
}

void mutate_cstring_vec(std::vector<uint8_t>& buf, const FieldSpec& f, const std::vector<std::vector<uint8_t>>& dict,
                        Rng& rng) {
    if (!dict.empty() && rng.uniform(5) == 0) {
        std::vector<uint8_t> tmp = buf;
        maybe_apply_dict_token(tmp, f.min_len, f.max_len, dict, rng);
        bool ok = tmp.size() >= f.min_len && tmp.size() <= f.max_len;
        for (uint8_t b : tmp) {
            if (!cstring_byte_allowed(b, f.charset, f.terminator)) {
                ok = false;
                break;
            }
        }
        if (ok) {
            buf = std::move(tmp);
            return;
        }
    }
    const uint64_t action = rng.uniform(5);
    if (action == 0 && !buf.empty()) {
        const size_t idx = static_cast<size_t>(rng.uniform(buf.size()));
        buf[idx] = random_cstring_byte(f.charset, f.terminator, rng);
    } else if (action == 1 && buf.size() < f.max_len) {
        const size_t pos = static_cast<size_t>(rng.uniform(buf.size() + 1));
        const size_t add = std::min(f.max_len - buf.size(), static_cast<size_t>(1 + rng.uniform(8)));
        for (size_t i = 0; i < add; ++i) {
            buf.insert(buf.begin() + static_cast<ptrdiff_t>(pos + i),
                       random_cstring_byte(f.charset, f.terminator, rng));
        }
    } else if (action == 2 && buf.size() > f.min_len) {
        const size_t drop = static_cast<size_t>(1 + rng.uniform(buf.size() - f.min_len));
        buf.resize(buf.size() - drop);
    } else if (action == 3) {
        constexpr std::string_view kSeeds[] = {"../", "%s%n", "admin", "localhost", "\r\n", "AAAA", "0"};
        const std::string_view s = kSeeds[static_cast<size_t>(rng.uniform(sizeof(kSeeds) / sizeof(kSeeds[0])))];
        std::vector<uint8_t> cand;
        cand.reserve(s.size());
        for (char c : s) {
            const uint8_t b = static_cast<uint8_t>(c);
            if (cstring_byte_allowed(b, f.charset, f.terminator)) {
                cand.push_back(b);
            }
        }
        if (cand.size() >= f.min_len && cand.size() <= f.max_len) {
            buf = std::move(cand);
            return;
        }
        const size_t target = static_cast<size_t>(rng.range(f.min_len, std::min<size_t>(f.max_len, 32)));
        buf.resize(target);
        for (auto& b : buf) {
            b = random_cstring_byte(f.charset, f.terminator, rng);
        }
    } else {
        const size_t target = static_cast<size_t>(rng.range(f.min_len, std::min<size_t>(f.max_len, 32)));
        buf.resize(target);
        for (auto& b : buf) {
            b = random_cstring_byte(f.charset, f.terminator, rng);
        }
    }
}

void mutate_bytes_vec(std::vector<uint8_t>& buf, size_t min_len, size_t max_len, Rng& rng, RawMutateFn raw_mutator,
                      std::vector<uint8_t>& raw_scratch, const std::vector<std::vector<uint8_t>>& dict,
                      StringCharset charset = StringCharset::Any) {
    if (charset != StringCharset::Any) {
        if (!dict.empty() && max_len > 0 && rng.uniform(5) == 0) {
            std::vector<uint8_t> tmp = buf;
            maybe_apply_dict_token(tmp, min_len, max_len, dict, rng);
            bool ok = tmp.size() >= min_len && tmp.size() <= max_len;
            for (uint8_t b : tmp) {
                if (!byte_matches_charset(b, charset)) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                buf = std::move(tmp);
                return;
            }
        }
        const uint64_t action = rng.uniform(5);
        if (action == 0 && !buf.empty()) {
            buf[static_cast<size_t>(rng.uniform(buf.size()))] = random_charset_byte(charset, rng);
        } else if (action == 1 && !buf.empty()) {
            const size_t pos = static_cast<size_t>(rng.uniform(buf.size()));
            const size_t span = std::min(buf.size() - pos, static_cast<size_t>(1 + rng.uniform(4)));
            for (size_t i = 0; i < span; ++i) {
                buf[pos + i] = random_charset_byte(charset, rng);
            }
        } else if (action == 2 && buf.size() < max_len) {
            const size_t add = std::min(max_len - buf.size(), static_cast<size_t>(1 + rng.uniform(8)));
            for (size_t i = 0; i < add; ++i) {
                buf.push_back(random_charset_byte(charset, rng));
            }
        } else if (action == 3 && buf.size() > min_len) {
            const size_t drop = static_cast<size_t>(1 + rng.uniform(buf.size() - min_len));
            buf.resize(buf.size() - drop);
        } else {
            const size_t target = static_cast<size_t>(rng.range(min_len, std::min<size_t>(max_len, 32)));
            buf.resize(target);
            for (auto& b : buf) {
                b = random_charset_byte(charset, rng);
            }
        }
        return;
    }

    if (!dict.empty() && max_len > 0 && rng.uniform(5) == 0) {
        maybe_apply_dict_token(buf, min_len, max_len, dict, rng);
        return;
    }
    if (raw_mutator && !buf.empty() && max_len > 0 && rng.uniform(2) == 0) {
        std::vector<uint8_t> local_scratch;
        std::vector<uint8_t>& scratch = (max_len <= 65536) ? raw_scratch : local_scratch;
        scratch.resize(max_len);
        const size_t cur = std::min(buf.size(), max_len);
        std::memcpy(scratch.data(), buf.data(), cur);
        size_t next_len = raw_mutator(scratch.data(), cur, max_len);
        next_len = std::clamp(next_len, min_len, max_len);
        buf.assign(scratch.begin(), scratch.begin() + static_cast<ptrdiff_t>(next_len));
        return;
    }

    const uint64_t action = rng.uniform(5);
    if (action == 0 && !buf.empty()) {
        const size_t idx = static_cast<size_t>(rng.uniform(buf.size()));
        buf[idx] ^= static_cast<uint8_t>(1U << rng.uniform(8));
    } else if (action == 1 && !buf.empty()) {
        const size_t idx = static_cast<size_t>(rng.uniform(buf.size()));
        constexpr uint8_t kInterestingBytes[] = {0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF};
        buf[idx] = kInterestingBytes[rng.uniform(sizeof(kInterestingBytes))];
    } else if (action == 2 && buf.size() < max_len) {
        const size_t add = std::min(max_len - buf.size(), static_cast<size_t>(1 + rng.uniform(16)));
        const uint8_t fill = static_cast<uint8_t>(rng.uniform(256));
        const bool repeat = rng.uniform(2) == 0;
        for (size_t i = 0; i < add; ++i) {
            buf.push_back(repeat ? fill : static_cast<uint8_t>(rng.uniform(256)));
        }
    } else if (action == 3 && buf.size() > min_len) {
        const size_t drop = static_cast<size_t>(1 + rng.uniform(buf.size() - min_len));
        buf.resize(buf.size() - drop);
    } else {
        const size_t target = static_cast<size_t>(rng.range(min_len, max_len));
        const size_t old = buf.size();
        buf.resize(target);
        for (size_t i = old; i < target; ++i) {
            buf[i] = static_cast<uint8_t>(rng.uniform(256));
        }
    }
}

void fill_tlv_item(const FieldSpec& f, TlvItem& item, Rng& rng, bool strict_valid = false) {
    if (!f.allowed_tags.empty() && (strict_valid || rng.uniform(10) < 9)) {
        item.tag = f.allowed_tags[static_cast<size_t>(rng.uniform(f.allowed_tags.size()))];
    } else {
        item.tag = rng.next() & width_mask(f.tag_width);
    }
    const size_t len = static_cast<size_t>(rng.range(f.min_val_len, std::min<size_t>(f.max_val_len, 32)));
    item.value.resize(len);
    for (auto& b : item.value) {
        b = static_cast<uint8_t>(rng.uniform(256));
    }
}

TlvItem generate_tlv_item(const FieldSpec& f, Rng& rng, bool strict_valid = false) {
    TlvItem item;
    fill_tlv_item(f, item, rng, strict_valid);
    return item;
}

void mutate_tlv_list(const FieldSpec& f, std::vector<TlvItem>& items, Rng& rng, RawMutateFn raw_mutator,
                     std::vector<uint8_t>& raw_scratch, const std::vector<std::vector<uint8_t>>& dict) {
    const uint64_t action = rng.uniform(6);
    if (action == 0 && items.size() < f.max_items) {
        const size_t pos = static_cast<size_t>(rng.uniform(items.size() + 1));
        items.insert(items.begin() + static_cast<ptrdiff_t>(pos), generate_tlv_item(f, rng));
    } else if (action == 1 && items.size() > f.min_items) {
        const size_t pos = static_cast<size_t>(rng.uniform(items.size()));
        items.erase(items.begin() + static_cast<ptrdiff_t>(pos));
    } else if (action == 2 && !items.empty() && items.size() < f.max_items) {
        const size_t pos = static_cast<size_t>(rng.uniform(items.size()));
        TlvItem copy = items[pos];
        items.push_back(std::move(copy));
    } else if (action == 3 && items.size() >= 2) {
        const size_t a = static_cast<size_t>(rng.uniform(items.size()));
        const size_t b = static_cast<size_t>(rng.uniform(items.size()));
        std::swap(items[a], items[b]);
    } else if (action == 4 && !items.empty()) {
        const size_t pos = static_cast<size_t>(rng.uniform(items.size()));
        if (!f.allowed_tags.empty() && rng.uniform(10) < 8) {
            items[pos].tag = f.allowed_tags[static_cast<size_t>(rng.uniform(f.allowed_tags.size()))];
        } else {
            items[pos].tag = rng.next() & width_mask(f.tag_width);
        }
    } else if (!items.empty()) {
        const size_t pos = static_cast<size_t>(rng.uniform(items.size()));
        mutate_bytes_vec(items[pos].value, f.min_val_len, f.max_val_len, rng, raw_mutator, raw_scratch, dict);
    } else if (f.max_items > 0) {
        items.push_back(generate_tlv_item(f, rng));
    }
}

bool get_discriminator_val(const CompiledSpec& plan, std::span<const FieldValue> values, size_t switch_idx,
                           uint64_t& out_val) noexcept {
    const auto& cf = plan.fields[switch_idx];
    int64_t unused_bias = 0;
    return internal::read_scalar_compiled(plan, values, switch_idx, cf.switch_source_field, cf.switch_source_bit_part,
                                          out_val, unused_bias);
}

bool set_discriminator_val(const CompiledSpec& plan, std::vector<FieldValue>& values, size_t switch_idx,
                           uint64_t new_val) noexcept {
    const auto& cf = plan.fields[switch_idx];
    if (cf.switch_source_field < 0) {
        return false;
    }
    const size_t source = static_cast<size_t>(cf.switch_source_field);
    if (source >= switch_idx || source >= values.size() || source >= plan.spec.fields.size()) {
        return false;
    }
    const auto& df = plan.spec.fields[source];
    if (cf.switch_source_bit_part >= 0) {
        const auto part = static_cast<size_t>(cf.switch_source_bit_part);
        if (part >= df.bit_parts.size()) {
            return false;
        }
        const auto& bp = df.bit_parts[part];
        if (bp.has_const || !bp.length_of_target.empty()) {
            return false;
        }
        auto& parts = values[source].bit_parts;
        if (parts.size() != df.bit_parts.size()) {
            parts.resize(df.bit_parts.size(), 0);
        }
        parts[part] = new_val & bit_mask(bp.bits);
        return true;
    }
    if (df.kind == FieldKind::VarInt) {
        values[source].uint_val = std::min(new_val, internal::varint_max_value(df.varint_encoding));
        return true;
    }
    if (df.kind != FieldKind::UInt) {
        return false;
    }
    values[source].uint_val = new_val & width_mask(df.width);
    return true;
}

void generate_values_into(const CompiledSpec& plan, std::vector<FieldValue>& values, Rng& rng, bool strict_valid);

void sync_switch_values(const CompiledSpec& plan, std::vector<FieldValue>& values, Rng& rng) {
    for (size_t i : plan.switch_fields) {
        const auto& f = plan.spec.fields[i];
        const auto& cf = plan.fields[i];
        uint64_t disc_val = 0;
        if (!get_discriminator_val(plan, values, i, disc_val)) {
            continue;
        }
        const auto [case_idx, branch_plan] = internal::resolve_compiled_switch(f, cf, disc_val);
        auto& val = values[i];
        if (!branch_plan) {
            val.switch_case_idx = case_idx;
            val.switch_values.clear();
        } else if (val.switch_case_idx != case_idx || val.switch_values.size() != branch_plan->spec.fields.size()) {
            val.switch_case_idx = case_idx;
            val.switch_values.clear();
            generate_values_into(*branch_plan, val.switch_values, rng, false);
        } else {
            sync_switch_values(*branch_plan, val.switch_values, rng);
        }
    }
}

void generate_values_into(const CompiledSpec& plan, std::vector<FieldValue>& values, Rng& rng, bool strict_valid) {
    const auto& spec = plan.spec;
    if (values.size() != spec.fields.size()) {
        values.clear();
        values.resize(spec.fields.size());
    }

    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        const auto& cf = plan.fields[i];
        auto& val = values[i];
        val.uint_val = 0;
        val.preserve_raw_override = false;
        const int prev_switch_case = val.switch_case_idx;
        val.switch_case_idx = -2;

        switch (f.kind) {
        case FieldKind::ConstBytes:
            val.bytes_val = f.const_bytes;
            break;
        case FieldKind::UInt:
            val.uint_val = random_uint_for_field(f, rng, strict_valid);
            break;
        case FieldKind::VarInt:
            val.uint_val = random_varint_for_field(f, rng, strict_valid);
            break;
        case FieldKind::LengthOf:
        case FieldKind::CountOf:
        case FieldKind::OffsetOf:
        case FieldKind::Align:
        case FieldKind::Checksum:
            val.uint_val = 0;
            break;
        case FieldKind::JsonBlock: {
            const std::string dumped = f.json_template.is_null() ? "{}" : f.json_template.dump();
            val.bytes_val.assign(dumped.begin(), dumped.end());
            if (val.bytes_val.size() > f.max_len) {
                val.bytes_val = {'{', '}'};
            }
            break;
        }
        case FieldKind::BitField:
            val.bit_parts.resize(f.bit_parts.size());
            for (size_t p = 0; p < f.bit_parts.size(); ++p) {
                val.bit_parts[p] = random_bit_part(f.bit_parts[p], rng, strict_valid);
            }
            break;
        case FieldKind::Bytes: {
            const size_t base_cap = (rng.uniform(10) == 0) ? 512 : 32;
            const size_t wire_max =
                (f.transform == TransformKind::Zlib) ? ((f.max_len > 11) ? (f.max_len - 11) : 0) : f.max_len;
            const size_t eff_min = std::min<size_t>(f.min_len, wire_max);
            const size_t cap = std::min<size_t>(wire_max, std::max<size_t>(eff_min, base_cap));
            size_t len = static_cast<size_t>(rng.range(eff_min, cap));
            if (cf.length_align_step > 1 && f.transform != TransformKind::Zlib) {
                const size_t step = cf.length_align_step;
                const size_t down = (len / step) * step;
                if (down >= eff_min) {
                    len = down;
                } else {
                    const size_t up = ((eff_min + step - 1) / step) * step;
                    if (up <= wire_max) {
                        len = up;
                    }
                }
            }
            val.bytes_val.resize(len);
            if (f.charset != StringCharset::Any) {
                for (auto& b : val.bytes_val) {
                    b = random_charset_byte(f.charset, rng);
                }
            } else {
                for (auto& b : val.bytes_val) {
                    b = static_cast<uint8_t>(rng.uniform(256));
                }
            }
            break;
        }
        case FieldKind::CString: {
            const size_t cap = std::min<size_t>(f.max_len, std::max<size_t>(f.min_len, 16));
            const size_t len = static_cast<size_t>(rng.range(f.min_len, cap));
            val.bytes_val.resize(len);
            for (auto& b : val.bytes_val) {
                b = random_cstring_byte(f.charset, f.terminator, rng);
            }
            break;
        }
        case FieldKind::TlvList:
        case FieldKind::ChunkList: {
            const size_t base_cap = (rng.uniform(10) == 0) ? 12 : 3;
            const size_t cap = std::min<size_t>(f.max_items, std::max<size_t>(f.min_items, base_cap));
            const size_t cnt = static_cast<size_t>(rng.range(f.min_items, cap));
            if (val.tlv_val.size() < cnt) {
                val.tlv_val.resize(cnt);
            }
            for (size_t k = 0; k < cnt; ++k) {
                fill_tlv_item(f, val.tlv_val[k], rng, strict_valid);
            }
            val.tlv_val.resize(cnt);
            break;
        }
        case FieldKind::Switch: {
            uint64_t disc_val = 0;
            if (get_discriminator_val(plan, values, i, disc_val)) {
                const auto [case_idx, branch_plan] = internal::resolve_compiled_switch(f, cf, disc_val);
                val.switch_case_idx = case_idx;
                if (prev_switch_case != case_idx) {
                    val.switch_values.clear();
                }
                if (branch_plan) {
                    generate_values_into(*branch_plan, val.switch_values, rng, strict_valid);
                } else {
                    val.switch_values.clear();
                }
            } else {
                val.switch_values.clear();
            }
            break;
        }
        case FieldKind::Struct: {
            if (cf.sub_plan) {
                generate_values_into(*cf.sub_plan, val.struct_values, rng, strict_valid);
            } else {
                val.struct_values.clear();
            }
            break;
        }
        case FieldKind::Repeat: {
            const size_t base_cap = (rng.uniform(10) == 0) ? 12 : 3;
            const size_t cap = std::min<size_t>(f.max_items, std::max<size_t>(f.min_items, base_cap));
            const size_t cnt = static_cast<size_t>(rng.range(f.min_items, cap));
            val.repeat_values.resize(cnt);
            if (cf.sub_plan) {
                for (size_t k = 0; k < cnt; ++k) {
                    generate_values_into(*cf.sub_plan, val.repeat_values[k], rng, strict_valid);
                }
            }
            break;
        }
        }
    }
}

// Returns true if this mutation modified a discriminator (either directly or by jumping a Switch branch).
struct OverlayView {
    const std::vector<std::vector<uint64_t>>* global_enums = nullptr;
    const std::vector<uint64_t>* boundary_values = nullptr;
    bool strict_enum = false;
};

bool mutate_single_field(const CompiledSpec& plan, std::vector<FieldValue>& values, size_t fidx, Rng& rng,
                         RawMutateFn raw_mutator, std::vector<uint8_t>& raw_scratch,
                         const std::vector<std::vector<uint8_t>>& dict, const OverlayView& ov = {});

void mutate_sub_values(const CompiledSpec& plan, std::vector<FieldValue>& values, Rng& rng, RawMutateFn raw_mutator,
                       std::vector<uint8_t>& raw_scratch, const std::vector<std::vector<uint8_t>>& dict,
                       const OverlayView& ov = {}) {
    if (plan.mutable_fields.empty()) {
        return;
    }
    const size_t fidx = plan.mutable_fields[static_cast<size_t>(rng.uniform(plan.mutable_fields.size()))];
    if (mutate_single_field(plan, values, fidx, rng, raw_mutator, raw_scratch, dict, ov)) {
        sync_switch_values(plan, values, rng);
    }
}

bool mutate_single_field(const CompiledSpec& plan, std::vector<FieldValue>& values, size_t fidx, Rng& rng,
                         RawMutateFn raw_mutator, std::vector<uint8_t>& raw_scratch,
                         const std::vector<std::vector<uint8_t>>& dict, const OverlayView& ov) {
    const auto& f = plan.spec.fields[fidx];
    const auto& cf = plan.fields[fidx];
    auto& val = values[fidx];
    bool disc_changed = (plan.is_discriminator_field[fidx] != 0);

    switch (f.kind) {
    case FieldKind::UInt: {
        const uint64_t mask = width_mask(f.width);
        const uint16_t gid = cf.global_field_id;
        if (ov.strict_enum && !f.enum_values.empty()) {
            val.uint_val = f.enum_values[static_cast<size_t>(rng.uniform(f.enum_values.size()))];
        } else if (ov.global_enums && gid < ov.global_enums->size() && !(*ov.global_enums)[gid].empty() &&
                   rng.uniform(10) < 4) {
            const auto& ev = (*ov.global_enums)[gid];
            val.uint_val = ev[static_cast<size_t>(rng.uniform(ev.size()))] & mask;
        } else if (!ov.strict_enum && ov.boundary_values && !ov.boundary_values->empty() && rng.uniform(10) < 2) {
            val.uint_val = (*ov.boundary_values)[static_cast<size_t>(rng.uniform(ov.boundary_values->size()))] & mask;
        } else if (!f.enum_values.empty() && rng.uniform(10) < 8) {
            val.uint_val = f.enum_values[static_cast<size_t>(rng.uniform(f.enum_values.size()))];
        } else if (rng.uniform(3) == 0) {
            const int64_t delta = static_cast<int64_t>(rng.uniform(9)) - 4;
            const uint64_t next = (val.uint_val + static_cast<uint64_t>(delta)) & mask;
            val.uint_val = std::clamp(next, f.min_val, f.max_val);
        } else {
            val.uint_val = random_uint_for_field(f, rng, ov.strict_enum);
        }
        break;
    }
    case FieldKind::VarInt: {
        if (!f.enum_values.empty() && rng.uniform(10) < 8) {
            val.uint_val = f.enum_values[static_cast<size_t>(rng.uniform(f.enum_values.size()))];
        } else if (rng.uniform(3) == 0) {
            const int64_t delta = static_cast<int64_t>(rng.uniform(9)) - 4;
            const uint64_t cap = internal::varint_max_value(f.varint_encoding);
            const uint64_t next = (delta < 0 && val.uint_val < static_cast<uint64_t>(-delta))
                                      ? 0
                                      : (val.uint_val + static_cast<uint64_t>(delta));
            val.uint_val = std::clamp(next, f.min_val, std::min(f.max_val, cap));
        } else {
            val.uint_val = random_varint_for_field(f, rng);
        }
        break;
    }
    case FieldKind::BitField: {
        if (val.bit_parts.size() != f.bit_parts.size()) {
            val.bit_parts.resize(f.bit_parts.size(), 0);
        }
        if (!cf.mutable_bit_parts.empty()) {
            const size_t pidx = cf.mutable_bit_parts[static_cast<size_t>(rng.uniform(cf.mutable_bit_parts.size()))];
            val.bit_parts[pidx] = random_bit_part(f.bit_parts[pidx], rng);
        }
        break;
    }
    case FieldKind::Bytes: {
        if (f.transform == TransformKind::Zlib && val.raw_transform_passthrough) {
            // Preserve real compressed streams (e.g. Huffman/LZ77 deflate) without double-wrapping in stored blocks.
            mutate_bytes_vec(val.bytes_val, f.min_len, f.max_len, rng, raw_mutator, raw_scratch, dict, f.charset);
        } else if (f.transform == TransformKind::Zlib) {
            const size_t wire_max = (f.max_len > 11) ? (f.max_len - 11) : 0;
            const size_t eff_min = std::min<size_t>(f.min_len, wire_max);
            mutate_bytes_vec(val.bytes_val, eff_min, wire_max, rng, raw_mutator, raw_scratch, dict, f.charset);
        } else {
            mutate_bytes_vec(val.bytes_val, f.min_len, f.max_len, rng, raw_mutator, raw_scratch, dict, f.charset);
            if (cf.length_align_step > 1 && (val.bytes_val.size() % cf.length_align_step) != 0) {
                const size_t step = cf.length_align_step;
                const size_t down = (val.bytes_val.size() / step) * step;
                const size_t target =
                    (down >= f.min_len) ? down : std::min(f.max_len, ((val.bytes_val.size() + step - 1) / step) * step);
                if (target < val.bytes_val.size()) {
                    val.bytes_val.resize(target);
                } else if (target > val.bytes_val.size()) {
                    const size_t old = val.bytes_val.size();
                    val.bytes_val.resize(target);
                    for (size_t k = old; k < target; ++k) {
                        val.bytes_val[k] = (f.charset != StringCharset::Any) ? random_charset_byte(f.charset, rng)
                                                                             : static_cast<uint8_t>(rng.uniform(256));
                    }
                }
            }
        }
        break;
    }
    case FieldKind::JsonBlock: {
        Json doc = f.json_template.is_null() ? Json::object() : f.json_template;
        if (!val.bytes_val.empty()) {
            try {
                doc = Json::parse(
                    std::string_view(reinterpret_cast<const char*>(val.bytes_val.data()), val.bytes_val.size()));
            } catch (...) {
            }
        }
        internal::mutate_json_ast(doc, rng.next(), dict);
        const std::string dumped = doc.dump();
        if (dumped.size() >= f.min_len && dumped.size() <= f.max_len) {
            val.bytes_val.assign(dumped.begin(), dumped.end());
        } else {
            const std::string fallback = f.json_template.is_null() ? "{}" : f.json_template.dump();
            if (fallback.size() >= f.min_len && fallback.size() <= f.max_len) {
                val.bytes_val.assign(fallback.begin(), fallback.end());
            } else {
                val.bytes_val = {'{', '}'};
            }
        }
        break;
    }
    case FieldKind::CString:
        mutate_cstring_vec(val.bytes_val, f, dict, rng);
        break;
    case FieldKind::TlvList:
    case FieldKind::ChunkList:
        mutate_tlv_list(f, val.tlv_val, rng, raw_mutator, raw_scratch, dict);
        break;
    case FieldKind::Struct:
        if (cf.sub_plan) {
            if (val.struct_values.size() != cf.sub_plan->spec.fields.size()) {
                generate_values_into(*cf.sub_plan, val.struct_values, rng, false);
            } else {
                mutate_sub_values(*cf.sub_plan, val.struct_values, rng, raw_mutator, raw_scratch, dict, ov);
            }
        }
        break;
    case FieldKind::Repeat: {
        if (!cf.sub_plan) {
            break;
        }
        auto& items = val.repeat_values;
        const uint64_t action = rng.uniform(6);
        if (action == 0 && items.size() < f.max_items) {
            const size_t pos = static_cast<size_t>(rng.uniform(items.size() + 1));
            std::vector<FieldValue> fresh;
            generate_values_into(*cf.sub_plan, fresh, rng, false);
            items.insert(items.begin() + static_cast<ptrdiff_t>(pos), std::move(fresh));
        } else if (action == 1 && items.size() > f.min_items) {
            const size_t pos = static_cast<size_t>(rng.uniform(items.size()));
            items.erase(items.begin() + static_cast<ptrdiff_t>(pos));
        } else if (action == 2 && !items.empty() && items.size() < f.max_items) {
            const size_t pos = static_cast<size_t>(rng.uniform(items.size()));
            std::vector<FieldValue> copy = items[pos];
            items.push_back(std::move(copy));
        } else if (action == 3 && items.size() >= 2) {
            const size_t a = static_cast<size_t>(rng.uniform(items.size()));
            const size_t b = static_cast<size_t>(rng.uniform(items.size()));
            std::swap(items[a], items[b]);
        } else if (!items.empty()) {
            const size_t pos = static_cast<size_t>(rng.uniform(items.size()));
            mutate_sub_values(*cf.sub_plan, items[pos], rng, raw_mutator, raw_scratch, dict, ov);
        } else if (f.max_items > 0) {
            std::vector<FieldValue> fresh;
            generate_values_into(*cf.sub_plan, fresh, rng, false);
            items.push_back(std::move(fresh));
        }
        break;
    }
    case FieldKind::Switch: {
        // 25%: jump to another case and update discriminator; 75%: mutate inside active branch.
        if (!f.switch_cases.empty() && rng.uniform(4) == 0) {
            const size_t cidx = static_cast<size_t>(rng.uniform(f.switch_cases.size()));
            const auto& sc = f.switch_cases[cidx];
            const uint64_t picked = sc.when[static_cast<size_t>(rng.uniform(sc.when.size()))];
            if (set_discriminator_val(plan, values, fidx, picked)) {
                val.switch_case_idx = static_cast<int>(cidx);
                val.switch_values.clear();
                if (const auto& bplan = cf.switch_case_plans[cidx]) {
                    generate_values_into(*bplan, val.switch_values, rng, false);
                }
                // Sibling switches sharing the same discriminator must be re-synced too!
                return true;
            }
        }
        uint64_t disc_val = 0;
        if (!get_discriminator_val(plan, values, fidx, disc_val)) {
            break;
        }
        const auto [case_idx, branch_plan] = internal::resolve_compiled_switch(f, cf, disc_val);
        if (!branch_plan) {
            val.switch_case_idx = case_idx;
            val.switch_values.clear();
            break;
        }
        if (val.switch_case_idx != case_idx || val.switch_values.size() != branch_plan->spec.fields.size()) {
            val.switch_case_idx = case_idx;
            val.switch_values.clear();
            generate_values_into(*branch_plan, val.switch_values, rng, false);
        } else {
            mutate_sub_values(*branch_plan, val.switch_values, rng, raw_mutator, raw_scratch, dict, ov);
        }
        break;
    }
    default:
        break;
    }
    return disc_changed;
}

void trim_variable_values(const CompiledSpec& plan, std::vector<FieldValue>& values) {
    const auto& spec = plan.spec;
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        const auto& cf = plan.fields[i];
        auto& val = values[i];
        if (f.kind == FieldKind::TlvList || f.kind == FieldKind::ChunkList) {
            auto& items = val.tlv_val;
            if (items.size() > f.min_items) {
                items.resize(f.min_items);
            }
            for (auto& item : items) {
                if (item.value.size() > f.min_val_len) {
                    item.value.resize(f.min_val_len);
                }
            }
        } else if (f.kind == FieldKind::JsonBlock && val.bytes_val.size() > f.min_len) {
            const std::string fallback = f.json_template.is_null() ? "{}" : f.json_template.dump();
            if (fallback.size() < val.bytes_val.size() && fallback.size() >= f.min_len) {
                val.bytes_val.assign(fallback.begin(), fallback.end());
            } else if (f.min_len <= 2) {
                val.bytes_val = {'{', '}'};
            }
        } else if ((f.kind == FieldKind::Bytes || f.kind == FieldKind::CString) && val.bytes_val.size() > f.min_len) {
            val.bytes_val.resize(f.min_len);
        } else if (f.kind == FieldKind::Struct && cf.sub_plan &&
                   val.struct_values.size() == cf.sub_plan->spec.fields.size()) {
            trim_variable_values(*cf.sub_plan, val.struct_values);
        } else if (f.kind == FieldKind::Repeat && cf.sub_plan) {
            if (val.repeat_values.size() > f.min_items) {
                val.repeat_values.resize(f.min_items);
            }
            for (auto& item : val.repeat_values) {
                if (item.size() == cf.sub_plan->spec.fields.size()) {
                    trim_variable_values(*cf.sub_plan, item);
                }
            }
        } else if (f.kind == FieldKind::Switch) {
            uint64_t disc_val = 0;
            if (get_discriminator_val(plan, values, i, disc_val)) {
                const auto [case_idx, branch_plan] = internal::resolve_compiled_switch(f, cf, disc_val);
                if (branch_plan && val.switch_case_idx == case_idx &&
                    val.switch_values.size() == branch_plan->spec.fields.size()) {
                    trim_variable_values(*branch_plan, val.switch_values);
                }
            }
        }
    }
}

void crossover_values(const CompiledSpec& plan, const std::vector<FieldValue>& a, const std::vector<FieldValue>& b,
                      std::vector<FieldValue>& child, Rng& rng) {
    const auto& spec = plan.spec;
    child = a;
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        if (i >= b.size()) {
            break;
        }
        const auto& f = spec.fields[i];
        const auto& cf = plan.fields[i];
        if (f.kind == FieldKind::Bytes || f.kind == FieldKind::CString) {
            if (rng.uniform(2) == 0 && !child[i].bytes_val.empty() && !b[i].bytes_val.empty()) {
                const size_t cut_a = static_cast<size_t>(rng.uniform(child[i].bytes_val.size() + 1));
                const size_t cut_b = static_cast<size_t>(rng.uniform(b[i].bytes_val.size()));
                std::vector<uint8_t> merged;
                merged.reserve(cut_a + (b[i].bytes_val.size() - cut_b));
                merged.insert(merged.end(), child[i].bytes_val.begin(),
                              child[i].bytes_val.begin() + static_cast<ptrdiff_t>(cut_a));
                merged.insert(merged.end(), b[i].bytes_val.begin() + static_cast<ptrdiff_t>(cut_b),
                              b[i].bytes_val.end());
                if (merged.size() >= f.min_len && merged.size() <= f.max_len) {
                    child[i].bytes_val = std::move(merged);
                } else {
                    child[i].bytes_val = b[i].bytes_val;
                }
            } else if (rng.uniform(2) == 0) {
                child[i].bytes_val = b[i].bytes_val;
            }
        } else if (f.kind == FieldKind::TlvList || f.kind == FieldKind::ChunkList) {
            auto& dst = child[i].tlv_val;
            const auto& src = b[i].tlv_val;
            if (!src.empty()) {
                const uint64_t strat = rng.uniform(3);
                if (strat == 0) {
                    const size_t cut_a = dst.empty() ? 0 : static_cast<size_t>(rng.uniform(dst.size() + 1));
                    const size_t cut_b = static_cast<size_t>(rng.uniform(src.size()));
                    dst.resize(cut_a);
                    for (size_t k = cut_b; k < src.size() && dst.size() < f.max_items; ++k) {
                        dst.push_back(src[k]);
                    }
                } else if (strat == 1 && dst.size() < f.max_items) {
                    const size_t sidx = static_cast<size_t>(rng.uniform(src.size()));
                    const size_t pos = static_cast<size_t>(rng.uniform(dst.size() + 1));
                    dst.insert(dst.begin() + static_cast<ptrdiff_t>(pos), src[sidx]);
                } else if (!dst.empty()) {
                    const size_t didx = static_cast<size_t>(rng.uniform(dst.size()));
                    const size_t sidx = static_cast<size_t>(rng.uniform(src.size()));
                    if (rng.uniform(2) == 0) {
                        dst[didx] = src[sidx];
                    } else {
                        dst[didx].value = src[sidx].value;
                    }
                }
                while (dst.size() < f.min_items) {
                    dst.push_back(generate_tlv_item(f, rng));
                }
            }
        } else if (f.kind == FieldKind::Repeat && cf.sub_plan) {
            auto& dst = child[i].repeat_values;
            const auto& src = b[i].repeat_values;
            if (!src.empty()) {
                const uint64_t strat = rng.uniform(3);
                if (strat == 0) {
                    const size_t cut_a = dst.empty() ? 0 : static_cast<size_t>(rng.uniform(dst.size() + 1));
                    const size_t cut_b = static_cast<size_t>(rng.uniform(src.size()));
                    dst.resize(cut_a);
                    for (size_t k = cut_b; k < src.size() && dst.size() < f.max_items; ++k) {
                        dst.push_back(src[k]);
                    }
                } else if (strat == 1 && dst.size() < f.max_items) {
                    const size_t sidx = static_cast<size_t>(rng.uniform(src.size()));
                    const size_t pos = static_cast<size_t>(rng.uniform(dst.size() + 1));
                    dst.insert(dst.begin() + static_cast<ptrdiff_t>(pos), src[sidx]);
                } else if (!dst.empty()) {
                    const size_t didx = static_cast<size_t>(rng.uniform(dst.size()));
                    const size_t sidx = static_cast<size_t>(rng.uniform(src.size()));
                    std::vector<FieldValue> merged_item;
                    crossover_values(*cf.sub_plan, dst[didx], src[sidx], merged_item, rng);
                    dst[didx] = std::move(merged_item);
                }
                while (dst.size() < f.min_items) {
                    std::vector<FieldValue> fresh;
                    generate_values_into(*cf.sub_plan, fresh, rng, false);
                    dst.push_back(std::move(fresh));
                }
            }
        } else if (f.kind == FieldKind::Struct && cf.sub_plan) {
            if (child[i].struct_values.size() == cf.sub_plan->spec.fields.size() &&
                b[i].struct_values.size() == cf.sub_plan->spec.fields.size()) {
                std::vector<FieldValue> merged_sub;
                crossover_values(*cf.sub_plan, child[i].struct_values, b[i].struct_values, merged_sub, rng);
                child[i].struct_values = std::move(merged_sub);
            } else if (rng.uniform(2) == 0) {
                child[i].struct_values = b[i].struct_values;
            }
        } else if (f.kind == FieldKind::Switch) {
            if (child[i].switch_case_idx == b[i].switch_case_idx &&
                child[i].switch_values.size() == b[i].switch_values.size()) {
                const auto [cidx, bplan] = internal::resolve_compiled_switch(f, cf, [&]() -> uint64_t {
                    uint64_t d = 0;
                    (void)get_discriminator_val(plan, child, i, d);
                    return d;
                }());
                (void)cidx;
                if (bplan) {
                    std::vector<FieldValue> merged_sub;
                    crossover_values(*bplan, child[i].switch_values, b[i].switch_values, merged_sub, rng);
                    child[i].switch_values = std::move(merged_sub);
                }
            } else if (rng.uniform(2) == 0) {
                uint64_t b_disc = 0;
                if (get_discriminator_val(plan, b, i, b_disc) && set_discriminator_val(plan, child, i, b_disc)) {
                    child[i] = b[i];
                }
            }
        } else if (rng.uniform(2) == 0) {
            child[i] = b[i];
        }
    }
    sync_switch_values(plan, child, rng);
}

// Fast 64-bit hash over first 256B + last 256B + length for low-overhead OH-CRA attribution.
uint64_t fast_hash64(const uint8_t* data, size_t size) noexcept {
    auto mix_chunk = [](uint64_t h, const uint8_t* p, size_t n) noexcept {
        size_t i = 0;
        while (i + 8 <= n) {
            uint64_t w = 0;
            std::memcpy(&w, p + i, 8);
            h ^= w;
            h *= 0x94D049BB133111EBULL;
            h ^= h >> 29U;
            i += 8;
        }
        while (i < n) {
            h ^= static_cast<uint64_t>(p[i++]);
            h *= 0x100000001B3ULL;
        }
        return h;
    };
    uint64_t h = 0x9E3779B97F4A7C15ULL ^ (static_cast<uint64_t>(size) * 0xBF58476D1CE4E5B9ULL);
    if (size <= 512U) {
        h = mix_chunk(h, data, size);
    } else {
        h = mix_chunk(h, data, 256U);
        h = mix_chunk(h, data + (size - 256U), 256U);
    }
    h ^= h >> 30U;
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 27U;
    return h == 0 ? 1ULL : h;
}

struct OhcraState {
    static constexpr size_t kSeenSlots = 4096;
    static constexpr size_t kRecentSlots = 4096; // direct-mapped O(1) lookup by hash

    struct RecentEntry {
        uint64_t hash = 0;
        uint8_t arm_mask = 0;
        uint8_t n_fields = 0;
        uint16_t fields[4]{};
    };

    std::atomic_flag lock = ATOMIC_FLAG_INIT;
    std::array<uint64_t, kSeenSlots> seen_hashes{};
    std::array<RecentEntry, kRecentSlots> recent{};

    uint64_t last_in_hash = 0;
    uint64_t last_out_hash = 0;
    uint8_t chain_arm_mask = 0;
    uint8_t chain_n_fields = 0;
    uint16_t chain_fields[4]{};
    uint8_t last_arm = 0;
    uint16_t last_field = 0;

    // 3-arm Discounted UCB1 (0=InPlaceLeaf, 1=StructuralTree, 2=RawHavoc)
    std::array<double, 3> arm_pulls{1.0, 1.0, 1.0};
    std::array<double, 3> arm_rewards{0.5, 0.5, 0.1};
    std::array<double, 3> cached_scores{1.0, 1.0, 0.5};
    double total_pulls = 3.0;
    uint64_t discount_counter = 0;
    uint32_t score_refresh_counter = 0;
    bool scores_dirty = true;

    // Exact telemetry counters
    uint64_t total_calls = 0;
    uint64_t inplace_calls = 0;
    uint64_t structural_calls = 0;
    uint64_t raw_calls = 0;
    uint64_t inplace_hits = 0;
    uint64_t corpus_gains_attributed = 0;
    std::array<uint64_t, 3> arm_gains{};
    std::unique_ptr<std::atomic<uint64_t>[]> field_gains;
    size_t field_gains_size = 0;

    explicit OhcraState(size_t num_global_fields)
        : field_gains(num_global_fields > 0 ? std::make_unique<std::atomic<uint64_t>[]>(num_global_fields) : nullptr),
          field_gains_size(num_global_fields) {
        for (size_t i = 0; i < num_global_fields; ++i) {
            field_gains[i].store(0, std::memory_order_relaxed);
        }
    }

    uint64_t get_field_gain(size_t gid) const noexcept {
        return (gid < field_gains_size && field_gains) ? field_gains[gid].load(std::memory_order_relaxed) : 0ULL;
    }

    void mark_seen(uint64_t h) noexcept {
        if (h == 0) {
            return;
        }
        seen_hashes[static_cast<size_t>(h) & (kSeenSlots - 1U)] = h;
    }

    bool is_seen(uint64_t h) const noexcept {
        return h != 0 && seen_hashes[static_cast<size_t>(h) & (kSeenSlots - 1U)] == h;
    }

    void record_recent(uint64_t h, uint8_t arm_mask, const uint16_t* flds, uint8_t nf) noexcept {
        if (h == 0) {
            return;
        }
        auto& slot = recent[static_cast<size_t>(h) & (kRecentSlots - 1U)];
        slot.hash = h;
        slot.arm_mask = arm_mask;
        slot.n_fields = nf;
        for (uint8_t k = 0; k < 4; ++k) {
            slot.fields[k] = (k < nf) ? flds[k] : 0;
        }
    }

    void credit(uint8_t arm_mask, const uint16_t* flds, uint8_t nf) noexcept {
        ++corpus_gains_attributed;
        for (size_t a = 0; a < 3; ++a) {
            if ((arm_mask & (1U << a)) != 0) {
                arm_rewards[a] += 1.0;
                ++arm_gains[a];
            }
        }
        for (uint8_t k = 0; k < nf; ++k) {
            if (flds[k] < field_gains_size && field_gains) {
                field_gains[flds[k]].fetch_add(1, std::memory_order_relaxed);
            }
        }
        scores_dirty = true;
    }

    void observe_input(uint64_t h_in, bool external_credit_only) noexcept {
        if (h_in == 0) {
            return;
        }
        if (h_in != last_out_hash) {
            if (!external_credit_only && !is_seen(h_in)) {
                const auto& e = recent[static_cast<size_t>(h_in) & (kRecentSlots - 1U)];
                if (e.hash == h_in) {
                    credit(e.arm_mask, e.fields, e.n_fields);
                }
                mark_seen(h_in);
            }
            chain_arm_mask = 0;
            chain_n_fields = 0;
        }
        last_in_hash = h_in;
    }

    void record_failed_inplace() noexcept {
        ++inplace_calls;
        arm_pulls[0] += 1.0;
        total_pulls += 1.0;
        scores_dirty = true;
    }

    void observe_output(uint8_t arm, uint16_t fld, uint64_t h_out, bool inplace_ok) noexcept {
        ++total_calls;
        if (arm == 0) {
            ++inplace_calls;
            if (inplace_ok) {
                ++inplace_hits;
            }
        } else if (arm == 1) {
            ++structural_calls;
        } else {
            ++raw_calls;
        }
        last_arm = arm;
        last_field = fld;
        arm_pulls[arm] += 1.0;
        total_pulls += 1.0;
        if ((++discount_counter & 255U) == 0U) {
            constexpr double kGamma = 0.995;
            for (size_t a = 0; a < 3; ++a) {
                arm_pulls[a] = std::max(1.0, arm_pulls[a] * kGamma);
                arm_rewards[a] = std::max(0.05, arm_rewards[a] * kGamma);
            }
            total_pulls = arm_pulls[0] + arm_pulls[1] + arm_pulls[2];
            scores_dirty = true;
        }
        chain_arm_mask |= static_cast<uint8_t>(1U << arm);
        if (chain_n_fields < 4 && fld != 0xFFFFU) {
            chain_fields[chain_n_fields++] = fld;
        }
        last_out_hash = h_out;
        record_recent(h_out, chain_arm_mask, chain_fields, chain_n_fields);
    }

    void refresh_scores_if_needed() noexcept {
        if (!scores_dirty && ((++score_refresh_counter & 63U) != 0U)) {
            return;
        }
        const double log_n = std::log(std::max(total_pulls, 2.0));
        for (size_t a = 0; a < 3; ++a) {
            const double pulls = std::max(arm_pulls[a], 1.0);
            cached_scores[a] = (arm_rewards[a] / pulls) + 0.35 * std::sqrt(log_n / pulls);
        }
        scores_dirty = false;
    }

    uint8_t select_arm(bool has_inplace, bool has_raw, uint32_t raw_fallback_pct, Rng& rng) noexcept {
        const uint8_t start_arm = has_inplace ? 0 : 1;
        const bool allow_raw = has_raw && raw_fallback_pct > 0;
        const uint8_t end_arm = allow_raw ? 3 : 2;
        if (end_arm - start_arm <= 1) {
            return start_arm;
        }
        // Strictly cap Arm 2 (RawHavoc) so zero-gain plateaus never collapse into raw byte flipping.
        bool raw_under_cap = false;
        if (allow_raw) {
            const double base_share = static_cast<double>(std::clamp<uint32_t>(raw_fallback_pct, 1U, 100U)) / 100.0;
            const double cap = (arm_gains[2] > arm_gains[0] + arm_gains[1]) ? std::max(base_share, 0.15) : base_share;
            const double cur_share = arm_pulls[2] / std::max(total_pulls, 1.0);
            raw_under_cap = (cur_share < cap);
        }
        const uint8_t struct_arms = static_cast<uint8_t>(2 - start_arm);
        // Reserve exploration for raw arm strictly proportional to raw_fallback_pct (when under cap).
        if (allow_raw && raw_under_cap && rng.uniform(100) < raw_fallback_pct) {
            return 2;
        }
        if (struct_arms == 1) {
            return start_arm;
        }
        // 15% uniform exploration floor across structural arms (0=InPlaceLeaf, 1=StructuralTree).
        if (rng.uniform(100) < 15) {
            return static_cast<uint8_t>(start_arm + rng.uniform(struct_arms));
        }
        refresh_scores_if_needed();
        uint8_t best = start_arm;
        double best_score = cached_scores[start_arm];
        for (uint8_t a = static_cast<uint8_t>(start_arm + 1); a < 2; ++a) {
            if (cached_scores[a] > best_score) {
                best_score = cached_scores[a];
                best = a;
            }
        }
        if (allow_raw && raw_under_cap && cached_scores[2] > best_score && arm_gains[2] > 0) {
            best = 2;
        }
        return best;
    }
};

void recompute_chunk_checksum(uint8_t* data, size_t size, const internal::ChunkCsumSpan& cs,
                              std::vector<uint8_t>& scratch) {
    if (cs.csum_off + cs.csum_width > size) {
        return;
    }
    uint64_t val = 0;
    if (cs.scope == ChunkChecksumScope::ValueOnly) {
        val = compute_checksum(cs.kind, std::span<const uint8_t>(data + cs.val_off, cs.val_end - cs.val_off));
    } else if (cs.scope == ChunkChecksumScope::HeaderAndValue) {
        val = compute_checksum(cs.kind, std::span<const uint8_t>(data + cs.start_off, cs.val_end - cs.start_off));
    } else if (cs.layout == ChunkLayout::Ltv || cs.layout == ChunkLayout::Ltvc) {
        val = compute_checksum(cs.kind, std::span<const uint8_t>(data + cs.tag_off, cs.val_end - cs.tag_off));
    } else {
        scratch.resize(cs.tag_width + (cs.val_end - cs.val_off));
        std::memcpy(scratch.data(), data + cs.tag_off, cs.tag_width);
        std::memcpy(scratch.data() + cs.tag_width, data + cs.val_off, cs.val_end - cs.val_off);
        val = compute_checksum(cs.kind, scratch);
    }
    if (cs.endian == Endian::Big) {
        for (size_t i = 0; i < cs.csum_width; ++i) {
            data[cs.csum_off + cs.csum_width - 1 - i] = static_cast<uint8_t>((val >> (8U * i)) & 0xFFU);
        }
    } else {
        for (size_t i = 0; i < cs.csum_width; ++i) {
            data[cs.csum_off + i] = static_cast<uint8_t>((val >> (8U * i)) & 0xFFU);
        }
    }
}

void write_uint_raw(uint8_t* data, size_t off, uint64_t val, size_t width, Endian endian) noexcept {
    if (endian == Endian::Big) {
        for (size_t i = 0; i < width; ++i) {
            data[off + width - 1 - i] = static_cast<uint8_t>((val >> (8U * i)) & 0xFFU);
        }
    } else {
        for (size_t i = 0; i < width; ++i) {
            data[off + i] = static_cast<uint8_t>((val >> (8U * i)) & 0xFFU);
        }
    }
}

bool apply_inplace_entry(uint8_t* data, size_t size, const internal::SpanEntry& e, const MutatorConfig& cfg,
                         const std::vector<std::vector<uint8_t>>& merged_dict,
                         const std::vector<std::vector<uint64_t>>& global_enums, std::vector<uint8_t>& chunk_scratch,
                         Rng& rng) {
    if (!e.owner || e.local_idx >= e.owner->spec.fields.size() || e.off + e.len > size) {
        return false;
    }
    const auto& f = e.owner->spec.fields[e.local_idx];
    const auto& cf = e.owner->fields[e.local_idx];
    const bool is_chunk_val = (e.flags & internal::kSpanIsChunkVal) != 0;

    if (is_chunk_val || f.kind == FieldKind::Bytes) {
        if (e.len == 0) {
            return false;
        }
        const StringCharset cs = is_chunk_val ? StringCharset::Any : f.charset;
        const size_t mode = static_cast<size_t>(rng.uniform(4));
        if (mode == 0 && !merged_dict.empty()) {
            const auto& tok = merged_dict[static_cast<size_t>(rng.uniform(merged_dict.size()))];
            if (!tok.empty() && tok.size() <= e.len) {
                const size_t pos = static_cast<size_t>(rng.uniform(e.len - tok.size() + 1));
                bool ok = true;
                if (cs != StringCharset::Any) {
                    for (uint8_t b : tok) {
                        if (!byte_matches_charset(b, cs)) {
                            ok = false;
                            break;
                        }
                    }
                }
                if (ok) {
                    std::memcpy(data + e.off + pos, tok.data(), tok.size());
                } else {
                    const size_t idx = static_cast<size_t>(rng.uniform(e.len));
                    data[e.off + idx] = random_charset_byte(cs, rng);
                }
            } else {
                const size_t idx = static_cast<size_t>(rng.uniform(e.len));
                data[e.off + idx] = random_charset_byte(cs, rng);
            }
        } else if (mode == 1) {
            const size_t ops = static_cast<size_t>(1 + rng.uniform(std::min<size_t>(e.len, 4)));
            for (size_t k = 0; k < ops; ++k) {
                const size_t idx = static_cast<size_t>(rng.uniform(e.len));
                if (cs == StringCharset::Any) {
                    data[e.off + idx] ^= static_cast<uint8_t>(1U << rng.uniform(8));
                } else {
                    data[e.off + idx] = random_charset_byte(cs, rng);
                }
            }
        } else if (mode == 2) {
            const size_t idx = static_cast<size_t>(rng.uniform(e.len));
            if (cs == StringCharset::Any) {
                static constexpr uint8_t kInterestingBytes[] = {0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF};
                data[e.off + idx] = kInterestingBytes[rng.uniform(6)];
            } else {
                data[e.off + idx] = random_charset_byte(cs, rng);
            }
        } else {
            const size_t span = static_cast<size_t>(1 + rng.uniform(std::min<size_t>(e.len, 4)));
            const size_t start = static_cast<size_t>(rng.uniform(e.len - span + 1));
            for (size_t k = 0; k < span; ++k) {
                data[e.off + start + k] =
                    (cs == StringCharset::Any) ? static_cast<uint8_t>(rng.uniform(256)) : random_charset_byte(cs, rng);
            }
        }
        (void)chunk_scratch;
        return true;
    }

    if (f.kind == FieldKind::CString) {
        if (e.len == 0) {
            return false;
        }
        const size_t idx = static_cast<size_t>(rng.uniform(e.len));
        data[e.off + idx] = random_cstring_byte(f.charset, f.terminator, rng);
        return true;
    }

    if (f.kind == FieldKind::UInt) {
        const bool strict_enum =
            (cfg.bad_length_percent == 0 && cfg.bad_checksum_percent == 0 && cfg.raw_fallback_percent == 0);
        const uint64_t mask = width_mask(f.width);
        uint64_t cur = read_uint(std::span<const uint8_t>(data, size), e.off, f.width, f.endian);
        uint64_t next = cur;
        if (strict_enum && !f.enum_values.empty()) {
            next = f.enum_values[static_cast<size_t>(rng.uniform(f.enum_values.size()))];
        } else if (e.global_field_id < global_enums.size() && !global_enums[e.global_field_id].empty() &&
                   rng.uniform(10) < 4) {
            const auto& ov = global_enums[e.global_field_id];
            next = ov[static_cast<size_t>(rng.uniform(ov.size()))] & mask;
        } else if (!strict_enum && !cfg.overlay.boundary_values.empty() && rng.uniform(10) < 2) {
            next = cfg.overlay.boundary_values[static_cast<size_t>(rng.uniform(cfg.overlay.boundary_values.size()))] &
                   mask;
        } else if (!f.enum_values.empty() && rng.uniform(10) < 8) {
            next = f.enum_values[static_cast<size_t>(rng.uniform(f.enum_values.size()))];
        } else if (rng.uniform(3) == 0) {
            const int64_t delta = static_cast<int64_t>(rng.uniform(9)) - 4;
            next = std::clamp((cur + static_cast<uint64_t>(delta)) & mask, f.min_val, f.max_val);
        } else {
            next = random_uint_for_field(f, rng, strict_enum);
        }
        write_uint_raw(data, e.off, next, f.width, f.endian);
        return true;
    }

    if (f.kind == FieldKind::BitField) {
        if (cf.mutable_bit_parts.empty()) {
            return false;
        }
        const bool strict_enum =
            (cfg.bad_length_percent == 0 && cfg.bad_checksum_percent == 0 && cfg.raw_fallback_percent == 0);
        uint64_t raw = read_uint(std::span<const uint8_t>(data, size), e.off, f.width, f.endian);
        const size_t pidx = cf.mutable_bit_parts[static_cast<size_t>(rng.uniform(cf.mutable_bit_parts.size()))];
        size_t shift = f.width * 8;
        for (size_t p = 0; p <= pidx; ++p) {
            shift -= f.bit_parts[p].bits;
        }
        const uint64_t pmask = bit_mask(f.bit_parts[pidx].bits);
        const uint64_t nv = random_bit_part(f.bit_parts[pidx], rng, strict_enum) & pmask;
        raw = (raw & ~(pmask << shift)) | (nv << shift);
        write_uint_raw(data, e.off, raw, f.width, f.endian);
        return true;
    }
    return false;
}

// Lightweight FrameSpec v3 stateful session codec & mutator helpers.
void append_session_len(std::vector<uint8_t>& out, size_t len, SessionFraming fr) {
    if (fr == SessionFraming::U16Be) {
        const uint16_t v = static_cast<uint16_t>(std::min<size_t>(len, 0xFFFFU));
        out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
        out.push_back(static_cast<uint8_t>(v & 0xFFU));
    } else if (fr == SessionFraming::U32Be) {
        const uint32_t v = static_cast<uint32_t>(len);
        out.push_back(static_cast<uint8_t>((v >> 24U) & 0xFFU));
        out.push_back(static_cast<uint8_t>((v >> 16U) & 0xFFU));
        out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
        out.push_back(static_cast<uint8_t>(v & 0xFFU));
    } else if (fr == SessionFraming::U32Le) {
        const uint32_t v = static_cast<uint32_t>(len);
        out.push_back(static_cast<uint8_t>(v & 0xFFU));
        out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
        out.push_back(static_cast<uint8_t>((v >> 16U) & 0xFFU));
        out.push_back(static_cast<uint8_t>((v >> 24U) & 0xFFU));
    }
}

bool read_session_len(std::span<const uint8_t> in, size_t& pos, SessionFraming fr, size_t& out_len) noexcept {
    if (fr == SessionFraming::U16Be) {
        if (pos + 2 > in.size())
            return false;
        out_len = static_cast<size_t>(read_uint(in, pos, 2, Endian::Big));
        pos += 2;
        return pos + out_len <= in.size();
    }
    if (fr == SessionFraming::U32Be) {
        if (pos + 4 > in.size())
            return false;
        out_len = static_cast<size_t>(read_uint(in, pos, 4, Endian::Big));
        pos += 4;
        return pos + out_len <= in.size();
    }
    if (fr == SessionFraming::U32Le) {
        if (pos + 4 > in.size())
            return false;
        out_len = static_cast<size_t>(read_uint(in, pos, 4, Endian::Little));
        pos += 4;
        return pos + out_len <= in.size();
    }
    out_len = in.size() - pos;
    return true;
}

bool parse_session_messages(const CompiledSpec& plan, std::span<const uint8_t> input,
                            std::vector<std::pair<size_t, std::vector<FieldValue>>>& msgs) {
    msgs.clear();
    if (plan.session_frame_plans.empty()) {
        return false;
    }
    size_t pos = 0;
    while (pos < input.size()) {
        size_t flen = 0;
        if (!read_session_len(input, pos, plan.spec.session_framing, flen)) {
            return false;
        }
        bool matched = false;
        for (size_t fi = 0; fi < plan.session_frame_plans.size(); ++fi) {
            const auto& fp = *plan.session_frame_plans[fi];
            std::vector<FieldValue> vals;
            if (plan.spec.session_framing != SessionFraming::Raw) {
                if (internal::parse_values_compiled(fp, input.subspan(pos, flen), vals)) {
                    msgs.emplace_back(fi, std::move(vals));
                    pos += flen;
                    matched = true;
                    break;
                }
            } else {
                size_t used = 0;
                if (internal::parse_values_prefix_compiled(fp, input.subspan(pos), vals, used) && used > 0) {
                    msgs.emplace_back(fi, std::move(vals));
                    pos += used;
                    matched = true;
                    break;
                }
            }
        }
        if (!matched || msgs.size() > plan.spec.session_max_frames) {
            return false;
        }
    }
    return msgs.size() >= plan.spec.session_min_frames;
}

void propagate_session_bindings(const CompiledSpec& plan,
                                std::vector<std::pair<size_t, std::vector<FieldValue>>>& msgs) noexcept {
    if (plan.session_compiled_bindings.empty()) {
        return;
    }
    for (const auto& b : plan.session_compiled_bindings) {
        bool have_val = false;
        uint64_t bound_val = 0;
        for (auto& [fi, vals] : msgs) {
            if (fi == b.from_frame_idx && b.from_field_idx < vals.size()) {
                bound_val = vals[b.from_field_idx].uint_val;
                have_val = true;
            }
            if (have_val && fi == b.to_frame_idx && b.to_field_idx < vals.size()) {
                const auto& tf = plan.session_frame_plans[fi]->spec.fields[b.to_field_idx];
                if (tf.kind == FieldKind::UInt || tf.kind == FieldKind::VarInt) {
                    vals[b.to_field_idx].uint_val =
                        (tf.kind == FieldKind::UInt) ? (bound_val & width_mask(tf.width)) : bound_val;
                }
            }
        }
    }
}

void generate_session_messages(const CompiledSpec& plan, std::vector<std::pair<size_t, std::vector<FieldValue>>>& msgs,
                               Rng& rng, bool strict_valid) {
    msgs.clear();
    if (plan.session_frame_plans.empty()) {
        return;
    }
    if (!plan.session_initial_indices.empty()) {
        for (size_t fi : plan.session_initial_indices) {
            if (msgs.size() >= plan.spec.session_max_frames) {
                break;
            }
            std::vector<FieldValue> vals;
            generate_values_into(*plan.session_frame_plans[fi], vals, rng, strict_valid);
            msgs.emplace_back(fi, std::move(vals));
        }
    } else {
        const size_t cnt = static_cast<size_t>(
            rng.range(plan.spec.session_min_frames, std::min(plan.spec.session_max_frames, size_t{3})));
        for (size_t k = 0; k < cnt; ++k) {
            const size_t fi = static_cast<size_t>(rng.uniform(plan.session_frame_plans.size()));
            std::vector<FieldValue> vals;
            generate_values_into(*plan.session_frame_plans[fi], vals, rng, strict_valid);
            msgs.emplace_back(fi, std::move(vals));
        }
    }
    propagate_session_bindings(plan, msgs);
}

std::vector<uint8_t> serialize_session_messages(const CompiledSpec& plan,
                                                const std::vector<std::pair<size_t, std::vector<FieldValue>>>& msgs,
                                                SerializeWorkspace& ws) {
    std::vector<uint8_t> out;
    SerializeResult sub;
    for (const auto& [fi, vals] : msgs) {
        if (fi >= plan.session_frame_plans.size()) {
            continue;
        }
        internal::serialize_values_compiled(*plan.session_frame_plans[fi], vals, true, sub, ws);
        append_session_len(out, sub.bytes.size(), plan.spec.session_framing);
        out.insert(out.end(), sub.bytes.begin(), sub.bytes.end());
    }
    return out;
}

} // namespace

struct StructureMutator::Impl {
    std::shared_ptr<const CompiledSpec> plan;
    MutatorConfig cfg;
    std::vector<std::vector<uint8_t>> merged_dict;
    std::vector<std::vector<uint64_t>> global_enums;
    std::vector<double> field_boosts;
    mutable OhcraState ohcra;
    mutable std::atomic_flag ws_busy = ATOMIC_FLAG_INIT;
    mutable MutatorWorkspace ws;

    Impl(std::shared_ptr<const CompiledSpec> p, MutatorConfig c)
        : plan(std::move(p)), cfg(std::move(c)), merged_dict(cfg.dict_tokens),
          global_enums(plan->global_field_names.size()), field_boosts(plan->global_field_names.size(), 1.0),
          ohcra(plan->global_field_names.size()) {
        for (const auto& tok : cfg.overlay.extra_dict_tokens) {
            if (!tok.empty()) {
                merged_dict.push_back(tok);
            }
        }
        for (size_t gid = 0; gid < plan->global_field_names.size(); ++gid) {
            const std::string& full = plan->global_field_names[gid];
            const size_t dot = full.rfind('.');
            const std::string leaf = (dot == std::string::npos) ? full : full.substr(dot + 1);
            if (auto it = cfg.overlay.field_weight_boost.find(full); it != cfg.overlay.field_weight_boost.end()) {
                field_boosts[gid] = std::max(0.25, std::min(10.0, it->second));
            } else if (auto it2 = cfg.overlay.field_weight_boost.find(leaf);
                       it2 != cfg.overlay.field_weight_boost.end()) {
                field_boosts[gid] = std::max(0.25, std::min(10.0, it2->second));
            }
            if (auto it = cfg.overlay.injected_enums.find(full); it != cfg.overlay.injected_enums.end()) {
                global_enums[gid] = it->second;
            } else if (auto it2 = cfg.overlay.injected_enums.find(leaf); it2 != cfg.overlay.injected_enums.end()) {
                global_enums[gid] = it2->second;
            }
        }
    }
};

namespace {

// Zero-contention per-instance workspace lease: uses the instance's reusable workspace when uncontended,
// and transparently falls back to a local stack workspace if another thread invokes the same instance concurrently.
class WorkspaceLease {
  public:
    WorkspaceLease(std::atomic_flag& busy_flag, MutatorWorkspace& shared_ws, bool allow_shared)
        : flag_(busy_flag), shared_(shared_ws) {
        if (allow_shared && !flag_.test_and_set(std::memory_order_acquire)) {
            owns_shared_ = true;
            ws_ = &shared_;
        } else {
            local_ = std::make_unique<MutatorWorkspace>();
            ws_ = local_.get();
        }
    }

    ~WorkspaceLease() {
        if (owns_shared_) {
            flag_.clear(std::memory_order_release);
        }
    }

    WorkspaceLease(const WorkspaceLease&) = delete;
    WorkspaceLease& operator=(const WorkspaceLease&) = delete;

    MutatorWorkspace& get() noexcept { return *ws_; }
    bool is_shared() const noexcept { return owns_shared_; }

  private:
    std::atomic_flag& flag_;
    MutatorWorkspace& shared_;
    std::unique_ptr<MutatorWorkspace> local_;
    MutatorWorkspace* ws_ = nullptr;
    bool owns_shared_ = false;
};

} // namespace

std::vector<std::vector<uint8_t>> load_dict_file(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs) {
        throw std::runtime_error("cannot open dictionary file: " + path);
    }
    auto hex_nib = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    };
    std::vector<std::vector<uint8_t>> tokens;
    std::string line;
    size_t lineno = 0;
    while (std::getline(ifs, line)) {
        ++lineno;
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        size_t s = 0;
        while (s < line.size() && (line[s] == ' ' || line[s] == '\t')) {
            ++s;
        }
        if (s >= line.size() || line[s] == '#') {
            continue;
        }
        const size_t q1 = line.find('"', s);
        if (q1 == std::string::npos) {
            throw std::runtime_error("malformed dict entry at line " + std::to_string(lineno) + ": " + path);
        }
        std::vector<uint8_t> tok;
        size_t p = q1 + 1;
        bool closed = false;
        while (p < line.size()) {
            const char c = line[p++];
            if (c == '"') {
                closed = true;
                break;
            }
            if (c == '\\') {
                if (p >= line.size()) {
                    throw std::runtime_error("dangling escape in dict line " + std::to_string(lineno));
                }
                const char e = line[p++];
                if (e == 'x' && p + 1 < line.size()) {
                    const int hi = hex_nib(line[p]);
                    const int lo = hex_nib(line[p + 1]);
                    if (hi < 0 || lo < 0) {
                        throw std::runtime_error("invalid \\x escape in dict line " + std::to_string(lineno));
                    }
                    tok.push_back(static_cast<uint8_t>((hi << 4) | lo));
                    p += 2;
                } else if (e == 'n') {
                    tok.push_back('\n');
                } else if (e == 'r') {
                    tok.push_back('\r');
                } else if (e == 't') {
                    tok.push_back('\t');
                } else if (e == '\\' || e == '"') {
                    tok.push_back(static_cast<uint8_t>(e));
                } else {
                    tok.push_back(static_cast<uint8_t>(e));
                }
            } else {
                tok.push_back(static_cast<uint8_t>(c));
            }
        }
        if (!closed) {
            throw std::runtime_error("unterminated quote in dict line " + std::to_string(lineno));
        }
        if (!tok.empty()) {
            tokens.push_back(std::move(tok));
        }
    }
    return tokens;
}

MutatorOverlay load_overlay_file(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs) {
        throw std::runtime_error("cannot open overlay file: " + path);
    }
    std::string raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    const Json j = Json::parse(raw);
    if (!j.is_object()) {
        throw std::runtime_error("overlay JSON root must be an object: " + path);
    }
    MutatorOverlay ov;
    if (const auto* w = j.find("wave"); w && w->is_int()) {
        ov.wave = static_cast<int>(w->as_int());
    }
    if (const auto* d = j.find("extra_dict_tokens"); d && d->is_array()) {
        for (const auto& item : d->as_array()) {
            if (item.is_string()) {
                const auto& s = item.as_string();
                if (!s.empty()) {
                    ov.extra_dict_tokens.emplace_back(s.begin(), s.end());
                }
            }
        }
    }
    if (const auto* dh = j.find("extra_dict_tokens_hex"); dh && dh->is_array()) {
        auto hex_nib = [](char c) noexcept -> int {
            if (c >= '0' && c <= '9') {
                return c - '0';
            }
            if (c >= 'a' && c <= 'f') {
                return 10 + (c - 'a');
            }
            if (c >= 'A' && c <= 'F') {
                return 10 + (c - 'A');
            }
            return -1;
        };
        for (const auto& item : dh->as_array()) {
            if (item.is_string()) {
                const auto& hs = item.as_string();
                if (hs.empty() || (hs.size() % 2) != 0) {
                    continue;
                }
                std::vector<uint8_t> bytes;
                bytes.reserve(hs.size() / 2);
                bool ok = true;
                for (size_t p = 0; p < hs.size(); p += 2) {
                    const int hi = hex_nib(hs[p]);
                    const int lo = hex_nib(hs[p + 1]);
                    if (hi < 0 || lo < 0) {
                        ok = false;
                        break;
                    }
                    bytes.push_back(static_cast<uint8_t>((hi << 4) | lo));
                }
                if (ok && !bytes.empty()) {
                    ov.extra_dict_tokens.push_back(std::move(bytes));
                }
            }
        }
    }
    if (const auto* wb = j.find("field_weight_boost"); wb && wb->is_object()) {
        for (const auto& [k, v] : wb->as_object()) {
            if (v.is_number()) {
                ov.field_weight_boost[k] = v.as_double();
            }
        }
    }
    if (const auto* ie = j.find("injected_enums"); ie && ie->is_object()) {
        for (const auto& [k, v] : ie->as_object()) {
            if (v.is_array()) {
                std::vector<uint64_t> vals;
                for (const auto& e : v.as_array()) {
                    if (e.is_uint() || e.is_int()) {
                        vals.push_back(e.as_uint());
                    }
                }
                if (!vals.empty()) {
                    ov.injected_enums[k] = std::move(vals);
                }
            }
        }
    }
    if (const auto* bv = j.find("boundary_values"); bv && bv->is_array()) {
        for (const auto& e : bv->as_array()) {
            if (e.is_uint() || e.is_int()) {
                ov.boundary_values.push_back(e.as_uint());
            }
        }
    }
    return ov;
}

MutatorConfig mutator_config_from_env_impl(bool strict_dict) {
    MutatorConfig cfg;
    auto read_pct = [](const char* name, uint32_t def) noexcept -> uint32_t {
        const char* val = std::getenv(name);
        if (!val || !*val) {
            return def;
        }
        uint32_t parsed = 0;
        const std::string_view sv(val);
        auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), parsed);
        if (ec != std::errc{} || ptr != sv.data() + sv.size()) {
            return def;
        }
        return std::min<uint32_t>(parsed, 100U);
    };
    cfg.bad_length_percent = read_pct("MUTFORGE_BAD_LENGTH_PCT", cfg.bad_length_percent);
    cfg.bad_checksum_percent = read_pct("MUTFORGE_BAD_CHECKSUM_PCT", cfg.bad_checksum_percent);
    cfg.raw_fallback_percent = read_pct("MUTFORGE_RAW_FALLBACK_PCT", cfg.raw_fallback_percent);
    if (const char* sched = std::getenv("MUTFORGE_SCHEDULER"); sched && *sched) {
        const std::string_view sv(sched);
        if (sv == "adaptive") {
            cfg.adaptive_scheduler = true;
        } else if (sv == "fixed") {
            cfg.adaptive_scheduler = false;
        }
    }
    if (const char* ip = std::getenv("MUTFORGE_INPLACE"); ip && *ip) {
        const std::string_view sv(ip);
        if (sv == "0" || sv == "false" || sv == "off") {
            cfg.in_place_fast_path = false;
        } else if (sv == "1" || sv == "true" || sv == "on") {
            cfg.in_place_fast_path = true;
        }
    }
    if (const char* sout = std::getenv("MUTFORGE_STATS_OUT"); sout && *sout) {
        cfg.stats_out_path = sout;
    }
    if (const char* dict_path = std::getenv("MUTFORGE_DICT"); dict_path && *dict_path) {
        if (strict_dict) {
            cfg.dict_tokens = load_dict_file(dict_path);
        } else {
            try {
                cfg.dict_tokens = load_dict_file(dict_path);
            } catch (...) {
                // Keep default empty dict for legacy non-strict callers.
            }
        }
    }
    if (const char* ov_path = std::getenv("MUTFORGE_OVERLAY"); ov_path && *ov_path) {
        if (strict_dict) {
            cfg.overlay = load_overlay_file(ov_path);
        } else {
            try {
                cfg.overlay = load_overlay_file(ov_path);
            } catch (...) {
            }
        }
    }
    return cfg;
}

Json MutatorStatsSnapshot::to_json() const {
    Json root = Json::object();
    root["total_calls"] = total_calls;
    root["inplace_calls"] = inplace_calls;
    root["structural_calls"] = structural_calls;
    root["raw_calls"] = raw_calls;
    root["inplace_hits"] = inplace_hits;
    root["corpus_gains_attributed"] = corpus_gains_attributed;
    Json ag = Json::object();
    ag["inplace_leaf"] = arm_gains[0];
    ag["structural_tree"] = arm_gains[1];
    ag["raw_havoc"] = arm_gains[2];
    root["arm_gains"] = std::move(ag);
    Json tf = Json::array();
    for (const auto& [name, count] : top_fields) {
        Json o = Json::object();
        o["field"] = name;
        o["gains"] = count;
        tf.as_array().push_back(std::move(o));
    }
    root["top_fields"] = std::move(tf);
    return root;
}

namespace {
struct EmbeddedSpecStorage {
    std::mutex mu;
    std::string json;
};
EmbeddedSpecStorage& embedded_spec_storage() {
    static EmbeddedSpecStorage s;
    return s;
}
} // namespace

namespace internal {
std::string get_embedded_spec_json() {
    auto& s = embedded_spec_storage();
    std::lock_guard<std::mutex> lk(s.mu);
    return s.json;
}
} // namespace internal

void register_embedded_spec(std::string_view spec_json) {
    auto& s = embedded_spec_storage();
    std::lock_guard<std::mutex> lk(s.mu);
    s.json.assign(spec_json.data(), spec_json.size());
}

MutatorConfig mutator_config_from_env() noexcept {
    try {
        return mutator_config_from_env_impl(false);
    } catch (...) {
        return MutatorConfig{};
    }
}

MutatorConfig mutator_config_from_env_strict() { return mutator_config_from_env_impl(true); }

StructureMutator::StructureMutator(FrameSpec spec, MutatorConfig cfg)
    : impl_(std::make_unique<Impl>(CompiledSpec::compile(std::move(spec)), cfg)) {}

StructureMutator::~StructureMutator() = default;

StructureMutator::StructureMutator(const StructureMutator& other)
    : impl_(other.impl_ ? std::make_unique<Impl>(other.impl_->plan, other.impl_->cfg) : nullptr) {}

StructureMutator& StructureMutator::operator=(const StructureMutator& other) {
    if (this != &other) {
        impl_ = other.impl_ ? std::make_unique<Impl>(other.impl_->plan, other.impl_->cfg) : nullptr;
    }
    return *this;
}

StructureMutator::StructureMutator(StructureMutator&& other) noexcept = default;
StructureMutator& StructureMutator::operator=(StructureMutator&& other) noexcept = default;

const FrameSpec& StructureMutator::spec() const noexcept {
    static const FrameSpec kEmpty{};
    return impl_ ? impl_->plan->spec : kEmpty;
}

FrameInstance StructureMutator::generate(uint64_t seed) const {
    if (!impl_) {
        return {};
    }
    Rng rng(seed);
    FrameInstance inst;
    if (impl_->plan->spec.mode == FrameMode::Session) {
        generate_session_messages(*impl_->plan, inst.session_messages, rng, true);
    } else {
        generate_values_into(*impl_->plan, inst.values, rng, true);
    }
    return inst;
}

std::vector<uint8_t> StructureMutator::generate_bytes(uint64_t seed, size_t max_size) const {
    if (!impl_) {
        return {};
    }
    const auto& plan = *impl_->plan;
    Rng rng(seed);
    SerializeWorkspace ws;
    if (plan.spec.mode == FrameMode::Session) {
        std::vector<std::pair<size_t, std::vector<FieldValue>>> msgs;
        generate_session_messages(plan, msgs, rng, true);
        auto bytes = serialize_session_messages(plan, msgs, ws);
        if (bytes.size() > max_size) {
            for (auto& [fi, vals] : msgs) {
                trim_variable_values(*plan.session_frame_plans[fi], vals);
            }
            bytes = serialize_session_messages(plan, msgs, ws);
        }
        if (bytes.size() > max_size) {
            bytes.resize(max_size);
        }
        return bytes;
    }
    std::vector<FieldValue> vals;
    generate_values_into(plan, vals, rng, true);
    SerializeResult res;
    internal::serialize_values_compiled(plan, vals, true, res, ws);
    if (res.bytes.size() > max_size) {
        trim_variable_values(plan, vals);
        internal::serialize_values_compiled(plan, vals, true, res, ws);
    }
    if (res.bytes.size() > max_size) {
        res.bytes.resize(max_size);
    }
    return res.bytes;
}

bool StructureMutator::repair(std::span<const uint8_t> input, std::vector<uint8_t>& out) const {
    if (!impl_) {
        return false;
    }
    const auto& plan = *impl_->plan;
    const bool allow_shared = input.size() <= plan.spec.max_frame_size;
    WorkspaceLease lease(impl_->ws_busy, impl_->ws, allow_shared);
    MutatorWorkspace& ws = lease.get();
    if (plan.spec.mode == FrameMode::Session) {
        std::vector<std::pair<size_t, std::vector<FieldValue>>> msgs;
        if (!parse_session_messages(plan, input, msgs)) {
            return false;
        }
        propagate_session_bindings(plan, msgs);
        out = serialize_session_messages(plan, msgs, ws.ser_ws);
        return true;
    }
    if (!internal::parse_values_compiled(plan, input, ws.inst)) {
        return false;
    }
    internal::serialize_values_compiled(plan, ws.inst, true, ws.serialized, ws.ser_ws);
    out = ws.serialized.bytes;
    if (lease.is_shared() && ((++ws.calls_since_bound & 255U) == 0U)) {
        ws.shrink_if_oversized(plan.spec);
    }
    return true;
}

bool StructureMutator::mutate_in_place(uint8_t* data, size_t size, uint32_t seed) const {
    if (!impl_ || !data || size == 0) {
        return false;
    }
    const auto& plan = *impl_->plan;
    const auto& spec = plan.spec;
    WorkspaceLease lease(impl_->ws_busy, impl_->ws, size <= spec.max_frame_size);
    MutatorWorkspace& ws = lease.get();
    if (!internal::scan_span_tape_compiled(plan, std::span<const uint8_t>(data, size), ws.tape)) {
        return false;
    }
    if (ws.tape.safe_indices.empty()) {
        return false;
    }
    Rng rng(static_cast<uint64_t>(seed) ^ (static_cast<uint64_t>(size) << 32U));
    const size_t num_ops = static_cast<size_t>(1 + rng.uniform(3));
    uint64_t dirty_csums = 0;
    bool mutated_any = false;

    for (size_t op = 0; op < num_ops; ++op) {
        const size_t pick = static_cast<size_t>(rng.uniform(ws.tape.safe_indices.size()));
        const auto& e = ws.tape.entries[ws.tape.safe_indices[pick]];
        if (apply_inplace_entry(data, size, e, impl_->cfg, impl_->merged_dict, impl_->global_enums,
                                ws.tape.chunk_csum_scratch, rng)) {
            mutated_any = true;
            if ((e.flags & internal::kSpanHasChunkCsum) != 0 && e.chunk_csum_idx < ws.tape.chunk_csums.size()) {
                recompute_chunk_checksum(data, size, ws.tape.chunk_csums[e.chunk_csum_idx], ws.tape.chunk_csum_scratch);
            }
            if (e.top_field_idx < plan.fields.size()) {
                dirty_csums |= plan.fields[e.top_field_idx].checksum_cover_mask;
            }
        }
    }
    if (!mutated_any) {
        return false;
    }
    if (dirty_csums != 0) {
        for (size_t k = 0; k < plan.pass3_checksum_fields.size() && k < 64; ++k) {
            if ((dirty_csums & (uint64_t{1} << k)) == 0) {
                continue;
            }
            const size_t cidx = plan.pass3_checksum_fields[k];
            const auto& cf = plan.fields[cidx];
            const auto& f = spec.fields[cidx];
            if (cf.checksum_start_idx < 0 || cf.checksum_end_idx < 0) {
                continue;
            }
            const size_t si = static_cast<size_t>(cf.checksum_start_idx);
            const size_t ei = static_cast<size_t>(cf.checksum_end_idx);
            if (si <= ei && ei < ws.tape.top_spans.size()) {
                if (si <= cidx && cidx <= ei) {
                    write_uint_raw(data, ws.tape.top_spans[cidx].first, 0, f.width, f.endian);
                }
                const size_t begin = ws.tape.top_spans[si].first;
                const size_t end = ws.tape.top_spans[ei].first + ws.tape.top_spans[ei].second;
                if (begin <= end && end <= size) {
                    const uint64_t csum =
                        compute_checksum(f.checksum_kind, std::span<const uint8_t>(data + begin, end - begin));
                    write_uint_raw(data, ws.tape.top_spans[cidx].first, csum, f.width, f.endian);
                }
            }
        }
    }
    if (lease.is_shared() && ((++ws.calls_since_bound & 255U) == 0U)) {
        ws.shrink_if_oversized(spec);
    }
    return true;
}

void StructureMutator::record_external_corpus_gain() const noexcept {
    if (!impl_) {
        return;
    }
    auto& st = impl_->ohcra;
    spin_lock(st.lock);
    const uint16_t fld = st.last_field;
    st.credit(static_cast<uint8_t>(1U << st.last_arm), &fld, 1);
    spin_unlock(st.lock);
}

MutatorStatsSnapshot StructureMutator::stats_snapshot() const {
    if (!impl_) {
        return {};
    }
    auto& st = impl_->ohcra;
    MutatorStatsSnapshot snap;
    spin_lock(st.lock);
    snap.total_calls = st.total_calls;
    snap.inplace_calls = st.inplace_calls;
    snap.structural_calls = st.structural_calls;
    snap.raw_calls = st.raw_calls;
    snap.inplace_hits = st.inplace_hits;
    snap.corpus_gains_attributed = st.corpus_gains_attributed;
    snap.arm_gains = st.arm_gains;
    std::vector<std::pair<std::string, uint64_t>> ranked;
    for (size_t i = 0; i < st.field_gains_size && i < impl_->plan->global_field_names.size(); ++i) {
        const uint64_t g = st.get_field_gain(i);
        if (g > 0) {
            ranked.emplace_back(impl_->plan->global_field_names[i], g);
        }
    }
    spin_unlock(st.lock);
    std::sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    if (ranked.size() > 10) {
        ranked.resize(10);
    }
    snap.top_fields = std::move(ranked);
    return snap;
}

size_t StructureMutator::mutate(uint8_t* data, size_t size, size_t max_size, uint32_t seed,
                                RawMutateFn raw_mutator) const {
    if (!impl_ || !data || max_size == 0) {
        return 0;
    }

    const auto& plan = *impl_->plan;
    const auto& spec = plan.spec;
    const auto& cfg = impl_->cfg;

    Rng rng(static_cast<uint64_t>(seed) ^ (static_cast<uint64_t>(size) << 32U));

    // FrameSpec v3 stateful session sequence mutation.
    if (spec.mode == FrameMode::Session) {
        WorkspaceLease lease(impl_->ws_busy, impl_->ws, size <= spec.max_frame_size);
        MutatorWorkspace& ws = lease.get();
        std::vector<std::pair<size_t, std::vector<FieldValue>>> msgs;
        if (size == 0 || !parse_session_messages(plan, std::span<const uint8_t>(data, size), msgs)) {
            generate_session_messages(plan, msgs, rng, false);
        }
        const size_t ops = static_cast<size_t>(1 + rng.uniform(2));
        for (size_t op = 0; op < ops && !plan.session_frame_plans.empty(); ++op) {
            const uint64_t action = rng.uniform(6);
            if (action == 0 && msgs.size() < spec.session_max_frames) {
                const size_t fi = static_cast<size_t>(rng.uniform(plan.session_frame_plans.size()));
                std::vector<FieldValue> fresh;
                generate_values_into(*plan.session_frame_plans[fi], fresh, rng, false);
                const size_t pos = static_cast<size_t>(rng.uniform(msgs.size() + 1));
                msgs.insert(msgs.begin() + static_cast<ptrdiff_t>(pos), {fi, std::move(fresh)});
            } else if (action == 1 && msgs.size() > spec.session_min_frames) {
                const size_t pos = static_cast<size_t>(rng.uniform(msgs.size()));
                msgs.erase(msgs.begin() + static_cast<ptrdiff_t>(pos));
            } else if (action == 2 && !msgs.empty() && msgs.size() < spec.session_max_frames) {
                const size_t pos = static_cast<size_t>(rng.uniform(msgs.size()));
                auto dup = msgs[pos];
                msgs.push_back(std::move(dup));
            } else if (action == 3 && msgs.size() >= 2) {
                const size_t a = static_cast<size_t>(rng.uniform(msgs.size()));
                const size_t b = static_cast<size_t>(rng.uniform(msgs.size()));
                std::swap(msgs[a], msgs[b]);
            } else if (!msgs.empty()) {
                const size_t pos = static_cast<size_t>(rng.uniform(msgs.size()));
                auto& [fi, vals] = msgs[pos];
                mutate_sub_values(*plan.session_frame_plans[fi], vals, rng, raw_mutator, ws.raw_scratch,
                                  impl_->merged_dict);
            }
        }
        propagate_session_bindings(plan, msgs);
        auto out_bytes = serialize_session_messages(plan, msgs, ws.ser_ws);
        if (out_bytes.size() > max_size) {
            for (auto& [fi, vals] : msgs) {
                trim_variable_values(*plan.session_frame_plans[fi], vals);
            }
            out_bytes = serialize_session_messages(plan, msgs, ws.ser_ws);
        }
        const size_t out_len = std::min(out_bytes.size(), max_size);
        if (out_len > 0) {
            std::memcpy(data, out_bytes.data(), out_len);
        }
        return out_len;
    }

    // Adaptive OH-CRA + 3-arm D-UCB path (default in fuzzer_rt & libmutforge_afl.so).
    uint8_t chosen_arm = 1; // 0=InPlaceLeaf, 1=StructuralTree, 2=RawHavoc
    bool use_ohcra = cfg.adaptive_scheduler;
    const bool inplace_eligible = cfg.in_place_fast_path && plan.has_inplace_safe && size > 0;
    const bool raw_eligible = (raw_mutator != nullptr && size > 0 && cfg.raw_fallback_percent > 0);
    uint64_t h_in = 0;
    if (use_ohcra) {
        h_in = (!cfg.external_credit_only && size > 0) ? fast_hash64(data, size) : 0;
        auto& st = impl_->ohcra;
        spin_lock(st.lock);
        st.observe_input(h_in, cfg.external_credit_only);
        chosen_arm = st.select_arm(inplace_eligible, raw_eligible, cfg.raw_fallback_percent, rng);
        spin_unlock(st.lock);
    } else {
        if (raw_eligible && cfg.raw_fallback_percent > 0 && rng.uniform(100) < cfg.raw_fallback_percent) {
            chosen_arm = 2;
        } else if (inplace_eligible && rng.uniform(100) < 65) {
            chosen_arm = 0;
        } else {
            chosen_arm = 1;
        }
    }

    if (chosen_arm == 2 && raw_eligible) {
        const size_t out_len = raw_mutator(data, size, max_size);
        if (use_ohcra) {
            const uint64_t h_out = (!cfg.external_credit_only) ? fast_hash64(data, out_len) : 0;
            auto& st = impl_->ohcra;
            spin_lock(st.lock);
            st.observe_output(2, 0xFFFFU, h_out, false);
            spin_unlock(st.lock);
        }
        return out_len;
    }

    WorkspaceLease lease(impl_->ws_busy, impl_->ws, true);
    MutatorWorkspace& ws = lease.get();

    auto field_weight = [&](uint16_t gid) noexcept -> double {
        const double boost = (gid < impl_->field_boosts.size()) ? impl_->field_boosts[gid] : 1.0;
        if (use_ohcra) {
            const uint64_t g = impl_->ohcra.get_field_gain(gid);
            if (g == 0) {
                return boost;
            }
            return boost * gain_factor(g);
        }
        return boost;
    };

    // Fast Path: Zero-allocation SpanTape in-place leaf mutation (skips full FieldValue tree + 3-pass serialize).
    if (chosen_arm == 0 && inplace_eligible) {
        if (internal::scan_span_tape_compiled(plan, std::span<const uint8_t>(data, size), ws.tape) &&
            !ws.tape.safe_indices.empty()) {
            const size_t num_ops = static_cast<size_t>(1 + rng.uniform(3));
            uint64_t dirty_csums = 0;
            uint16_t picked_gid = 0;
            bool ok = false;
            for (size_t op = 0; op < num_ops; ++op) {
                const size_t n_safe = ws.tape.safe_indices.size();
                size_t pick = static_cast<size_t>(rng.uniform(n_safe));
                if (n_safe > 1 && rng.uniform(100) >= 20) {
                    const size_t pick2 = static_cast<size_t>(rng.uniform(n_safe));
                    const auto& c1 = ws.tape.entries[ws.tape.safe_indices[pick]];
                    const auto& c2 = ws.tape.entries[ws.tape.safe_indices[pick2]];
                    if (field_weight(c2.global_field_id) > field_weight(c1.global_field_id)) {
                        pick = pick2;
                    }
                }
                const auto& e = ws.tape.entries[ws.tape.safe_indices[pick]];
                if (apply_inplace_entry(data, size, e, cfg, impl_->merged_dict, impl_->global_enums,
                                        ws.tape.chunk_csum_scratch, rng)) {
                    ok = true;
                    picked_gid = e.global_field_id;
                    if ((e.flags & internal::kSpanHasChunkCsum) != 0 && e.chunk_csum_idx < ws.tape.chunk_csums.size()) {
                        recompute_chunk_checksum(data, size, ws.tape.chunk_csums[e.chunk_csum_idx],
                                                 ws.tape.chunk_csum_scratch);
                    }
                    if (e.top_field_idx < plan.fields.size()) {
                        dirty_csums |= plan.fields[e.top_field_idx].checksum_cover_mask;
                    }
                }
            }
            if (ok) {
                if (dirty_csums != 0) {
                    for (size_t k = 0; k < plan.pass3_checksum_fields.size() && k < 64; ++k) {
                        if ((dirty_csums & (uint64_t{1} << k)) == 0) {
                            continue;
                        }
                        const size_t cidx = plan.pass3_checksum_fields[k];
                        const auto& cf = plan.fields[cidx];
                        const auto& f = spec.fields[cidx];
                        if (cf.checksum_start_idx < 0 || cf.checksum_end_idx < 0) {
                            continue;
                        }
                        const size_t si = static_cast<size_t>(cf.checksum_start_idx);
                        const size_t ei = static_cast<size_t>(cf.checksum_end_idx);
                        if (si <= ei && ei < ws.tape.top_spans.size()) {
                            if (si <= cidx && cidx <= ei) {
                                write_uint_raw(data, ws.tape.top_spans[cidx].first, 0, f.width, f.endian);
                            }
                            const size_t begin = ws.tape.top_spans[si].first;
                            const size_t end = ws.tape.top_spans[ei].first + ws.tape.top_spans[ei].second;
                            if (begin <= end && end <= size) {
                                const uint64_t csum = compute_checksum(
                                    f.checksum_kind, std::span<const uint8_t>(data + begin, end - begin));
                                write_uint_raw(data, ws.tape.top_spans[cidx].first, csum, f.width, f.endian);
                            }
                        }
                    }
                }
                if (use_ohcra) {
                    const uint64_t h_out = (!cfg.external_credit_only) ? fast_hash64(data, size) : 0;
                    auto& st = impl_->ohcra;
                    spin_lock(st.lock);
                    st.observe_output(0, picked_gid, h_out, true);
                    spin_unlock(st.lock);
                }
                if (lease.is_shared() && ((++ws.calls_since_bound & 255U) == 0U)) {
                    ws.shrink_if_oversized(spec);
                }
                return size;
            }
        }
        // Record failed Arm 0 pull so D-UCB never locks permanently onto a failing fast path.
        if (use_ohcra) {
            auto& st = impl_->ohcra;
            spin_lock(st.lock);
            st.record_failed_inplace();
            spin_unlock(st.lock);
        }
    }

    if (size == 0 || !internal::parse_values_compiled(plan, std::span<const uint8_t>(data, size), ws.inst)) {
        // Keep valuable unparseable corpus entries 85% of the time when raw_mutator is enabled.
        if (raw_eligible && rng.uniform(20) < 17) {
            const size_t out_len = raw_mutator(data, size, max_size);
            if (use_ohcra) {
                const uint64_t h_out = (!cfg.external_credit_only) ? fast_hash64(data, out_len) : 0;
                auto& st = impl_->ohcra;
                spin_lock(st.lock);
                st.observe_output(2, 0xFFFFU, h_out, false);
                spin_unlock(st.lock);
            }
            return out_len;
        }
        generate_values_into(plan, ws.inst, rng, false);
    }

    // Apply 1..3 semantic mutations (with overlay enum/boundary/boost wiring).
    const OverlayView ov_view{
        &impl_->global_enums,
        &cfg.overlay.boundary_values,
        (cfg.bad_length_percent == 0 && cfg.bad_checksum_percent == 0 && cfg.raw_fallback_percent == 0),
    };
    const size_t num_ops = static_cast<size_t>(1 + rng.uniform(3));
    bool discriminator_changed = false;
    uint16_t picked_gid = 0;
    for (size_t op = 0; op < num_ops && !plan.mutable_fields.empty(); ++op) {
        const size_t nm = plan.mutable_fields.size();
        size_t fidx = plan.mutable_fields[static_cast<size_t>(rng.uniform(nm))];
        if (nm > 1 && rng.uniform(100) >= 20) {
            const size_t fidx2 = plan.mutable_fields[static_cast<size_t>(rng.uniform(nm))];
            if (field_weight(plan.fields[fidx2].global_field_id) > field_weight(plan.fields[fidx].global_field_id)) {
                fidx = fidx2;
            }
        }
        picked_gid = plan.fields[fidx].global_field_id;
        if (mutate_single_field(plan, ws.inst, fidx, rng, raw_mutator, ws.raw_scratch, impl_->merged_dict, ov_view)) {
            discriminator_changed = true;
        }
    }
    if (discriminator_changed) {
        sync_switch_values(plan, ws.inst, rng);
    }

    internal::serialize_values_compiled(plan, ws.inst, true, ws.serialized, ws.ser_ws);

    // If serialized frame exceeds max_size, trim variable fields and re-repair BEFORE injecting bad length/checksum.
    if (ws.serialized.bytes.size() > max_size) {
        trim_variable_values(plan, ws.inst);
        internal::serialize_values_compiled(plan, ws.inst, true, ws.serialized, ws.ser_ws);
    }

    // Rarely inject malformed length/count or checksum so parser reject paths also get tested.
    if (cfg.bad_length_percent > 0 && rng.uniform(100) < cfg.bad_length_percent) {
        for (size_t i = 0; i < spec.fields.size(); ++i) {
            const auto& f = spec.fields[i];
            if (f.kind == FieldKind::LengthOf && f.varint_encoding == VarIntEncoding::Fixed) {
                const auto [off, w] = ws.serialized.field_spans[i];
                if (off + w <= ws.serialized.bytes.size()) {
                    const uint64_t cur = read_uint(ws.serialized.bytes, off, w, f.endian);
                    write_uint(ws.serialized.bytes, off, (cur ^ (1ULL << rng.uniform(w * 8))) & width_mask(w), w,
                               f.endian);
                }
                break;
            }
            if (f.kind == FieldKind::LengthOf && f.varint_encoding != VarIntEncoding::Fixed) {
                const auto [off, w] = ws.serialized.field_spans[i];
                if (w > 0 && off < ws.serialized.bytes.size()) {
                    ws.serialized.bytes[off] ^= 0x01U;
                }
                break;
            }
            if (f.kind == FieldKind::CountOf) {
                const auto [off, w] = ws.serialized.field_spans[i];
                if (off + w <= ws.serialized.bytes.size()) {
                    const uint64_t cur = read_uint(ws.serialized.bytes, off, w, f.endian);
                    write_uint(ws.serialized.bytes, off, (cur + 1ULL) & width_mask(w), w, f.endian);
                }
                break;
            }
        }
    }
    if (cfg.bad_checksum_percent > 0 && rng.uniform(100) < cfg.bad_checksum_percent) {
        for (size_t i = 0; i < spec.fields.size(); ++i) {
            if (spec.fields[i].kind == FieldKind::Checksum) {
                const auto [off, w] = ws.serialized.field_spans[i];
                if (off < ws.serialized.bytes.size()) {
                    ws.serialized.bytes[off] ^= 0x01U;
                }
                break;
            }
        }
    }

    const size_t out_len = std::min(ws.serialized.bytes.size(), max_size);
    if (out_len > 0) {
        std::memcpy(data, ws.serialized.bytes.data(), out_len);
    }
    if (use_ohcra) {
        const uint64_t h_out = (!cfg.external_credit_only) ? fast_hash64(data, out_len) : 0;
        auto& st = impl_->ohcra;
        spin_lock(st.lock);
        st.observe_output(1, picked_gid, h_out, false);
        spin_unlock(st.lock);
    }
    if (lease.is_shared() && ((++ws.calls_since_bound & 255U) == 0U)) {
        ws.shrink_if_oversized(spec);
    }
    return out_len;
}

size_t StructureMutator::crossover(std::span<const uint8_t> data1, std::span<const uint8_t> data2, uint8_t* out,
                                   size_t max_out_size, uint32_t seed) const {
    if (!impl_ || !out || max_out_size == 0) {
        return 0;
    }
    const auto& plan = *impl_->plan;
    const auto& spec = plan.spec;
    Rng rng(seed);

    if (spec.mode == FrameMode::Session) {
        WorkspaceLease lease(impl_->ws_busy, impl_->ws, data1.size() <= spec.max_frame_size);
        MutatorWorkspace& ws = lease.get();
        std::vector<std::pair<size_t, std::vector<FieldValue>>> ma;
        std::vector<std::pair<size_t, std::vector<FieldValue>>> mb;
        const bool ok_a = parse_session_messages(plan, data1, ma);
        const bool ok_b = parse_session_messages(plan, data2, mb);
        if (!ok_a && !ok_b) {
            auto gen = generate_bytes(rng.next(), max_out_size);
            if (!gen.empty()) {
                std::memcpy(out, gen.data(), gen.size());
            }
            return gen.size();
        }
        if (!ok_a)
            ma = mb;
        if (!ok_b)
            mb = ma;
        const size_t cut_a = static_cast<size_t>(rng.uniform(ma.size() + 1));
        const size_t cut_b = static_cast<size_t>(rng.uniform(mb.size()));
        ma.resize(cut_a);
        for (size_t k = cut_b; k < mb.size() && ma.size() < spec.session_max_frames; ++k) {
            ma.push_back(mb[k]);
        }
        if (ma.empty()) {
            generate_session_messages(plan, ma, rng, false);
        }
        propagate_session_bindings(plan, ma);
        auto out_bytes = serialize_session_messages(plan, ma, ws.ser_ws);
        if (out_bytes.size() > max_out_size) {
            return 0;
        }
        if (!out_bytes.empty()) {
            std::memcpy(out, out_bytes.data(), out_bytes.size());
        }
        return out_bytes.size();
    }

    WorkspaceLease lease(impl_->ws_busy, impl_->ws, true);
    MutatorWorkspace& ws = lease.get();

    const bool ok_a = internal::parse_values_compiled(plan, data1, ws.inst);
    const bool ok_b = internal::parse_values_compiled(plan, data2, ws.second);

    if (!ok_a && !ok_b) {
        auto gen = generate_bytes(rng.next(), max_out_size);
        if (!gen.empty()) {
            std::memcpy(out, gen.data(), gen.size());
        }
        return gen.size();
    }
    if (!ok_a) {
        ws.inst = ws.second;
    }
    if (!ok_b) {
        ws.second = ws.inst;
    }

    crossover_values(plan, ws.inst, ws.second, ws.child, rng);

    internal::serialize_values_compiled(plan, ws.child, true, ws.serialized, ws.ser_ws);
    if (ws.serialized.bytes.size() > max_out_size) {
        return 0;
    }
    if (impl_->cfg.adaptive_scheduler) {
        auto& st = impl_->ohcra;
        spin_lock(st.lock);
        st.last_arm = 1;
        st.last_field = 0xFFFFU;
        spin_unlock(st.lock);
    }
    if (!ws.serialized.bytes.empty()) {
        std::memcpy(out, ws.serialized.bytes.data(), ws.serialized.bytes.size());
    }
    if (lease.is_shared() && ((++ws.calls_since_bound & 255U) == 0U)) {
        ws.shrink_if_oversized(spec);
    }
    return ws.serialized.bytes.size();
}

} // namespace mutforge
