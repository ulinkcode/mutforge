#include <mutforge/mutator.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdlib>
#include <cstring>

namespace mutforge {

namespace {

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
        if (hi <= lo)
            return lo;
        const uint64_t span = hi - lo;
        if (span == UINT64_MAX)
            return next();
        return lo + uniform(span + 1);
    }

  private:
    uint64_t state_;
};

constexpr std::array<uint64_t, 16> kInterestingUints = {
    0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 64, 127, 128, 255, 256,
};

uint64_t width_mask(size_t w) noexcept {
    if (w >= 8)
        return UINT64_MAX;
    return (uint64_t{1} << (w * 8)) - 1;
}

uint64_t bit_mask_m(size_t bits) noexcept {
    if (bits >= 64)
        return UINT64_MAX;
    return (uint64_t{1} << bits) - 1;
}

uint64_t random_bit_part(const BitPartSpec& bp, Rng& rng, bool strict_valid = false) noexcept {
    if (bp.has_const) {
        return bp.const_val;
    }
    if (!bp.enum_values.empty() && (strict_valid || rng.uniform(10) < 8)) {
        return bp.enum_values[static_cast<size_t>(rng.uniform(bp.enum_values.size()))];
    }
    const uint64_t mask = bit_mask_m(bp.bits);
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
        if (c >= lo && c <= hi)
            return c;
    }
    return rng.range(lo, hi);
}

void mutate_bytes_vec(std::vector<uint8_t>& buf, size_t min_len, size_t max_len, Rng& rng, RawMutateFn raw_mutator) {
    if (raw_mutator && !buf.empty() && max_len > 0 && rng.uniform(2) == 0) {
        std::vector<uint8_t> scratch(max_len);
        const size_t cur = std::min(buf.size(), max_len);
        std::memcpy(scratch.data(), buf.data(), cur);
        size_t next_len = raw_mutator(scratch.data(), cur, max_len);
        next_len = std::clamp(next_len, min_len, max_len);
        buf.assign(scratch.begin(), scratch.begin() + static_cast<ptrdiff_t>(next_len));
        return;
    }

    const uint64_t action = rng.uniform(5);
    if (action == 0 && !buf.empty()) {
        // Flip a bit
        const size_t idx = static_cast<size_t>(rng.uniform(buf.size()));
        buf[idx] ^= static_cast<uint8_t>(1U << rng.uniform(8));
    } else if (action == 1 && !buf.empty()) {
        // Replace a byte with interesting value
        const size_t idx = static_cast<size_t>(rng.uniform(buf.size()));
        constexpr uint8_t kInterestingBytes[] = {0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF};
        buf[idx] = kInterestingBytes[rng.uniform(sizeof(kInterestingBytes))];
    } else if (action == 2 && buf.size() < max_len) {
        // Append 1..16 bytes
        const size_t add = std::min(max_len - buf.size(), static_cast<size_t>(1 + rng.uniform(16)));
        const uint8_t fill = static_cast<uint8_t>(rng.uniform(256));
        const bool repeat = rng.uniform(2) == 0;
        for (size_t i = 0; i < add; ++i) {
            buf.push_back(repeat ? fill : static_cast<uint8_t>(rng.uniform(256)));
        }
    } else if (action == 3 && buf.size() > min_len) {
        // Shrink
        const size_t drop = static_cast<size_t>(1 + rng.uniform(buf.size() - min_len));
        buf.resize(buf.size() - drop);
    } else {
        // Resize to random length within [min_len, max_len]
        const size_t target = static_cast<size_t>(rng.range(min_len, max_len));
        const size_t old = buf.size();
        buf.resize(target);
        for (size_t i = old; i < target; ++i) {
            buf[i] = static_cast<uint8_t>(rng.uniform(256));
        }
    }
}

TlvItem generate_tlv_item(const FieldSpec& f, Rng& rng, bool strict_valid = false) {
    TlvItem item;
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
    return item;
}

void mutate_tlv_list(const FieldSpec& f, std::vector<TlvItem>& items, Rng& rng, RawMutateFn raw_mutator) {
    const uint64_t action = rng.uniform(6);
    if (action == 0 && items.size() < f.max_items) {
        // Insert a new TLV at random position
        const size_t pos = static_cast<size_t>(rng.uniform(items.size() + 1));
        items.insert(items.begin() + static_cast<ptrdiff_t>(pos), generate_tlv_item(f, rng));
    } else if (action == 1 && items.size() > f.min_items) {
        // Delete random TLV
        const size_t pos = static_cast<size_t>(rng.uniform(items.size()));
        items.erase(items.begin() + static_cast<ptrdiff_t>(pos));
    } else if (action == 2 && !items.empty() && items.size() < f.max_items) {
        // Duplicate an existing item
        const size_t pos = static_cast<size_t>(rng.uniform(items.size()));
        TlvItem copy = items[pos];
        items.push_back(std::move(copy));
    } else if (action == 3 && items.size() >= 2) {
        // Swap two items
        const size_t a = static_cast<size_t>(rng.uniform(items.size()));
        const size_t b = static_cast<size_t>(rng.uniform(items.size()));
        std::swap(items[a], items[b]);
    } else if (action == 4 && !items.empty()) {
        // Mutate tag
        const size_t pos = static_cast<size_t>(rng.uniform(items.size()));
        if (!f.allowed_tags.empty() && rng.uniform(10) < 8) {
            items[pos].tag = f.allowed_tags[static_cast<size_t>(rng.uniform(f.allowed_tags.size()))];
        } else {
            items[pos].tag = rng.next() & width_mask(f.tag_width);
        }
    } else if (!items.empty()) {
        // Mutate value bytes
        const size_t pos = static_cast<size_t>(rng.uniform(items.size()));
        mutate_bytes_vec(items[pos].value, f.min_val_len, f.max_val_len, rng, raw_mutator);
    } else if (f.max_items > 0) {
        items.push_back(generate_tlv_item(f, rng));
    }
}

bool get_discriminator_val(const FrameSpec& spec, const FrameInstance& inst, size_t switch_idx,
                           uint64_t& out_val) noexcept {
    auto ref = spec.find_length_source(spec.fields[switch_idx].switch_discriminator);
    if (!ref.has_value() || ref->field_idx >= switch_idx) {
        return false;
    }
    if (ref->bit_part_idx.has_value()) {
        const auto& parts = inst.values[ref->field_idx].bit_parts;
        if (*ref->bit_part_idx >= parts.size()) {
            return false;
        }
        out_val = parts[*ref->bit_part_idx];
        return true;
    }
    out_val = inst.values[ref->field_idx].uint_val;
    return true;
}

bool set_discriminator_val(const FrameSpec& spec, FrameInstance& inst, size_t switch_idx, uint64_t new_val) noexcept {
    auto ref = spec.find_length_source(spec.fields[switch_idx].switch_discriminator);
    if (!ref.has_value() || ref->field_idx >= switch_idx) {
        return false;
    }
    const auto& df = spec.fields[ref->field_idx];
    if (ref->bit_part_idx.has_value()) {
        const auto& bp = df.bit_parts[*ref->bit_part_idx];
        if (bp.has_const || !bp.length_of_target.empty()) {
            return false;
        }
        auto& parts = inst.values[ref->field_idx].bit_parts;
        if (parts.size() != df.bit_parts.size()) {
            parts.resize(df.bit_parts.size(), 0);
        }
        parts[*ref->bit_part_idx] = new_val & bit_mask_m(bp.bits);
        return true;
    }
    if (df.kind != FieldKind::UInt) {
        return false;
    }
    inst.values[ref->field_idx].uint_val = new_val & width_mask(df.width);
    return true;
}

FrameInstance generate_instance(const FrameSpec& spec, Rng& rng, bool strict_valid = false);

void sync_switch_fields(const FrameSpec& spec, FrameInstance& inst, Rng& rng) {
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        if (f.kind != FieldKind::Switch) {
            continue;
        }
        uint64_t disc_val = 0;
        if (!get_discriminator_val(spec, inst, i, disc_val)) {
            continue;
        }
        const auto [case_idx, branch_spec] = resolve_switch_branch(f, disc_val);
        auto& val = inst.values[i];
        if (!branch_spec) {
            val.switch_case_idx = case_idx;
            val.switch_values.clear();
        } else if (val.switch_case_idx != case_idx || val.switch_values.size() != branch_spec->fields.size()) {
            val.switch_case_idx = case_idx;
            val.switch_values = generate_instance(*branch_spec, rng).values;
        } else {
            FrameInstance sub;
            sub.values = std::move(val.switch_values);
            sync_switch_fields(*branch_spec, sub, rng);
            val.switch_values = std::move(sub.values);
        }
    }
}

FrameInstance generate_instance(const FrameSpec& spec, Rng& rng, bool strict_valid) {
    FrameInstance inst;
    inst.values.resize(spec.fields.size());

    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        auto& val = inst.values[i];

        switch (f.kind) {
        case FieldKind::ConstBytes:
            val.bytes_val = f.const_bytes;
            break;
        case FieldKind::UInt:
            val.uint_val = random_uint_for_field(f, rng, strict_valid);
            break;
        case FieldKind::LengthOf:
        case FieldKind::Checksum:
            val.uint_val = 0; // auto-repaired during serialization
            break;
        case FieldKind::BitField: {
            val.bit_parts.resize(f.bit_parts.size());
            for (size_t p = 0; p < f.bit_parts.size(); ++p) {
                val.bit_parts[p] = random_bit_part(f.bit_parts[p], rng, strict_valid);
            }
            break;
        }
        case FieldKind::Bytes: {
            const size_t cap = std::min<size_t>(f.max_len, std::max<size_t>(f.min_len, 32));
            const size_t len = static_cast<size_t>(rng.range(f.min_len, cap));
            val.bytes_val.resize(len);
            for (auto& b : val.bytes_val) {
                b = static_cast<uint8_t>(rng.uniform(256));
            }
            break;
        }
        case FieldKind::TlvList:
        case FieldKind::ChunkList: {
            const size_t cap = std::min<size_t>(f.max_items, std::max<size_t>(f.min_items, 3));
            const size_t cnt = static_cast<size_t>(rng.range(f.min_items, cap));
            val.tlv_val.reserve(cnt);
            for (size_t k = 0; k < cnt; ++k) {
                val.tlv_val.push_back(generate_tlv_item(f, rng, strict_valid));
            }
            break;
        }
        case FieldKind::Switch: {
            uint64_t disc_val = 0;
            if (get_discriminator_val(spec, inst, i, disc_val)) {
                const auto [case_idx, branch_spec] = resolve_switch_branch(f, disc_val);
                val.switch_case_idx = case_idx;
                if (branch_spec) {
                    val.switch_values = generate_instance(*branch_spec, rng, strict_valid).values;
                }
            }
            break;
        }
        }
    }

    return inst;
}

void mutate_single_field(const FrameSpec& spec, FrameInstance& inst, size_t fidx,
                         const std::vector<size_t>* precomputed_bit_parts, Rng& rng, RawMutateFn raw_mutator);

void mutate_sub_instance(const FrameSpec& spec, FrameInstance& inst, Rng& rng, RawMutateFn raw_mutator) {
    std::vector<size_t> muts;
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto k = spec.fields[i].kind;
        if (k == FieldKind::UInt || k == FieldKind::BitField || k == FieldKind::Bytes || k == FieldKind::TlvList ||
            k == FieldKind::ChunkList || k == FieldKind::Switch) {
            muts.push_back(i);
        }
    }
    if (muts.empty()) {
        return;
    }
    const size_t fidx = muts[static_cast<size_t>(rng.uniform(muts.size()))];
    mutate_single_field(spec, inst, fidx, nullptr, rng, raw_mutator);
    sync_switch_fields(spec, inst, rng);
}

void mutate_single_field(const FrameSpec& spec, FrameInstance& inst, size_t fidx,
                         const std::vector<size_t>* precomputed_bit_parts, Rng& rng, RawMutateFn raw_mutator) {
    const auto& f = spec.fields[fidx];
    auto& val = inst.values[fidx];

    switch (f.kind) {
    case FieldKind::UInt: {
        if (!f.enum_values.empty() && rng.uniform(10) < 8) {
            val.uint_val = f.enum_values[static_cast<size_t>(rng.uniform(f.enum_values.size()))];
        } else if (rng.uniform(3) == 0) {
            const int64_t delta = static_cast<int64_t>(rng.uniform(9)) - 4;
            const uint64_t mask = width_mask(f.width);
            const uint64_t next = (val.uint_val + static_cast<uint64_t>(delta)) & mask;
            val.uint_val = std::clamp(next, f.min_val, f.max_val);
        } else {
            val.uint_val = random_uint_for_field(f, rng);
        }
        break;
    }
    case FieldKind::BitField: {
        if (val.bit_parts.size() != f.bit_parts.size()) {
            val.bit_parts.resize(f.bit_parts.size(), 0);
        }
        if (precomputed_bit_parts) {
            if (!precomputed_bit_parts->empty()) {
                const size_t pidx =
                    (*precomputed_bit_parts)[static_cast<size_t>(rng.uniform(precomputed_bit_parts->size()))];
                val.bit_parts[pidx] = random_bit_part(f.bit_parts[pidx], rng);
            }
        } else {
            std::vector<size_t> mut_parts;
            for (size_t p = 0; p < f.bit_parts.size(); ++p) {
                if (!f.bit_parts[p].has_const && f.bit_parts[p].length_of_target.empty()) {
                    mut_parts.push_back(p);
                }
            }
            if (!mut_parts.empty()) {
                const size_t pidx = mut_parts[static_cast<size_t>(rng.uniform(mut_parts.size()))];
                val.bit_parts[pidx] = random_bit_part(f.bit_parts[pidx], rng);
            }
        }
        break;
    }
    case FieldKind::Bytes:
        mutate_bytes_vec(val.bytes_val, f.min_len, f.max_len, rng, raw_mutator);
        break;
    case FieldKind::TlvList:
    case FieldKind::ChunkList:
        mutate_tlv_list(f, val.tlv_val, rng, raw_mutator);
        break;
    case FieldKind::Switch: {
        // 25%: jump to another case and update discriminator; 75%: mutate inside active branch.
        if (!f.switch_cases.empty() && rng.uniform(4) == 0) {
            const size_t cidx = static_cast<size_t>(rng.uniform(f.switch_cases.size()));
            const auto& sc = f.switch_cases[cidx];
            const uint64_t picked = sc.when[static_cast<size_t>(rng.uniform(sc.when.size()))];
            if (set_discriminator_val(spec, inst, fidx, picked)) {
                val.switch_case_idx = static_cast<int>(cidx);
                val.switch_values = generate_instance(*sc.branch_spec, rng).values;
                break;
            }
        }
        uint64_t disc_val = 0;
        if (!get_discriminator_val(spec, inst, fidx, disc_val)) {
            break;
        }
        const auto [case_idx, branch_spec] = resolve_switch_branch(f, disc_val);
        if (!branch_spec) {
            val.switch_case_idx = case_idx;
            val.switch_values.clear();
            break;
        }
        if (val.switch_case_idx != case_idx || val.switch_values.size() != branch_spec->fields.size()) {
            val.switch_case_idx = case_idx;
            val.switch_values = generate_instance(*branch_spec, rng).values;
        } else {
            FrameInstance sub;
            sub.values = std::move(val.switch_values);
            mutate_sub_instance(*branch_spec, sub, rng, raw_mutator);
            val.switch_values = std::move(sub.values);
        }
        break;
    }
    default:
        break;
    }
}

void trim_variable_fields(const FrameSpec& spec, FrameInstance& inst) {
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        auto& val = inst.values[i];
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
        } else if (f.kind == FieldKind::Bytes && val.bytes_val.size() > f.min_len) {
            val.bytes_val.resize(f.min_len);
        } else if (f.kind == FieldKind::Switch) {
            uint64_t disc_val = 0;
            if (get_discriminator_val(spec, inst, i, disc_val)) {
                const auto [case_idx, branch_spec] = resolve_switch_branch(f, disc_val);
                if (branch_spec && val.switch_case_idx == case_idx &&
                    val.switch_values.size() == branch_spec->fields.size()) {
                    FrameInstance sub;
                    sub.values = std::move(val.switch_values);
                    trim_variable_fields(*branch_spec, sub);
                    val.switch_values = std::move(sub.values);
                }
            }
        }
    }
}

} // namespace

MutatorConfig mutator_config_from_env() noexcept {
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
    return cfg;
}

StructureMutator::StructureMutator(FrameSpec spec, MutatorConfig cfg) : spec_(std::move(spec)), cfg_(cfg) {
    mutable_bit_parts_.resize(spec_.fields.size());
    for (size_t i = 0; i < spec_.fields.size(); ++i) {
        const auto& f = spec_.fields[i];
        if (f.kind == FieldKind::BitField) {
            for (size_t p = 0; p < f.bit_parts.size(); ++p) {
                if (!f.bit_parts[p].has_const && f.bit_parts[p].length_of_target.empty()) {
                    mutable_bit_parts_[i].push_back(p);
                }
            }
            if (!mutable_bit_parts_[i].empty()) {
                mutable_fields_.push_back(i);
            }
        } else if (f.kind == FieldKind::UInt || f.kind == FieldKind::Bytes || f.kind == FieldKind::TlvList ||
                   f.kind == FieldKind::ChunkList || f.kind == FieldKind::Switch) {
            mutable_fields_.push_back(i);
        }
    }
}

FrameInstance StructureMutator::generate(uint64_t seed) const {
    Rng rng(seed);
    return generate_instance(spec_, rng, true);
}

std::vector<uint8_t> StructureMutator::generate_bytes(uint64_t seed, size_t max_size) const {
    auto inst = generate(seed);
    auto res = serialize_frame(spec_, inst, true);
    if (res.bytes.size() > max_size) {
        trim_variable_fields(spec_, inst);
        res = serialize_frame(spec_, inst, true);
    }
    if (res.bytes.size() > max_size) {
        res.bytes.resize(max_size);
    }
    return res.bytes;
}

size_t StructureMutator::mutate(uint8_t* data, size_t size, size_t max_size, uint32_t seed,
                                RawMutateFn raw_mutator) const {
    if (max_size == 0) {
        return 0;
    }

    Rng rng(static_cast<uint64_t>(seed) ^ (static_cast<uint64_t>(size) << 32U));
    if (raw_mutator && size > 0 && cfg_.raw_fallback_percent > 0 && rng.uniform(100) < cfg_.raw_fallback_percent) {
        return raw_mutator(data, size, max_size);
    }

    FrameInstance inst;
    if (size == 0 || !parse_frame(spec_, std::span<const uint8_t>(data, size), inst)) {
        inst = generate_instance(spec_, rng);
    }

    // Apply 1..3 semantic mutations.
    const size_t num_ops = static_cast<size_t>(1 + rng.uniform(3));
    for (size_t op = 0; op < num_ops && !mutable_fields_.empty(); ++op) {
        const size_t fidx = mutable_fields_[static_cast<size_t>(rng.uniform(mutable_fields_.size()))];
        const auto* bp = (spec_.fields[fidx].kind == FieldKind::BitField) ? &mutable_bit_parts_[fidx] : nullptr;
        mutate_single_field(spec_, inst, fidx, bp, rng, raw_mutator);
    }
    sync_switch_fields(spec_, inst, rng);

    auto res = serialize_frame(spec_, inst, true);

    // Rarely inject malformed length or checksum so parser reject paths also get tested.
    if (cfg_.bad_length_percent > 0 && rng.uniform(100) < cfg_.bad_length_percent) {
        for (size_t i = 0; i < spec_.fields.size(); ++i) {
            if (spec_.fields[i].kind == FieldKind::LengthOf) {
                const auto [off, w] = res.field_spans[i];
                const uint64_t cur = read_uint(res.bytes, off, w, spec_.fields[i].endian);
                write_uint(res.bytes, off, (cur ^ (1ULL << rng.uniform(w * 8))) & width_mask(w), w,
                           spec_.fields[i].endian);
                break;
            }
        }
    }
    if (cfg_.bad_checksum_percent > 0 && rng.uniform(100) < cfg_.bad_checksum_percent) {
        for (size_t i = 0; i < spec_.fields.size(); ++i) {
            if (spec_.fields[i].kind == FieldKind::Checksum) {
                const auto [off, w] = res.field_spans[i];
                if (off < res.bytes.size()) {
                    res.bytes[off] ^= 0x01U;
                }
                break;
            }
        }
    }

    // If serialized frame exceeds max_size, trim variable fields and re-repair cleanly.
    if (res.bytes.size() > max_size) {
        trim_variable_fields(spec_, inst);
        res = serialize_frame(spec_, inst, true);
    }

    const size_t out_len = std::min(res.bytes.size(), max_size);
    std::memcpy(data, res.bytes.data(), out_len);
    return out_len;
}

size_t StructureMutator::crossover(std::span<const uint8_t> data1, std::span<const uint8_t> data2, uint8_t* out,
                                   size_t max_out_size, uint32_t seed) const {
    if (max_out_size == 0) {
        return 0;
    }
    Rng rng(seed);
    FrameInstance a;
    FrameInstance b;
    const bool ok_a = parse_frame(spec_, data1, a);
    const bool ok_b = parse_frame(spec_, data2, b);

    if (!ok_a && !ok_b) {
        auto gen = generate_bytes(rng.next(), max_out_size);
        std::memcpy(out, gen.data(), gen.size());
        return gen.size();
    }
    if (!ok_a)
        a = b;
    if (!ok_b)
        b = a;

    FrameInstance child = a;
    for (size_t i = 0; i < spec_.fields.size(); ++i) {
        const auto& f = spec_.fields[i];
        if (f.kind == FieldKind::TlvList || f.kind == FieldKind::ChunkList) {
            // Splice prefixes/suffixes of TLV/Chunk sequences from both parents
            auto& dst = child.values[i].tlv_val;
            const auto& src = b.values[i].tlv_val;
            if (!src.empty()) {
                const size_t cut_a = dst.empty() ? 0 : static_cast<size_t>(rng.uniform(dst.size() + 1));
                const size_t cut_b = static_cast<size_t>(rng.uniform(src.size()));
                dst.resize(cut_a);
                for (size_t k = cut_b; k < src.size() && dst.size() < f.max_items; ++k) {
                    dst.push_back(src[k]);
                }
                while (dst.size() < f.min_items) {
                    dst.push_back(generate_tlv_item(f, rng));
                }
            }
        } else if (f.kind == FieldKind::Switch) {
            if (child.values[i].switch_case_idx == b.values[i].switch_case_idx &&
                child.values[i].switch_values.size() == b.values[i].switch_values.size()) {
                for (size_t k = 0; k < child.values[i].switch_values.size(); ++k) {
                    if (rng.uniform(2) == 0) {
                        child.values[i].switch_values[k] = b.values[i].switch_values[k];
                    }
                }
            } else if (rng.uniform(2) == 0) {
                uint64_t b_disc = 0;
                if (get_discriminator_val(spec_, b, i, b_disc) && set_discriminator_val(spec_, child, i, b_disc)) {
                    child.values[i] = b.values[i];
                }
            }
        } else if (rng.uniform(2) == 0) {
            child.values[i] = b.values[i];
        }
    }
    sync_switch_fields(spec_, child, rng);

    auto res = serialize_frame(spec_, child, true);
    if (res.bytes.size() > max_out_size) {
        return 0;
    }
    std::memcpy(out, res.bytes.data(), res.bytes.size());
    return res.bytes.size();
}

} // namespace mutforge
