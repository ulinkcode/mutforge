#include "frame_internal.hpp"
#include <mutforge/mutator.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cstdlib>
#include <cstring>

namespace mutforge {

namespace {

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

constexpr std::array<uint64_t, 16> kInterestingUints = {
    0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 64, 127, 128, 255, 256,
};

struct MutatorWorkspace {
    std::vector<FieldValue> inst;
    std::vector<FieldValue> second;
    std::vector<FieldValue> child;
    SerializeResult serialized;
    SerializeWorkspace ser_ws;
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

void mutate_bytes_vec(std::vector<uint8_t>& buf, size_t min_len, size_t max_len, Rng& rng, RawMutateFn raw_mutator,
                      std::vector<uint8_t>& raw_scratch) {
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
                     std::vector<uint8_t>& raw_scratch) {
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
        mutate_bytes_vec(items[pos].value, f.min_val_len, f.max_val_len, rng, raw_mutator, raw_scratch);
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
        val.switch_case_idx = -2;

        switch (f.kind) {
        case FieldKind::ConstBytes:
            val.bit_parts.clear();
            val.tlv_val.clear();
            val.switch_values.clear();
            val.bytes_val = f.const_bytes;
            break;
        case FieldKind::UInt:
            val.bytes_val.clear();
            val.bit_parts.clear();
            val.tlv_val.clear();
            val.switch_values.clear();
            val.uint_val = random_uint_for_field(f, rng, strict_valid);
            break;
        case FieldKind::LengthOf:
        case FieldKind::Checksum:
            val.bytes_val.clear();
            val.bit_parts.clear();
            val.tlv_val.clear();
            val.switch_values.clear();
            val.uint_val = 0;
            break;
        case FieldKind::BitField:
            val.bytes_val.clear();
            val.tlv_val.clear();
            val.switch_values.clear();
            val.bit_parts.resize(f.bit_parts.size());
            for (size_t p = 0; p < f.bit_parts.size(); ++p) {
                val.bit_parts[p] = random_bit_part(f.bit_parts[p], rng, strict_valid);
            }
            break;
        case FieldKind::Bytes: {
            val.bit_parts.clear();
            val.tlv_val.clear();
            val.switch_values.clear();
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
            val.bytes_val.clear();
            val.bit_parts.clear();
            val.switch_values.clear();
            const size_t cap = std::min<size_t>(f.max_items, std::max<size_t>(f.min_items, 3));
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
            val.bytes_val.clear();
            val.bit_parts.clear();
            val.tlv_val.clear();
            uint64_t disc_val = 0;
            if (get_discriminator_val(plan, values, i, disc_val)) {
                const auto [case_idx, branch_plan] = internal::resolve_compiled_switch(f, cf, disc_val);
                val.switch_case_idx = case_idx;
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
        }
    }
}

// Returns true if this mutation modified a discriminator (either directly or by jumping a Switch branch).
bool mutate_single_field(const CompiledSpec& plan, std::vector<FieldValue>& values, size_t fidx, Rng& rng,
                         RawMutateFn raw_mutator, std::vector<uint8_t>& raw_scratch);

void mutate_sub_values(const CompiledSpec& plan, std::vector<FieldValue>& values, Rng& rng, RawMutateFn raw_mutator,
                       std::vector<uint8_t>& raw_scratch) {
    if (plan.mutable_fields.empty()) {
        return;
    }
    const size_t fidx = plan.mutable_fields[static_cast<size_t>(rng.uniform(plan.mutable_fields.size()))];
    if (mutate_single_field(plan, values, fidx, rng, raw_mutator, raw_scratch)) {
        sync_switch_values(plan, values, rng);
    }
}

bool mutate_single_field(const CompiledSpec& plan, std::vector<FieldValue>& values, size_t fidx, Rng& rng,
                         RawMutateFn raw_mutator, std::vector<uint8_t>& raw_scratch) {
    const auto& f = plan.spec.fields[fidx];
    const auto& cf = plan.fields[fidx];
    auto& val = values[fidx];
    bool disc_changed = (plan.is_discriminator_field[fidx] != 0);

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
        if (!cf.mutable_bit_parts.empty()) {
            const size_t pidx = cf.mutable_bit_parts[static_cast<size_t>(rng.uniform(cf.mutable_bit_parts.size()))];
            val.bit_parts[pidx] = random_bit_part(f.bit_parts[pidx], rng);
        }
        break;
    }
    case FieldKind::Bytes:
        mutate_bytes_vec(val.bytes_val, f.min_len, f.max_len, rng, raw_mutator, raw_scratch);
        break;
    case FieldKind::TlvList:
    case FieldKind::ChunkList:
        mutate_tlv_list(f, val.tlv_val, rng, raw_mutator, raw_scratch);
        break;
    case FieldKind::Switch: {
        // 25%: jump to another case and update discriminator; 75%: mutate inside active branch.
        if (!f.switch_cases.empty() && rng.uniform(4) == 0) {
            const size_t cidx = static_cast<size_t>(rng.uniform(f.switch_cases.size()));
            const auto& sc = f.switch_cases[cidx];
            const uint64_t picked = sc.when[static_cast<size_t>(rng.uniform(sc.when.size()))];
            if (set_discriminator_val(plan, values, fidx, picked)) {
                val.switch_case_idx = static_cast<int>(cidx);
                if (const auto& bplan = cf.switch_case_plans[cidx]) {
                    generate_values_into(*bplan, val.switch_values, rng, false);
                } else {
                    val.switch_values.clear();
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
            generate_values_into(*branch_plan, val.switch_values, rng, false);
        } else {
            mutate_sub_values(*branch_plan, val.switch_values, rng, raw_mutator, raw_scratch);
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
        } else if (f.kind == FieldKind::Bytes && val.bytes_val.size() > f.min_len) {
            val.bytes_val.resize(f.min_len);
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

} // namespace

struct StructureMutator::Impl {
    std::shared_ptr<const CompiledSpec> plan;
    MutatorConfig cfg;
    mutable std::atomic_flag ws_busy = ATOMIC_FLAG_INIT;
    mutable MutatorWorkspace ws;

    Impl(std::shared_ptr<const CompiledSpec> p, MutatorConfig c) : plan(std::move(p)), cfg(c) {}
};

namespace {

// Zero-contention per-instance workspace lease: uses the instance's reusable workspace when uncontended,
// and transparently falls back to a local stack workspace if another thread invokes the same instance concurrently.
class WorkspaceLease {
  public:
    WorkspaceLease(std::atomic_flag& busy_flag, MutatorWorkspace& shared_ws, bool allow_shared) noexcept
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

StructureMutator::StructureMutator(FrameSpec spec, MutatorConfig cfg)
    : impl_(std::make_unique<Impl>(CompiledSpec::compile(std::move(spec)), cfg)) {}

StructureMutator::~StructureMutator() = default;

StructureMutator::StructureMutator(const StructureMutator& other)
    : impl_(std::make_unique<Impl>(other.impl_->plan, other.impl_->cfg)) {}

StructureMutator& StructureMutator::operator=(const StructureMutator& other) {
    if (this != &other) {
        impl_ = std::make_unique<Impl>(other.impl_->plan, other.impl_->cfg);
    }
    return *this;
}

StructureMutator::StructureMutator(StructureMutator&& other) noexcept = default;
StructureMutator& StructureMutator::operator=(StructureMutator&& other) noexcept = default;

const FrameSpec& StructureMutator::spec() const noexcept { return impl_->plan->spec; }

FrameInstance StructureMutator::generate(uint64_t seed) const {
    Rng rng(seed);
    FrameInstance inst;
    generate_values_into(*impl_->plan, inst.values, rng, true);
    return inst;
}

std::vector<uint8_t> StructureMutator::generate_bytes(uint64_t seed, size_t max_size) const {
    const auto& plan = *impl_->plan;
    Rng rng(seed);
    std::vector<FieldValue> vals;
    generate_values_into(plan, vals, rng, true);
    SerializeResult res;
    SerializeWorkspace ws;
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

size_t StructureMutator::mutate(uint8_t* data, size_t size, size_t max_size, uint32_t seed,
                                RawMutateFn raw_mutator) const {
    if (max_size == 0) {
        return 0;
    }

    const auto& plan = *impl_->plan;
    const auto& spec = plan.spec;
    const auto& cfg = impl_->cfg;

    Rng rng(static_cast<uint64_t>(seed) ^ (static_cast<uint64_t>(size) << 32U));
    if (raw_mutator && size > 0 && cfg.raw_fallback_percent > 0 && rng.uniform(100) < cfg.raw_fallback_percent) {
        return raw_mutator(data, size, max_size);
    }

    WorkspaceLease lease(impl_->ws_busy, impl_->ws, size <= spec.max_frame_size);
    MutatorWorkspace& ws = lease.get();

    if (size == 0 || !internal::parse_values_compiled(plan, std::span<const uint8_t>(data, size), ws.inst)) {
        generate_values_into(plan, ws.inst, rng, false);
    }

    // Apply 1..3 semantic mutations.
    const size_t num_ops = static_cast<size_t>(1 + rng.uniform(3));
    bool discriminator_changed = false;
    for (size_t op = 0; op < num_ops && !plan.mutable_fields.empty(); ++op) {
        const size_t fidx = plan.mutable_fields[static_cast<size_t>(rng.uniform(plan.mutable_fields.size()))];
        if (mutate_single_field(plan, ws.inst, fidx, rng, raw_mutator, ws.raw_scratch)) {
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

    // Rarely inject malformed length or checksum so parser reject paths also get tested.
    if (cfg.bad_length_percent > 0 && rng.uniform(100) < cfg.bad_length_percent) {
        for (size_t i = 0; i < spec.fields.size(); ++i) {
            if (spec.fields[i].kind == FieldKind::LengthOf) {
                const auto [off, w] = ws.serialized.field_spans[i];
                if (off + w <= ws.serialized.bytes.size()) {
                    const uint64_t cur = read_uint(ws.serialized.bytes, off, w, spec.fields[i].endian);
                    write_uint(ws.serialized.bytes, off, (cur ^ (1ULL << rng.uniform(w * 8))) & width_mask(w), w,
                               spec.fields[i].endian);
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
    std::memcpy(data, ws.serialized.bytes.data(), out_len);
    if (lease.is_shared() && ((++ws.calls_since_bound & 255U) == 0U)) {
        ws.shrink_if_oversized(spec);
    }
    return out_len;
}

size_t StructureMutator::crossover(std::span<const uint8_t> data1, std::span<const uint8_t> data2, uint8_t* out,
                                   size_t max_out_size, uint32_t seed) const {
    if (max_out_size == 0) {
        return 0;
    }
    const auto& plan = *impl_->plan;
    const auto& spec = plan.spec;
    Rng rng(seed);

    const bool allow_shared = data1.size() <= spec.max_frame_size && data2.size() <= spec.max_frame_size;
    WorkspaceLease lease(impl_->ws_busy, impl_->ws, allow_shared);
    MutatorWorkspace& ws = lease.get();

    const bool ok_a = internal::parse_values_compiled(plan, data1, ws.inst);
    const bool ok_b = internal::parse_values_compiled(plan, data2, ws.second);

    if (!ok_a && !ok_b) {
        auto gen = generate_bytes(rng.next(), max_out_size);
        std::memcpy(out, gen.data(), gen.size());
        return gen.size();
    }
    if (!ok_a) {
        ws.inst = ws.second;
    }
    if (!ok_b) {
        ws.second = ws.inst;
    }

    ws.child = ws.inst;
    for (size_t i = 0; i < spec.fields.size(); ++i) {
        const auto& f = spec.fields[i];
        if (f.kind == FieldKind::TlvList || f.kind == FieldKind::ChunkList) {
            auto& dst = ws.child[i].tlv_val;
            const auto& src = ws.second[i].tlv_val;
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
            if (ws.child[i].switch_case_idx == ws.second[i].switch_case_idx &&
                ws.child[i].switch_values.size() == ws.second[i].switch_values.size()) {
                for (size_t k = 0; k < ws.child[i].switch_values.size(); ++k) {
                    if (rng.uniform(2) == 0) {
                        ws.child[i].switch_values[k] = ws.second[i].switch_values[k];
                    }
                }
            } else if (rng.uniform(2) == 0) {
                uint64_t b_disc = 0;
                if (get_discriminator_val(plan, ws.second, i, b_disc) &&
                    set_discriminator_val(plan, ws.child, i, b_disc)) {
                    ws.child[i] = ws.second[i];
                }
            }
        } else if (rng.uniform(2) == 0) {
            ws.child[i] = ws.second[i];
        }
    }
    sync_switch_values(plan, ws.child, rng);

    internal::serialize_values_compiled(plan, ws.child, true, ws.serialized, ws.ser_ws);
    if (ws.serialized.bytes.size() > max_out_size) {
        return 0;
    }
    std::memcpy(out, ws.serialized.bytes.data(), ws.serialized.bytes.size());
    if (lease.is_shared() && ((++ws.calls_since_bound & 255U) == 0U)) {
        ws.shrink_if_oversized(spec);
    }
    return ws.serialized.bytes.size();
}

} // namespace mutforge
