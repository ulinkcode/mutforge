#pragma once

#include <cstdint>
#include <span>
#include <string_view>

namespace mutforge {

enum class ChecksumKind {
    Crc32Ieee,
    Sum16,
    InetCsum16,
    Xor8,
};

[[nodiscard]] uint32_t crc32_ieee(std::span<const uint8_t> data) noexcept;
[[nodiscard]] uint16_t sum16(std::span<const uint8_t> data) noexcept;
[[nodiscard]] uint16_t inet_csum16(std::span<const uint8_t> data) noexcept;
[[nodiscard]] uint8_t xor8(std::span<const uint8_t> data) noexcept;

[[nodiscard]] uint64_t compute_checksum(ChecksumKind kind, std::span<const uint8_t> data) noexcept;
[[nodiscard]] size_t checksum_width(ChecksumKind kind) noexcept;
[[nodiscard]] bool parse_checksum_kind(std::string_view name, ChecksumKind& out) noexcept;
[[nodiscard]] std::string_view checksum_kind_name(ChecksumKind kind) noexcept;

} // namespace mutforge
