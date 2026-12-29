#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace mutforge {

enum class ChecksumKind {
    Crc32Ieee,
    Crc16Modbus,
    Adler32,
    Sum16,
    InetCsum16,
    Xor8,
};

[[nodiscard]] uint32_t crc32_ieee(std::span<const uint8_t> data) noexcept;
[[nodiscard]] uint16_t crc16_modbus(std::span<const uint8_t> data) noexcept;
[[nodiscard]] uint32_t adler32(std::span<const uint8_t> data) noexcept;
[[nodiscard]] uint16_t sum16(std::span<const uint8_t> data) noexcept;
[[nodiscard]] uint16_t inet_csum16(std::span<const uint8_t> data) noexcept;
[[nodiscard]] uint8_t xor8(std::span<const uint8_t> data) noexcept;

[[nodiscard]] uint64_t compute_checksum(ChecksumKind kind, std::span<const uint8_t> data) noexcept;
[[nodiscard]] size_t checksum_width(ChecksumKind kind) noexcept;
[[nodiscard]] bool parse_checksum_kind(std::string_view name, ChecksumKind& out) noexcept;
[[nodiscard]] std::string_view checksum_kind_name(ChecksumKind kind) noexcept;

// Standard FIPS 180-4 SHA-256 (64-char lowercase hex) for provenance manifests and runtime handshakes.
[[nodiscard]] std::string sha256_hex(std::span<const uint8_t> data);
[[nodiscard]] std::string sha256_file_hex(const std::string& path);

} // namespace mutforge
