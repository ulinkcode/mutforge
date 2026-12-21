#include <mutforge/checksum.hpp>

#include <array>

namespace mutforge {

namespace {

constexpr std::array<uint32_t, 256> make_crc32_table() noexcept {
    std::array<uint32_t, 256> table{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int b = 0; b < 8; ++b) {
            c = (c & 1U) ? (0xEDB88320U ^ (c >> 1U)) : (c >> 1U);
        }
        table[i] = c;
    }
    return table;
}

constexpr auto kCrc32Table = make_crc32_table();

} // namespace

uint32_t crc32_ieee(std::span<const uint8_t> data) noexcept {
    uint32_t crc = 0xFFFFFFFFU;
    for (uint8_t byte : data) {
        crc = kCrc32Table[(crc ^ byte) & 0xFFU] ^ (crc >> 8U);
    }
    return crc ^ 0xFFFFFFFFU;
}

uint16_t sum16(std::span<const uint8_t> data) noexcept {
    uint32_t acc = 0;
    for (uint8_t byte : data) {
        acc += byte;
    }
    return static_cast<uint16_t>(acc & 0xFFFFU);
}

uint16_t inet_csum16(std::span<const uint8_t> data) noexcept {
    uint32_t acc = 0;
    size_t i = 0;
    for (; i + 1 < data.size(); i += 2) {
        acc += (static_cast<uint32_t>(data[i]) << 8U) | static_cast<uint32_t>(data[i + 1]);
    }
    if (i < data.size()) {
        acc += static_cast<uint32_t>(data[i]) << 8U;
    }
    while (acc >> 16U) {
        acc = (acc & 0xFFFFU) + (acc >> 16U);
    }
    return static_cast<uint16_t>(~acc & 0xFFFFU);
}

uint8_t xor8(std::span<const uint8_t> data) noexcept {
    uint8_t acc = 0;
    for (uint8_t byte : data) {
        acc ^= byte;
    }
    return acc;
}

uint64_t compute_checksum(ChecksumKind kind, std::span<const uint8_t> data) noexcept {
    switch (kind) {
    case ChecksumKind::Crc32Ieee:
        return crc32_ieee(data);
    case ChecksumKind::Sum16:
        return sum16(data);
    case ChecksumKind::InetCsum16:
        return inet_csum16(data);
    case ChecksumKind::Xor8:
        return xor8(data);
    }
    return 0;
}

size_t checksum_width(ChecksumKind kind) noexcept {
    switch (kind) {
    case ChecksumKind::Crc32Ieee:
        return 4;
    case ChecksumKind::Sum16:
    case ChecksumKind::InetCsum16:
        return 2;
    case ChecksumKind::Xor8:
        return 1;
    }
    return 4;
}

bool parse_checksum_kind(std::string_view name, ChecksumKind& out) noexcept {
    if (name == "crc32_ieee" || name == "crc32") {
        out = ChecksumKind::Crc32Ieee;
        return true;
    }
    if (name == "sum16") {
        out = ChecksumKind::Sum16;
        return true;
    }
    if (name == "inet_csum16") {
        out = ChecksumKind::InetCsum16;
        return true;
    }
    if (name == "xor8") {
        out = ChecksumKind::Xor8;
        return true;
    }
    return false;
}

std::string_view checksum_kind_name(ChecksumKind kind) noexcept {
    switch (kind) {
    case ChecksumKind::Crc32Ieee:
        return "crc32_ieee";
    case ChecksumKind::Sum16:
        return "sum16";
    case ChecksumKind::InetCsum16:
        return "inet_csum16";
    case ChecksumKind::Xor8:
        return "xor8";
    }
    return "crc32_ieee";
}

} // namespace mutforge
