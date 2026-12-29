#include <mutforge/checksum.hpp>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <stdexcept>

namespace mutforge {

namespace {

constexpr std::array<std::array<uint32_t, 256>, 8> make_crc32_tables() noexcept {
    std::array<std::array<uint32_t, 256>, 8> tables{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int b = 0; b < 8; ++b) {
            c = (c & 1U) ? (0xEDB88320U ^ (c >> 1U)) : (c >> 1U);
        }
        tables[0][i] = c;
    }
    for (size_t table = 1; table < tables.size(); ++table) {
        for (size_t i = 0; i < 256; ++i) {
            const uint32_t prev = tables[table - 1][i];
            tables[table][i] = tables[0][prev & 0xFFU] ^ (prev >> 8U);
        }
    }
    return tables;
}

constexpr std::array<std::array<uint16_t, 256>, 4> make_crc16_modbus_tables() noexcept {
    std::array<std::array<uint16_t, 256>, 4> tables{};
    for (uint16_t i = 0; i < 256; ++i) {
        uint16_t c = i;
        for (int b = 0; b < 8; ++b) {
            c = static_cast<uint16_t>((c & 1U) ? (0xA001U ^ (c >> 1U)) : (c >> 1U));
        }
        tables[0][i] = c;
    }
    for (size_t table = 1; table < tables.size(); ++table) {
        for (size_t i = 0; i < 256; ++i) {
            const uint16_t prev = tables[table - 1][i];
            tables[table][i] = static_cast<uint16_t>(tables[0][prev & 0xFFU] ^ (prev >> 8U));
        }
    }
    return tables;
}

constexpr auto kCrc32Tables = make_crc32_tables();
constexpr auto kCrc16ModbusTables = make_crc16_modbus_tables();

} // namespace

uint32_t crc32_ieee(std::span<const uint8_t> data) noexcept {
    uint32_t crc = 0xFFFFFFFFU;
    size_t i = 0;
    while (i + 8 <= data.size()) {
        const uint32_t lo = static_cast<uint32_t>(data[i]) | (static_cast<uint32_t>(data[i + 1]) << 8U) |
                            (static_cast<uint32_t>(data[i + 2]) << 16U) | (static_cast<uint32_t>(data[i + 3]) << 24U);
        const uint32_t hi = static_cast<uint32_t>(data[i + 4]) | (static_cast<uint32_t>(data[i + 5]) << 8U) |
                            (static_cast<uint32_t>(data[i + 6]) << 16U) | (static_cast<uint32_t>(data[i + 7]) << 24U);
        crc ^= lo;
        crc = kCrc32Tables[7][crc & 0xFFU] ^ kCrc32Tables[6][(crc >> 8U) & 0xFFU] ^
              kCrc32Tables[5][(crc >> 16U) & 0xFFU] ^ kCrc32Tables[4][crc >> 24U] ^ kCrc32Tables[3][hi & 0xFFU] ^
              kCrc32Tables[2][(hi >> 8U) & 0xFFU] ^ kCrc32Tables[1][(hi >> 16U) & 0xFFU] ^ kCrc32Tables[0][hi >> 24U];
        i += 8;
    }
    for (; i < data.size(); ++i) {
        crc = kCrc32Tables[0][(crc ^ data[i]) & 0xFFU] ^ (crc >> 8U);
    }
    return crc ^ 0xFFFFFFFFU;
}

uint16_t crc16_modbus(std::span<const uint8_t> data) noexcept {
    uint16_t crc = 0xFFFFU;
    size_t i = 0;
    while (i + 4 <= data.size()) {
        const uint16_t lo = static_cast<uint16_t>(data[i] | (static_cast<uint16_t>(data[i + 1]) << 8U));
        crc ^= lo;
        crc = static_cast<uint16_t>(kCrc16ModbusTables[3][crc & 0xFFU] ^ kCrc16ModbusTables[2][crc >> 8U] ^
                                    kCrc16ModbusTables[1][data[i + 2]] ^ kCrc16ModbusTables[0][data[i + 3]]);
        i += 4;
    }
    for (; i < data.size(); ++i) {
        crc = static_cast<uint16_t>(kCrc16ModbusTables[0][(crc ^ data[i]) & 0xFFU] ^ (crc >> 8U));
    }
    return crc;
}

uint32_t adler32(std::span<const uint8_t> data) noexcept {
    constexpr uint32_t kModAdler = 65521U;
    constexpr size_t kNmax = 5552U; // max bytes before uint32_t overflow of b
    uint32_t a = 1U;
    uint32_t b = 0U;
    size_t i = 0;
    while (i < data.size()) {
        const size_t chunk = std::min(kNmax, data.size() - i);
        for (size_t k = 0; k < chunk; ++k) {
            a += data[i + k];
            b += a;
        }
        a %= kModAdler;
        b %= kModAdler;
        i += chunk;
    }
    return (b << 16U) | a;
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

uint32_t crc32c(std::span<const uint8_t> data) noexcept {
    static const auto tables = []() {
        std::array<std::array<uint32_t, 256>, 4> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1U) ? (0x82F63B78U ^ (c >> 1U)) : (c >> 1U);
            }
            t[0][i] = c;
        }
        for (uint32_t i = 0; i < 256; ++i) {
            for (size_t s = 1; s < 4; ++s) {
                const uint32_t prev = t[s - 1][i];
                t[s][i] = (prev >> 8U) ^ t[0][prev & 0xFFU];
            }
        }
        return t;
    }();
    uint32_t crc = 0xFFFFFFFFU;
    size_t i = 0;
    const size_t n = data.size();
    while (i + 4 <= n) {
        const uint32_t d = static_cast<uint32_t>(data[i]) | (static_cast<uint32_t>(data[i + 1]) << 8U) |
                           (static_cast<uint32_t>(data[i + 2]) << 16U) | (static_cast<uint32_t>(data[i + 3]) << 24U);
        crc ^= d;
        crc = tables[3][crc & 0xFFU] ^ tables[2][(crc >> 8U) & 0xFFU] ^ tables[1][(crc >> 16U) & 0xFFU] ^
              tables[0][(crc >> 24U) & 0xFFU];
        i += 4;
    }
    while (i < n) {
        crc = tables[0][(crc ^ data[i++]) & 0xFFU] ^ (crc >> 8U);
    }
    return ~crc;
}

uint64_t compute_checksum(ChecksumKind kind, std::span<const uint8_t> data) noexcept {
    switch (kind) {
    case ChecksumKind::Crc32Ieee:
        return crc32_ieee(data);
    case ChecksumKind::Crc32c:
        return crc32c(data);
    case ChecksumKind::Crc16Modbus:
        return crc16_modbus(data);
    case ChecksumKind::Adler32:
        return adler32(data);
    case ChecksumKind::Sum16:
        return sum16(data);
    case ChecksumKind::InetCsum16:
        return inet_csum16(data);
    case ChecksumKind::Xor8:
        return xor8(data);
    case ChecksumKind::Sha256:
        return 0; // 32-byte digest; handled via sha256_bytes()
    }
    return 0;
}

size_t checksum_width(ChecksumKind kind) noexcept {
    switch (kind) {
    case ChecksumKind::Sha256:
        return 32;
    case ChecksumKind::Crc32Ieee:
    case ChecksumKind::Crc32c:
    case ChecksumKind::Adler32:
        return 4;
    case ChecksumKind::Crc16Modbus:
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
    if (name == "crc32c") {
        out = ChecksumKind::Crc32c;
        return true;
    }
    if (name == "crc16_modbus") {
        out = ChecksumKind::Crc16Modbus;
        return true;
    }
    if (name == "adler32") {
        out = ChecksumKind::Adler32;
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
    if (name == "sha256") {
        out = ChecksumKind::Sha256;
        return true;
    }
    return false;
}

std::string_view checksum_kind_name(ChecksumKind kind) noexcept {
    switch (kind) {
    case ChecksumKind::Crc32Ieee:
        return "crc32_ieee";
    case ChecksumKind::Crc32c:
        return "crc32c";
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
    case ChecksumKind::Sha256:
        return "sha256";
    }
    return "crc32_ieee";
}

namespace {

class Sha256 {
  public:
    void update(const uint8_t* data, size_t len) noexcept {
        total_bits_ += static_cast<uint64_t>(len) * 8ULL;
        size_t i = 0;
        if (buf_len_ > 0) {
            while (i < len && buf_len_ < 64) {
                buf_[buf_len_++] = data[i++];
            }
            if (buf_len_ == 64) {
                transform(buf_.data());
                buf_len_ = 0;
            }
        }
        while (i + 64 <= len) {
            transform(data + i);
            i += 64;
        }
        while (i < len) {
            buf_[buf_len_++] = data[i++];
        }
    }

    std::array<uint8_t, 32> final_bytes() noexcept {
        buf_[buf_len_++] = 0x80U;
        if (buf_len_ > 56) {
            while (buf_len_ < 64)
                buf_[buf_len_++] = 0;
            transform(buf_.data());
            buf_len_ = 0;
        }
        while (buf_len_ < 56)
            buf_[buf_len_++] = 0;
        for (int s = 56; s >= 0; s -= 8) {
            buf_[buf_len_++] = static_cast<uint8_t>((total_bits_ >> static_cast<unsigned>(s)) & 0xFFU);
        }
        transform(buf_.data());

        std::array<uint8_t, 32> out{};
        for (size_t i = 0; i < 8; ++i) {
            out[i * 4] = static_cast<uint8_t>((h_[i] >> 24U) & 0xFFU);
            out[i * 4 + 1] = static_cast<uint8_t>((h_[i] >> 16U) & 0xFFU);
            out[i * 4 + 2] = static_cast<uint8_t>((h_[i] >> 8U) & 0xFFU);
            out[i * 4 + 3] = static_cast<uint8_t>(h_[i] & 0xFFU);
        }
        return out;
    }

    std::string final_hex() noexcept {
        const auto digest = final_bytes();
        static constexpr char kHex[] = "0123456789abcdef";
        std::string out(64, '0');
        for (size_t i = 0; i < 32; ++i) {
            out[i * 2] = kHex[(digest[i] >> 4U) & 0x0FU];
            out[i * 2 + 1] = kHex[digest[i] & 0x0FU];
        }
        return out;
    }

  private:
    static constexpr uint32_t rotr(uint32_t x, uint32_t n) noexcept { return (x >> n) | (x << (32U - n)); }

    void transform(const uint8_t block[64]) noexcept {
        static constexpr uint32_t kK[64] = {
            0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
            0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
            0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
            0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
            0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
            0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
            0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
            0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
        };
        uint32_t w[64];
        for (size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24U) | (static_cast<uint32_t>(block[i * 4 + 1]) << 16U) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8U) | static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3U);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10U);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], h = h_[7];
        for (size_t i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = h + S1 + ch + kK[i] + w[i];
            const uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = S0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        h_[0] += a;
        h_[1] += b;
        h_[2] += c;
        h_[3] += d;
        h_[4] += e;
        h_[5] += f;
        h_[6] += g;
        h_[7] += h;
    }

    uint32_t h_[8] = {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                      0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    std::array<uint8_t, 64> buf_{};
    size_t buf_len_ = 0;
    uint64_t total_bits_ = 0;
};

} // namespace

std::array<uint8_t, 32> sha256_bytes(std::span<const uint8_t> data) noexcept {
    Sha256 ctx;
    if (!data.empty()) {
        ctx.update(data.data(), data.size());
    }
    return ctx.final_bytes();
}

std::string sha256_hex(std::span<const uint8_t> data) {
    Sha256 ctx;
    if (!data.empty()) {
        ctx.update(data.data(), data.size());
    }
    return ctx.final_hex();
}

std::string sha256_file_hex(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("cannot open file for sha256: " + path);
    }
    Sha256 ctx;
    uint8_t buf[8192];
    while (ifs.read(reinterpret_cast<char*>(buf), sizeof(buf)) || ifs.gcount() > 0) {
        ctx.update(buf, static_cast<size_t>(ifs.gcount()));
    }
    return ctx.final_hex();
}

} // namespace mutforge
