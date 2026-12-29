#include <mutforge/sample_infer.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>

namespace mutforge {

namespace {

uint16_t r16(std::span<const uint8_t> b, size_t off, bool le) noexcept {
    if (off + 2 > b.size()) {
        return 0;
    }
    if (le) {
        return static_cast<uint16_t>(b[off] | (static_cast<uint16_t>(b[off + 1]) << 8U));
    }
    return static_cast<uint16_t>((static_cast<uint16_t>(b[off]) << 8U) | b[off + 1]);
}

uint32_t r32(std::span<const uint8_t> b, size_t off, bool le) noexcept {
    if (off + 4 > b.size()) {
        return 0;
    }
    if (le) {
        return static_cast<uint32_t>(b[off]) | (static_cast<uint32_t>(b[off + 1]) << 8U) |
               (static_cast<uint32_t>(b[off + 2]) << 16U) | (static_cast<uint32_t>(b[off + 3]) << 24U);
    }
    return (static_cast<uint32_t>(b[off]) << 24U) | (static_cast<uint32_t>(b[off + 1]) << 16U) |
           (static_cast<uint32_t>(b[off + 2]) << 8U) | static_cast<uint32_t>(b[off + 3]);
}

std::string lower_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

void extract_l4_payload(std::span<const uint8_t> pkt, uint32_t linktype, uint16_t port_filter,
                        std::string_view proto_filter, std::vector<std::vector<uint8_t>>& out) {
    size_t off = 0;
    uint16_t ethertype = 0;
    bool have_ethertype = false;

    if (linktype == 1) { // Ethernet II
        if (pkt.size() < 14) {
            return;
        }
        ethertype = r16(pkt, 12, false);
        off = 14;
        // Handle up to two 802.1Q / QinQ VLAN tags.
        for (int v = 0; v < 2 && (ethertype == 0x8100 || ethertype == 0x88A8); ++v) {
            if (off + 4 > pkt.size()) {
                return;
            }
            ethertype = r16(pkt, off + 2, false);
            off += 4;
        }
        have_ethertype = true;
    } else if (linktype == 0) { // BSD Loopback (NULL)
        if (pkt.size() < 4) {
            return;
        }
        const uint32_t fam = r32(pkt, 0, true);
        const uint32_t fam_be = r32(pkt, 0, false);
        off = 4;
        if (fam == 2 || fam_be == 2) {
            ethertype = 0x0800;
            have_ethertype = true;
        } else if (fam == 24 || fam == 28 || fam == 30 || fam_be == 24 || fam_be == 28 || fam_be == 30) {
            ethertype = 0x86DD;
            have_ethertype = true;
        } else {
            return;
        }
    } else if (linktype == 113) { // Linux cooked SLL
        if (pkt.size() < 16) {
            return;
        }
        ethertype = r16(pkt, 14, false);
        off = 16;
        have_ethertype = true;
    } else if (linktype == 276) { // Linux cooked SLL2 (default for `tcpdump -i any`)
        if (pkt.size() < 20) {
            return;
        }
        ethertype = r16(pkt, 0, false);
        off = 20;
        have_ethertype = true;
    } else if (linktype == 227) { // SocketCAN (16B header or raw CAN payload)
        if (pkt.size() >= 8 && (proto_filter.empty() || proto_filter == "can")) {
            out.emplace_back(pkt.begin(), pkt.end());
        }
        return;
    } else if (linktype == 101) { // Raw IP
        off = 0;
    } else {
        return;
    }

    if (off >= pkt.size()) {
        return;
    }

    uint8_t ip_proto = 0;
    if (have_ethertype) {
        if (ethertype == 0x0800) {
            if (off + 20 > pkt.size()) {
                return;
            }
            const uint8_t ver = (pkt[off] >> 4U) & 0x0FU;
            const size_t ihl = static_cast<size_t>(pkt[off] & 0x0FU) * 4U;
            if (ver != 4 || ihl < 20 || off + ihl > pkt.size()) {
                return;
            }
            const uint16_t tot_len = r16(pkt, off + 2, false);
            if (tot_len >= ihl && off + tot_len <= pkt.size()) {
                pkt = pkt.subspan(0, off + tot_len);
            }
            ip_proto = pkt[off + 9];
            off += ihl;
        } else if (ethertype == 0x86DD) {
            if (off + 40 > pkt.size()) {
                return;
            }
            const uint8_t ver = (pkt[off] >> 4U) & 0x0FU;
            if (ver != 6) {
                return;
            }
            const uint16_t plen = r16(pkt, off + 4, false);
            ip_proto = pkt[off + 6];
            off += 40;
            if (off + plen <= pkt.size()) {
                pkt = pkt.subspan(0, off + plen);
            }
        } else {
            return;
        }
    } else {
        const uint8_t ver = (pkt[off] >> 4U) & 0x0FU;
        if (ver == 4) {
            if (off + 20 > pkt.size()) {
                return;
            }
            const size_t ihl = static_cast<size_t>(pkt[off] & 0x0FU) * 4U;
            if (ihl < 20 || off + ihl > pkt.size()) {
                return;
            }
            const uint16_t tot_len = r16(pkt, off + 2, false);
            if (tot_len >= ihl && off + tot_len <= pkt.size()) {
                pkt = pkt.subspan(0, off + tot_len);
            }
            ip_proto = pkt[off + 9];
            off += ihl;
        } else if (ver == 6) {
            if (off + 40 > pkt.size()) {
                return;
            }
            const uint16_t plen = r16(pkt, off + 4, false);
            ip_proto = pkt[off + 6];
            off += 40;
            if (off + plen <= pkt.size()) {
                pkt = pkt.subspan(0, off + plen);
            }
        } else {
            return;
        }
    }

    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    if (ip_proto == 17) { // UDP
        if (!proto_filter.empty() && proto_filter != "udp") {
            return;
        }
        if (off + 8 > pkt.size()) {
            return;
        }
        src_port = r16(pkt, off, false);
        dst_port = r16(pkt, off + 2, false);
        const uint16_t ulen = r16(pkt, off + 4, false);
        size_t payload_end = pkt.size();
        if (ulen >= 8 && off + ulen <= pkt.size()) {
            payload_end = off + ulen;
        }
        off += 8;
        if (port_filter != 0 && src_port != port_filter && dst_port != port_filter) {
            return;
        }
        if (off < payload_end) {
            out.emplace_back(pkt.begin() + static_cast<std::ptrdiff_t>(off),
                             pkt.begin() + static_cast<std::ptrdiff_t>(payload_end));
        }
    } else if (ip_proto == 6) { // TCP
        if (!proto_filter.empty() && proto_filter != "tcp") {
            return;
        }
        if (off + 20 > pkt.size()) {
            return;
        }
        src_port = r16(pkt, off, false);
        dst_port = r16(pkt, off + 2, false);
        const size_t data_off = static_cast<size_t>((pkt[off + 12] >> 4U) & 0x0FU) * 4U;
        if (data_off < 20 || off + data_off > pkt.size()) {
            return;
        }
        off += data_off;
        if (port_filter != 0 && src_port != port_filter && dst_port != port_filter) {
            return;
        }
        if (off < pkt.size()) {
            static std::atomic<bool> warned_tcp{false};
            if (!warned_tcp.exchange(true, std::memory_order_relaxed)) {
                std::fprintf(stderr, "[mutforge pcap] note: TCP segments extracted without stream reassembly\n");
            }
            out.emplace_back(pkt.begin() + static_cast<std::ptrdiff_t>(off), pkt.end());
        }
    }
}

bool is_pcap_magic(std::span<const uint8_t> d) noexcept {
    if (d.size() < 4) {
        return false;
    }
    const uint32_t m_le = r32(d, 0, true);
    return m_le == 0xa1b2c3d4U || m_le == 0xd4c3b2a1U || m_le == 0xa1b23c4dU || m_le == 0x4d3cb2a1U ||
           m_le == 0x0a0d0d0aU;
}

} // namespace

bool is_pcap_file(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        return false;
    }
    uint8_t hdr[4]{};
    ifs.read(reinterpret_cast<char*>(hdr), 4);
    if (ifs.gcount() < 4) {
        return false;
    }
    return is_pcap_magic(std::span<const uint8_t>(hdr, 4));
}

std::vector<std::vector<uint8_t>> parse_pcap_bytes(std::span<const uint8_t> data, uint16_t port_filter,
                                                   std::string_view proto_filter, size_t max_payloads) {
    std::vector<std::vector<uint8_t>> payloads;
    if (data.size() < 12 || max_payloads == 0) {
        return payloads;
    }
    const std::string proto = lower_ascii(proto_filter);
    const uint32_t magic_le = r32(data, 0, true);

    // Classic PCAP (24-byte global header)
    if (magic_le == 0xa1b2c3d4U || magic_le == 0xd4c3b2a1U || magic_le == 0xa1b23c4dU || magic_le == 0x4d3cb2a1U) {
        if (data.size() < 24) {
            return payloads;
        }
        const bool le = (magic_le == 0xa1b2c3d4U || magic_le == 0xa1b23c4dU);
        const uint32_t linktype = r32(data, 20, le);
        size_t pos = 24;
        while (pos + 16 <= data.size() && payloads.size() < max_payloads) {
            const uint32_t incl_len = r32(data, pos + 8, le);
            pos += 16;
            if (incl_len > data.size() - pos) {
                break;
            }
            extract_l4_payload(data.subspan(pos, incl_len), linktype, port_filter, proto, payloads);
            pos += incl_len;
        }
        return payloads;
    }

    // PCAPNG (Section Header Block 0x0a0d0d0a)
    if (magic_le == 0x0a0d0d0aU) {
        bool le = true;
        std::vector<uint32_t> if_linktypes;
        size_t pos = 0;
        while (pos + 12 <= data.size() && payloads.size() < max_payloads) {
            const uint32_t btype_probe = r32(data, pos, true);
            if (btype_probe == 0x0a0d0d0aU) {
                if (pos + 28 > data.size()) {
                    break;
                }
                const uint32_t bom = r32(data, pos + 8, true);
                if (bom == 0x1a2b3c4dU) {
                    le = true;
                } else if (bom == 0x4d3c2b1aU) {
                    le = false;
                } else {
                    break;
                }
                if_linktypes.clear();
            }
            const uint32_t btype = r32(data, pos, le);
            const uint32_t blen = r32(data, pos + 4, le);
            if (blen < 12 || (blen & 3U) != 0 || blen > data.size() - pos) {
                break;
            }
            if (btype == 0x00000001U && blen >= 20) { // Interface Description Block (IDB)
                if_linktypes.push_back(static_cast<uint32_t>(r16(data, pos + 8, le)));
            } else if (btype == 0x00000006U && blen >= 32) { // Enhanced Packet Block (EPB)
                const uint32_t if_id = r32(data, pos + 8, le);
                const uint32_t cap_len = r32(data, pos + 20, le);
                if (cap_len <= blen - 32 && if_id < if_linktypes.size()) {
                    extract_l4_payload(data.subspan(pos + 28, cap_len), if_linktypes[if_id], port_filter, proto,
                                       payloads);
                }
            } else if (btype == 0x00000003U && blen >= 16) { // Simple Packet Block (SPB)
                const uint32_t pkt_len = std::min<uint32_t>(r32(data, pos + 8, le), blen - 16);
                if (!if_linktypes.empty()) {
                    extract_l4_payload(data.subspan(pos + 12, pkt_len), if_linktypes[0], port_filter, proto, payloads);
                }
            }
            pos += blen;
        }
    }
    return payloads;
}

std::vector<std::vector<uint8_t>> extract_pcap_payloads(const std::string& path, uint16_t port_filter,
                                                        std::string_view proto_filter, size_t max_payloads) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("cannot open capture file: " + path);
    }
    std::vector<uint8_t> raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    return parse_pcap_bytes(raw, port_filter, proto_filter, max_payloads);
}

std::vector<std::vector<uint8_t>> load_samples_from_path(const std::string& path, uint16_t port_filter,
                                                         std::string_view proto_filter, size_t max_samples) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::exists(path, ec)) {
        throw std::runtime_error("sample input not found: " + path);
    }
    if (fs::is_directory(path, ec)) {
        std::vector<fs::path> files;
        for (const auto& entry : fs::recursive_directory_iterator(path, ec)) {
            if (entry.is_regular_file()) {
                files.push_back(entry.path());
            }
        }
        std::sort(files.begin(), files.end());
        std::vector<std::vector<uint8_t>> out;
        for (const auto& f : files) {
            if (out.size() >= max_samples) {
                break;
            }
            std::ifstream ifs(f, std::ios::binary);
            if (!ifs) {
                continue;
            }
            std::vector<uint8_t> buf((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            if (!buf.empty()) {
                out.push_back(std::move(buf));
            }
        }
        return out;
    }
    if (is_pcap_file(path)) {
        return extract_pcap_payloads(path, port_filter, proto_filter, max_samples);
    }
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("cannot read sample file: " + path);
    }
    std::vector<uint8_t> buf((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    if (buf.empty()) {
        return {};
    }
    return {std::move(buf)};
}

} // namespace mutforge
