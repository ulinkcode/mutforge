#include "test_framework.hpp"

#include <mutforge/checksum.hpp>
#include <mutforge/crash_prover.hpp>
#include <mutforge/sample_infer.hpp>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <vector>

namespace {

using namespace mutforge;

void push_u16_be(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
    b.push_back(static_cast<uint8_t>(v & 0xFFU));
}

void push_u16_le(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v & 0xFFU));
    b.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
}

void push_u32_le(std::vector<uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) {
        b.push_back(static_cast<uint8_t>((v >> (8U * i)) & 0xFFU));
    }
}

std::vector<uint8_t> make_eth_ipv4_udp(uint16_t dst_port, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> pkt;
    // Ethernet header (14B)
    for (int i = 0; i < 12; ++i) {
        pkt.push_back(0);
    }
    push_u16_be(pkt, 0x0800);
    // IPv4 header (20B)
    const uint16_t ip_len = static_cast<uint16_t>(20 + 8 + payload.size());
    pkt.push_back(0x45);
    pkt.push_back(0x00);
    push_u16_be(pkt, ip_len);
    push_u16_be(pkt, 1);
    push_u16_be(pkt, 0);
    pkt.push_back(64);
    pkt.push_back(17); // UDP
    push_u16_be(pkt, 0);
    pkt.insert(pkt.end(), {127, 0, 0, 1, 127, 0, 0, 1});
    // UDP header (8B)
    push_u16_be(pkt, 12345);
    push_u16_be(pkt, dst_port);
    push_u16_be(pkt, static_cast<uint16_t>(8 + payload.size()));
    push_u16_be(pkt, 0);
    pkt.insert(pkt.end(), payload.begin(), payload.end());
    return pkt;
}

MF_TEST(pcap_classic_extracts_udp_payloads) {
    const std::vector<uint8_t> p1 = {0xAA, 0xBB, 0x01, 0x02};
    const std::vector<uint8_t> p2 = {0xCC, 0xDD, 0x03};
    const auto eth1 = make_eth_ipv4_udp(502, p1);
    const auto eth2 = make_eth_ipv4_udp(9999, p2);

    std::vector<uint8_t> pcap;
    push_u32_le(pcap, 0xa1b2c3d4U); // LE us magic
    push_u16_le(pcap, 2);
    push_u16_le(pcap, 4);
    push_u32_le(pcap, 0);
    push_u32_le(pcap, 0);
    push_u32_le(pcap, 65535);
    push_u32_le(pcap, 1); // Ethernet

    for (const auto& eth : {eth1, eth2}) {
        push_u32_le(pcap, 0);
        push_u32_le(pcap, 0);
        push_u32_le(pcap, static_cast<uint32_t>(eth.size()));
        push_u32_le(pcap, static_cast<uint32_t>(eth.size()));
        pcap.insert(pcap.end(), eth.begin(), eth.end());
    }

    const auto all = parse_pcap_bytes(pcap);
    MF_EXPECT(all.size() == 2);
    MF_EXPECT(all[0] == p1);
    MF_EXPECT(all[1] == p2);

    const auto filtered = parse_pcap_bytes(pcap, 502, "udp");
    MF_EXPECT(filtered.size() == 1);
    MF_EXPECT(filtered[0] == p1);
}

MF_TEST(pcapng_extracts_epb_payloads) {
    const std::vector<uint8_t> payload = {0xDE, 0xAD, 0xBE, 0xEF, 0x01};
    auto eth = make_eth_ipv4_udp(1883, payload);
    const uint32_t cap_len = static_cast<uint32_t>(eth.size());
    while ((eth.size() & 3U) != 0) {
        eth.push_back(0);
    }

    std::vector<uint8_t> ng;
    // SHB (28 bytes)
    push_u32_le(ng, 0x0a0d0d0aU);
    push_u32_le(ng, 28);
    push_u32_le(ng, 0x1a2b3c4dU);
    push_u16_le(ng, 1);
    push_u16_le(ng, 0);
    push_u32_le(ng, 0xFFFFFFFFU);
    push_u32_le(ng, 0xFFFFFFFFU);
    push_u32_le(ng, 28);
    // IDB (20 bytes)
    push_u32_le(ng, 1);
    push_u32_le(ng, 20);
    push_u16_le(ng, 1); // Ethernet
    push_u16_le(ng, 0);
    push_u32_le(ng, 65535);
    push_u32_le(ng, 20);
    // EPB
    const uint32_t epb_len = static_cast<uint32_t>(32 + eth.size());
    push_u32_le(ng, 6);
    push_u32_le(ng, epb_len);
    push_u32_le(ng, 0); // if_id
    push_u32_le(ng, 0);
    push_u32_le(ng, 0);
    push_u32_le(ng, cap_len);
    push_u32_le(ng, cap_len);
    ng.insert(ng.end(), eth.begin(), eth.end());
    push_u32_le(ng, epb_len);

    const auto out = parse_pcap_bytes(ng, 1883, "udp");
    MF_EXPECT(out.size() == 1);
    MF_EXPECT(out[0] == payload);
}

MF_TEST(infer_detects_magic_length_and_crc16_modbus) {
    // Frame layout: "MG" (magic) | u8 cmd (enum 1/2/3) | u16_be len(payload) | payload | crc16_modbus_le(all prior)
    std::vector<std::vector<uint8_t>> samples;
    const std::vector<std::vector<uint8_t>> payloads = {
        {0x10, 0x20},
        {0x01, 0x02, 0x03, 0x04, 0x05},
        {0xAA, 0xBB, 0xCC},
        {0x99},
    };
    const uint8_t cmds[] = {1, 2, 3, 2};
    for (size_t i = 0; i < payloads.size(); ++i) {
        std::vector<uint8_t> f = {'M', 'G', cmds[i]};
        push_u16_be(f, static_cast<uint16_t>(payloads[i].size()));
        f.insert(f.end(), payloads[i].begin(), payloads[i].end());
        const uint16_t crc = static_cast<uint16_t>(compute_checksum(ChecksumKind::Crc16Modbus, f));
        push_u16_le(f, crc);
        samples.push_back(std::move(f));
    }

    InferOptions opts;
    opts.spec_name = "test_proto";
    const auto res = infer_frame_spec(samples, opts);
    MF_EXPECT(res.pass_rate == 1.0);
    bool has_magic = false;
    bool has_len = false;
    bool has_crc = false;
    for (const auto& f : res.spec.fields) {
        if (f.kind == FieldKind::ConstBytes && f.const_bytes.size() == 2 && f.const_bytes[0] == 'M' &&
            f.const_bytes[1] == 'G') {
            has_magic = true;
        }
        if (f.kind == FieldKind::LengthOf && f.width == 2 && f.endian == Endian::Big) {
            has_len = true;
        }
        if (f.kind == FieldKind::Checksum && f.checksum_kind == ChecksumKind::Crc16Modbus &&
            f.endian == Endian::Little) {
            has_crc = true;
        }
    }
    MF_EXPECT(has_magic);
    MF_EXPECT(has_len);
    MF_EXPECT(has_crc);
}

MF_TEST(infer_detects_adler32_checksum) {
    std::vector<std::vector<uint8_t>> samples;
    const std::vector<std::vector<uint8_t>> payloads = {
        {0x01, 0x02, 0x03},
        {0x41, 0x42, 0x43, 0x44, 0x45},
        {0x10, 0x20},
    };
    for (const auto& p : payloads) {
        std::vector<uint8_t> f = {'Z', 'L'};
        f.insert(f.end(), p.begin(), p.end());
        const uint32_t ad = static_cast<uint32_t>(compute_checksum(ChecksumKind::Adler32, f));
        push_u16_be(f, static_cast<uint16_t>((ad >> 16U) & 0xFFFFU));
        push_u16_be(f, static_cast<uint16_t>(ad & 0xFFFFU));
        samples.push_back(std::move(f));
    }
    const auto res = infer_frame_spec(samples, {"adler_proto"});
    MF_EXPECT(res.pass_rate == 1.0);
    bool has_adler = false;
    for (const auto& f : res.spec.fields) {
        if (f.kind == FieldKind::Checksum && f.checksum_kind == ChecksumKind::Adler32 && f.endian == Endian::Big) {
            has_adler = true;
        }
    }
    MF_EXPECT(has_adler);
}

MF_TEST(redact_local_paths_scrubs_home_users_mnt_root) {
    const std::string raw = "#0 0x123 in parse (/home/alice/proj/foo.c:42:7)\n"
                            "#1 in bar (/Users/bob/src/bar.c:10)\n"
                            "#2 in baz (/mnt/d/dev/mutforge/src/baz.cpp:99)\n"
                            "#3 in qux (/root/secret/qux.c:1)\n";
    const std::string red = redact_local_paths(raw);
    MF_EXPECT(red.find("alice") == std::string::npos);
    MF_EXPECT(red.find("bob") == std::string::npos);
    MF_EXPECT(red.find("/mnt/d/") == std::string::npos);
    MF_EXPECT(red.find("/root/secret") == std::string::npos);
    MF_EXPECT(red.find("foo.c:42:7") != std::string::npos);
    MF_EXPECT(red.find("baz.cpp:99") != std::string::npos);
}

MF_TEST(pcap_sll2_and_socketcan_extract_payloads) {
    // LINKTYPE_LINUX_SLL2 (276): 20-byte header with BE ethertype at offset 0.
    const std::vector<uint8_t> payload = {0x11, 0x22, 0x33, 0x44};
    auto eth = make_eth_ipv4_udp(5020, payload);
    std::vector<uint8_t> sll2_pkt;
    push_u16_be(sll2_pkt, 0x0800); // IPv4
    sll2_pkt.resize(20, 0);
    sll2_pkt.insert(sll2_pkt.end(), eth.begin() + 14, eth.end());

    std::vector<uint8_t> sll2_pcap;
    push_u32_le(sll2_pcap, 0xa1b2c3d4U);
    push_u16_le(sll2_pcap, 2);
    push_u16_le(sll2_pcap, 4);
    push_u32_le(sll2_pcap, 0);
    push_u32_le(sll2_pcap, 0);
    push_u32_le(sll2_pcap, 65535);
    push_u32_le(sll2_pcap, 276); // LINKTYPE_LINUX_SLL2
    push_u32_le(sll2_pcap, 0);
    push_u32_le(sll2_pcap, 0);
    push_u32_le(sll2_pcap, static_cast<uint32_t>(sll2_pkt.size()));
    push_u32_le(sll2_pcap, static_cast<uint32_t>(sll2_pkt.size()));
    sll2_pcap.insert(sll2_pcap.end(), sll2_pkt.begin(), sll2_pkt.end());

    const auto sll2_out = parse_pcap_bytes(sll2_pcap, 5020, "udp");
    MF_EXPECT(sll2_out.size() == 1);
    MF_EXPECT(sll2_out[0] == payload);

    // LINKTYPE_CAN_SOCKETCAN (227): raw CAN frame emitted directly.
    const std::vector<uint8_t> can_frame = {0x00, 0x00, 0x01, 0x23, 0x04, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF};
    std::vector<uint8_t> can_pcap;
    push_u32_le(can_pcap, 0xa1b2c3d4U);
    push_u16_le(can_pcap, 2);
    push_u16_le(can_pcap, 4);
    push_u32_le(can_pcap, 0);
    push_u32_le(can_pcap, 0);
    push_u32_le(can_pcap, 65535);
    push_u32_le(can_pcap, 227); // LINKTYPE_CAN_SOCKETCAN
    push_u32_le(can_pcap, 0);
    push_u32_le(can_pcap, 0);
    push_u32_le(can_pcap, static_cast<uint32_t>(can_frame.size()));
    push_u32_le(can_pcap, static_cast<uint32_t>(can_frame.size()));
    can_pcap.insert(can_pcap.end(), can_frame.begin(), can_frame.end());

    const auto can_out = parse_pcap_bytes(can_pcap);
    MF_EXPECT(can_out.size() == 1);
    MF_EXPECT(can_out[0] == can_frame);
}

} // namespace

int main() { return mutforge::test::run_all(); }
