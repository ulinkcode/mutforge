#pragma once

#include <mutforge/frame_spec.hpp>
#include <mutforge/json.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace mutforge {

struct InferOptions {
    std::string spec_name = "inferred_frame";
    size_t max_prefix_bytes = 64;
    size_t max_frame_size = 4096;
};

struct InferResult {
    FrameSpec spec;
    Json spec_json;
    double pass_rate = 0.0;
    size_t sample_count = 0;
    std::vector<std::string> notes;
};

// Returns true if the file header matches classic .pcap (us/ns, LE/BE) or .pcapng (SHB).
[[nodiscard]] bool is_pcap_file(const std::string& path);

// Extract non-empty UDP/TCP application payloads from a classic .pcap or .pcapng buffer.
[[nodiscard]] std::vector<std::vector<uint8_t>> parse_pcap_bytes(std::span<const uint8_t> data,
                                                                 uint16_t port_filter = 0,
                                                                 std::string_view proto_filter = "",
                                                                 size_t max_payloads = 256);

// Extract non-empty UDP/TCP application payloads from a .pcap or .pcapng file.
[[nodiscard]] std::vector<std::vector<uint8_t>> extract_pcap_payloads(const std::string& path, uint16_t port_filter = 0,
                                                                      std::string_view proto_filter = "",
                                                                      size_t max_payloads = 256);

// Load binary samples from a .pcap/.pcapng file, a directory of files, or a single raw sample file.
[[nodiscard]] std::vector<std::vector<uint8_t>> load_samples_from_path(const std::string& path,
                                                                       uint16_t port_filter = 0,
                                                                       std::string_view proto_filter = "",
                                                                       size_t max_samples = 256);

// Deterministically infer a FrameSpec (const_bytes magic, enums, length_of, checksum, payload charset)
// from one or more binary samples, validated with validate_sample_strict().
[[nodiscard]] InferResult infer_frame_spec(const std::vector<std::vector<uint8_t>>& samples,
                                           const InferOptions& opts = {});

} // namespace mutforge
