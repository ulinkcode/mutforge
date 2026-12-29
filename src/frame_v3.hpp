#pragma once

#include <mutforge/json.hpp>

#include <cstdint>
#include <span>
#include <vector>

namespace mutforge::internal {

// Zero-dependency RFC 1950 zlib header + RFC 1951 stored blocks (BTYPE=00) + Adler32 trailer.
std::vector<uint8_t> zlib_wrap_stored(std::span<const uint8_t> raw);

// Attempts to unwrap a valid RFC 1950 zlib stream containing only stored blocks (BTYPE=00).
// Returns true and writes decoded payload to `out_raw` if valid stored-block zlib.
// Returns false for Huffman-compressed or non-zlib bytes so callers can preserve raw passthrough.
bool zlib_try_unwrap_stored(std::span<const uint8_t> zbytes, std::vector<uint8_t>& out_raw);

// Checks if `bytes` has a valid RFC 1950 2-byte CMF/FLG zlib header (with deflate method CM=8).
bool looks_like_zlib_header(std::span<const uint8_t> bytes) noexcept;

// Syntax-preserving JSON AST mutation (numbers, strings, arrays, object keys).
void mutate_json_ast(Json& doc, uint64_t seed, const std::vector<std::vector<uint8_t>>& dict);

} // namespace mutforge::internal
