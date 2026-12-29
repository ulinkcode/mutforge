#pragma once

#include <mutforge/json.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace mutforge {

struct ParamIR {
    std::string name;
    std::string type;
    std::string desugared_type;
};

struct FunctionIR {
    std::string name;
    std::string signature;
    std::string file;
    uint64_t line = 0;
    std::vector<ParamIR> params;
    bool looks_like_buffer_entry = false; // pointer + size/len pair heuristic
};

struct FieldIR {
    std::string name;
    std::string type;
    std::string desugared_type;
    bool is_bitfield = false;
    size_t bit_width = 0;
};

struct StructIR {
    std::string name;
    std::string tag; // struct / union / class
    std::string file;
    uint64_t line = 0;
    bool is_packed = false;
    std::vector<FieldIR> fields;
};

struct EnumConstIR {
    std::string name;
    std::string value;
};

struct EnumIR {
    std::string name;
    std::string file;
    uint64_t line = 0;
    std::vector<EnumConstIR> constants;
};

struct ProtocolIR {
    std::string source_file;
    std::vector<FunctionIR> functions;
    std::vector<StructIR> structs;
    std::vector<EnumIR> enums;

    [[nodiscard]] Json to_json() const;
};

// Parse `clang -Xclang -ast-dump=json -fsyntax-only` JSON output into compact ProtocolIR.
[[nodiscard]] ProtocolIR extract_protocol_ir_from_ast(const Json& ast_json, const std::string& source_file,
                                                      const std::string& symbol_filter = "");

// Load compiler include/define/std flags for `source_file` from a CMake/Bear compile_commands.json.
[[nodiscard]] std::vector<std::string> load_compile_db_flags(const std::string& compile_db_path,
                                                             const std::string& source_file);

// Invoke Clang AST JSON dump on `source_file` (with optional extra compiler flags or compile_commands.json) and extract
// ProtocolIR.
[[nodiscard]] ProtocolIR extract_protocol_ir(const std::string& source_file, const std::string& symbol_filter = "",
                                             const std::vector<std::string>& extra_clang_args = {},
                                             const std::string& compile_db_path = "");

} // namespace mutforge
