#pragma once

#include <mutforge/json.hpp>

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
};

struct StructIR {
    std::string name;
    std::string tag; // struct / union / class
    std::string file;
    uint64_t line = 0;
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

// Invoke Clang AST JSON dump on `source_file` (with optional extra compiler flags) and extract ProtocolIR.
[[nodiscard]] ProtocolIR extract_protocol_ir(const std::string& source_file, const std::string& symbol_filter = "",
                                             const std::vector<std::string>& extra_clang_args = {});

} // namespace mutforge
