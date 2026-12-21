#include <mutforge/process.hpp>
#include <mutforge/proto_extract.hpp>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace mutforge {

namespace {

std::string get_string_or(const Json& obj, std::string_view key, std::string_view def = "") {
    if (const auto* v = obj.find(key); v && v->is_string()) {
        return v->as_string();
    }
    return std::string(def);
}

uint64_t get_uint_or(const Json& obj, std::string_view key, uint64_t def = 0) {
    if (const auto* v = obj.find(key); v && v->is_int() && v->as_int() >= 0) {
        return static_cast<uint64_t>(v->as_int());
    }
    return def;
}

bool is_pointer_type(std::string_view ty) noexcept { return ty.find('*') != std::string_view::npos; }

bool is_size_type(std::string_view ty) noexcept {
    return ty.find("size_t") != std::string_view::npos || ty.find("uint") != std::string_view::npos ||
           ty.find("int") != std::string_view::npos || ty.find("unsigned") != std::string_view::npos ||
           ty.find("long") != std::string_view::npos;
}

bool matches_source_scope(const std::string& current_file, const std::string& target_file) {
    if (current_file.empty())
        return false;
    if (current_file.find("/usr/") == 0 || current_file.find("/lib/") == 0) {
        return false;
    }
    namespace fs = std::filesystem;
    const auto target_dir = fs::path(target_file).parent_path().string();
    if (current_file == target_file)
        return true;
    if (!target_dir.empty() && current_file.size() > target_dir.size() && current_file.find(target_dir) == 0 &&
        (current_file[target_dir.size()] == '/' || current_file[target_dir.size()] == '\\'))
        return true;
    return fs::path(current_file).filename() == fs::path(target_file).filename();
}

std::string extract_const_expr_value(const Json& node) {
    if (const auto* v = node.find("value")) {
        if (v->is_string())
            return v->as_string();
        if (v->is_int())
            return std::to_string(v->as_int());
    }
    if (const auto* inner = node.find("inner"); inner && inner->is_array()) {
        for (const auto& child : inner->as_array()) {
            auto r = extract_const_expr_value(child);
            if (!r.empty())
                return r;
        }
    }
    return "";
}

bool has_compound_body(const Json& node) {
    if (const auto* inner = node.find("inner"); inner && inner->is_array()) {
        for (const auto& child : inner->as_array()) {
            if (get_string_or(child, "kind") == "CompoundStmt") {
                return true;
            }
        }
    }
    return false;
}

void walk_ast(const Json& node, const std::string& target_file, const std::string& symbol_filter,
              std::string& current_file, ProtocolIR& ir) {
    if (!node.is_object())
        return;

    if (const auto* loc = node.find("loc"); loc && loc->is_object()) {
        if (const auto* f = loc->find("file"); f && f->is_string()) {
            current_file = f->as_string();
        }
    }

    const std::string kind = get_string_or(node, "kind");
    const bool in_scope = matches_source_scope(current_file, target_file);

    if (in_scope && kind == "FunctionDecl") {
        const std::string name = get_string_or(node, "name");
        if (!name.empty() && (symbol_filter.empty() || name == symbol_filter)) {
            FunctionIR fn;
            fn.name = name;
            fn.file = current_file;
            if (const auto* loc = node.find("loc"); loc && loc->is_object()) {
                fn.line = get_uint_or(*loc, "line");
            }
            if (const auto* ty = node.find("type"); ty && ty->is_object()) {
                fn.signature = get_string_or(*ty, "qualType");
            }
            if (const auto* inner = node.find("inner"); inner && inner->is_array()) {
                for (const auto& child : inner->as_array()) {
                    if (get_string_or(child, "kind") == "ParmVarDecl") {
                        ParamIR p;
                        p.name = get_string_or(child, "name");
                        if (const auto* pty = child.find("type"); pty && pty->is_object()) {
                            p.type = get_string_or(*pty, "qualType");
                            p.desugared_type = get_string_or(*pty, "desugaredQualType", p.type);
                        }
                        fn.params.push_back(std::move(p));
                    }
                }
            }
            for (size_t i = 0; i + 1 < fn.params.size(); ++i) {
                if (is_pointer_type(fn.params[i].desugared_type) && is_size_type(fn.params[i + 1].desugared_type)) {
                    fn.looks_like_buffer_entry = true;
                    break;
                }
            }
            const bool is_def = has_compound_body(node);
            bool merged = false;
            for (auto& existing : ir.functions) {
                if (existing.name == fn.name && existing.signature == fn.signature) {
                    if (is_def) {
                        existing = std::move(fn);
                    }
                    merged = true;
                    break;
                }
            }
            if (!merged) {
                ir.functions.push_back(std::move(fn));
            }
        }
        return; // don't recurse into function body statements
    }

    if (in_scope && (kind == "RecordDecl" || kind == "CXXRecordDecl")) {
        const bool complete = node.contains("completeDefinition") && node.at("completeDefinition").as_bool();
        const std::string name = get_string_or(node, "name");
        if (complete && !name.empty()) {
            StructIR st;
            st.name = name;
            st.tag = get_string_or(node, "tagUsed", "struct");
            st.file = current_file;
            if (const auto* loc = node.find("loc"); loc && loc->is_object()) {
                st.line = get_uint_or(*loc, "line");
            }
            if (const auto* inner = node.find("inner"); inner && inner->is_array()) {
                for (const auto& child : inner->as_array()) {
                    const std::string ckind = get_string_or(child, "kind");
                    if (ckind == "PackedAttr") {
                        st.is_packed = true;
                    } else if (ckind == "MaxFieldAlignmentAttr") {
                        // Only treat `#pragma pack(1)` as byte-packed; pack(4)/pack(8) still inserts alignment padding.
                        const std::string align_val = extract_const_expr_value(child);
                        if (align_val == "8") { // Clang stores MaxFieldAlignmentAttr in bits (8 bits == 1 byte)
                            st.is_packed = true;
                        }
                    } else if (ckind == "FieldDecl") {
                        FieldIR fld;
                        fld.name = get_string_or(child, "name");
                        if (const auto* fty = child.find("type"); fty && fty->is_object()) {
                            fld.type = get_string_or(*fty, "qualType");
                            fld.desugared_type = get_string_or(*fty, "desugaredQualType", fld.type);
                        }
                        if (const auto* bf = child.find("isBitfield"); bf && bf->is_bool() && bf->as_bool()) {
                            fld.is_bitfield = true;
                            const std::string bw_str = extract_const_expr_value(child);
                            if (!bw_str.empty()) {
                                try {
                                    const long long bw = std::stoll(bw_str, nullptr, 0);
                                    if (bw > 0 && bw <= 64) {
                                        fld.bit_width = static_cast<size_t>(bw);
                                    }
                                } catch (...) {
                                }
                            }
                        }
                        st.fields.push_back(std::move(fld));
                    }
                }
            }
            ir.structs.push_back(std::move(st));
        }
    }

    if (in_scope && kind == "EnumDecl") {
        EnumIR en;
        en.name = get_string_or(node, "name", "(anonymous)");
        en.file = current_file;
        if (const auto* loc = node.find("loc"); loc && loc->is_object()) {
            en.line = get_uint_or(*loc, "line");
        }
        if (const auto* inner = node.find("inner"); inner && inner->is_array()) {
            int64_t next_auto = 0;
            for (const auto& child : inner->as_array()) {
                if (get_string_or(child, "kind") == "EnumConstantDecl") {
                    EnumConstIR ec;
                    ec.name = get_string_or(child, "name");
                    ec.value = extract_const_expr_value(child);
                    if (ec.value.empty()) {
                        ec.value = std::to_string(next_auto);
                    } else {
                        try {
                            next_auto = std::stoll(ec.value, nullptr, 0);
                        } catch (...) {
                        }
                    }
                    ++next_auto;
                    en.constants.push_back(std::move(ec));
                }
            }
        }
        if (!en.constants.empty()) {
            ir.enums.push_back(std::move(en));
        }
    }

    if (const auto* inner = node.find("inner"); inner && inner->is_array()) {
        for (const auto& child : inner->as_array()) {
            walk_ast(child, target_file, symbol_filter, current_file, ir);
        }
    }
}

std::vector<std::string> split_shell_tokens(std::string_view cmd) {
    std::vector<std::string> out;
    std::string cur;
    bool in_single = false;
    bool in_double = false;
    for (size_t i = 0; i < cmd.size(); ++i) {
        char c = cmd[i];
        if (in_single) {
            if (c == '\'')
                in_single = false;
            else
                cur.push_back(c);
        } else if (in_double) {
            if (c == '"')
                in_double = false;
            else if (c == '\\' && i + 1 < cmd.size())
                cur.push_back(cmd[++i]);
            else
                cur.push_back(c);
        } else {
            if (c == '\'')
                in_single = true;
            else if (c == '"')
                in_double = true;
            else if (c == '\\' && i + 1 < cmd.size())
                cur.push_back(cmd[++i]);
            else if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                if (!cur.empty()) {
                    out.push_back(std::move(cur));
                    cur.clear();
                }
            } else {
                cur.push_back(c);
            }
        }
    }
    if (!cur.empty())
        out.push_back(std::move(cur));
    return out;
}

bool is_cpp_source(const std::string& path) {
    const auto ext = std::filesystem::path(path).extension().string();
    return ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".hpp" || ext == ".hh" || ext == ".hxx";
}

// Collapse `CompoundStmt` bodies while streaming `clang -ast-dump=json`.
class CompoundStmtStripper {
  public:
    void feed(std::string_view chunk) {
        pending_.append(chunk);
        size_t start = 0;
        for (;;) {
            const size_t nl = pending_.find('\n', start);
            if (nl == std::string::npos) {
                break;
            }
            process_line(std::string_view(pending_.data() + start, nl - start));
            start = nl + 1;
        }
        if (start > 0) {
            pending_.erase(0, start);
        }
    }

    void finish() {
        if (!pending_.empty()) {
            process_line(pending_);
            pending_.clear();
        }
    }

    std::string& output() noexcept { return out_; }

  private:
    std::string pending_;
    std::string out_;
    int depth_ = 0;
    bool in_str_ = false;
    bool esc_ = false;
    int skip_until_depth_ = -1;

    void advance_json_state(std::string_view line) noexcept {
        for (char c : line) {
            if (in_str_) {
                if (esc_) {
                    esc_ = false;
                } else if (c == '\\') {
                    esc_ = true;
                } else if (c == '"') {
                    in_str_ = false;
                }
            } else {
                if (c == '"') {
                    in_str_ = true;
                } else if (c == '{') {
                    ++depth_;
                } else if (c == '}') {
                    --depth_;
                }
            }
        }
    }

    void process_line(std::string_view line) {
        if (skip_until_depth_ >= 0) {
            advance_json_state(line);
            if (depth_ < skip_until_depth_) {
                out_.append(line);
                out_.push_back('\n');
                skip_until_depth_ = -1;
            }
            return;
        }

        const bool is_compound_kind = (line.find("\"kind\": \"CompoundStmt\"") != std::string_view::npos);
        advance_json_state(line);
        if (is_compound_kind && !in_str_ && depth_ > 0) {
            std::string_view trimmed = line;
            while (!trimmed.empty() && (trimmed.back() == '\r' || trimmed.back() == ' ')) {
                trimmed.remove_suffix(1);
            }
            if (!trimmed.empty() && trimmed.back() == ',') {
                trimmed.remove_suffix(1);
            }
            out_.append(trimmed);
            out_.push_back('\n');
            skip_until_depth_ = depth_;
            return;
        }

        out_.append(line);
        out_.push_back('\n');
    }
};

} // namespace

std::vector<std::string> load_compile_db_flags(const std::string& compile_db_path, const std::string& source_file) {
    std::ifstream ifs(compile_db_path);
    if (!ifs) {
        throw std::runtime_error("cannot open compile_commands.json: " + compile_db_path);
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    Json db = Json::parse(oss.str());
    if (!db.is_array()) {
        throw std::runtime_error("compile_commands.json root must be a JSON array");
    }

    namespace fs = std::filesystem;
    std::error_code ec;
    const auto target_canon = fs::weakly_canonical(source_file, ec);
    const auto target_fname = fs::path(source_file).filename();

    const Json* matched = nullptr;
    for (const auto& entry : db.as_array()) {
        if (!entry.is_object())
            continue;
        const std::string f = get_string_or(entry, "file");
        const std::string dir = get_string_or(entry, "directory");
        if (f.empty())
            continue;
        fs::path fp(f);
        if (fp.is_relative() && !dir.empty()) {
            fp = fs::path(dir) / fp;
        }
        if (fs::weakly_canonical(fp, ec) == target_canon) {
            matched = &entry;
            break;
        }
        if (!matched && fp.filename() == target_fname) {
            matched = &entry;
        }
    }
    if (!matched) {
        return {};
    }

    std::vector<std::string> tokens;
    if (const auto* args = matched->find("arguments"); args && args->is_array()) {
        for (const auto& a : args->as_array()) {
            if (a.is_string())
                tokens.push_back(a.as_string());
        }
    } else if (const auto* cmd = matched->find("command"); cmd && cmd->is_string()) {
        tokens = split_shell_tokens(cmd->as_string());
    }

    const std::string dir = get_string_or(*matched, "directory");
    auto resolve_inc = [&](const std::string& p) -> std::string {
        fs::path ip(p);
        if (ip.is_relative() && !dir.empty()) {
            return (fs::path(dir) / ip).lexically_normal().string();
        }
        return p;
    };

    std::vector<std::string> flags;
    for (size_t i = 1; i < tokens.size(); ++i) {
        const std::string& t = tokens[i];
        if (t == "-I" || t == "-isystem" || t == "-iquote" || t == "-include") {
            if (i + 1 < tokens.size()) {
                flags.push_back(t);
                flags.push_back(resolve_inc(tokens[++i]));
            }
        } else if (t.rfind("-I", 0) == 0 && t.size() > 2) {
            flags.push_back("-I" + resolve_inc(t.substr(2)));
        } else if (t == "-D" || t == "-U") {
            if (i + 1 < tokens.size()) {
                flags.push_back(t);
                flags.push_back(tokens[++i]);
            }
        } else if ((t.rfind("-D", 0) == 0 && t.size() > 2) || (t.rfind("-U", 0) == 0 && t.size() > 2) ||
                   t.rfind("-std=", 0) == 0) {
            flags.push_back(t);
        }
    }
    return flags;
}

Json ProtocolIR::to_json() const {
    Json root = Json::object();
    root["source_file"] = source_file;

    Json fns = Json::array();
    for (const auto& fn : functions) {
        Json o = Json::object();
        o["name"] = fn.name;
        o["signature"] = fn.signature;
        o["file"] = fn.file;
        o["line"] = fn.line;
        o["buffer_entry_heuristic"] = fn.looks_like_buffer_entry;
        Json parr = Json::array();
        for (const auto& p : fn.params) {
            Json po = Json::object();
            po["name"] = p.name;
            po["type"] = p.type;
            po["desugared_type"] = p.desugared_type;
            parr.as_array().push_back(std::move(po));
        }
        o["params"] = std::move(parr);
        fns.as_array().push_back(std::move(o));
    }
    root["functions"] = std::move(fns);

    Json sts = Json::array();
    for (const auto& st : structs) {
        Json o = Json::object();
        o["name"] = st.name;
        o["tag"] = st.tag;
        o["file"] = st.file;
        o["line"] = st.line;
        o["packed"] = st.is_packed;
        Json farr = Json::array();
        for (const auto& f : st.fields) {
            Json fo = Json::object();
            fo["name"] = f.name;
            fo["type"] = f.type;
            fo["desugared_type"] = f.desugared_type;
            if (f.is_bitfield) {
                fo["is_bitfield"] = true;
                fo["bit_width"] = f.bit_width;
            }
            farr.as_array().push_back(std::move(fo));
        }
        o["fields"] = std::move(farr);
        sts.as_array().push_back(std::move(o));
    }
    root["structs"] = std::move(sts);

    Json ens = Json::array();
    for (const auto& en : enums) {
        Json o = Json::object();
        o["name"] = en.name;
        o["file"] = en.file;
        o["line"] = en.line;
        Json carr = Json::array();
        for (const auto& c : en.constants) {
            Json co = Json::object();
            co["name"] = c.name;
            co["value"] = c.value;
            carr.as_array().push_back(std::move(co));
        }
        o["constants"] = std::move(carr);
        ens.as_array().push_back(std::move(o));
    }
    root["enums"] = std::move(ens);
    return root;
}

ProtocolIR extract_protocol_ir_from_ast(const Json& ast_json, const std::string& source_file,
                                        const std::string& symbol_filter) {
    ProtocolIR ir;
    ir.source_file = source_file;
    std::string current_file;
    walk_ast(ast_json, source_file, symbol_filter, current_file, ir);
    return ir;
}

ProtocolIR extract_protocol_ir(const std::string& source_file, const std::string& symbol_filter,
                               const std::vector<std::string>& extra_clang_args, const std::string& compile_db_path) {
    const bool cpp = is_cpp_source(source_file);
    const char* env_cc = std::getenv(cpp ? "MUTFORGE_CLANGXX" : "MUTFORGE_CLANG");
    const std::string compiler = (env_cc && *env_cc) ? std::string(env_cc) : std::string(cpp ? "clang++" : "clang");
    std::vector<std::string> argv = {compiler, "-Xclang", "-ast-dump=json", "-fsyntax-only"};
    if (!compile_db_path.empty()) {
        for (const auto& a : load_compile_db_flags(compile_db_path, source_file)) {
            argv.push_back(a);
        }
    }
    for (const auto& a : extra_clang_args) {
        argv.push_back(a);
    }
    argv.push_back(source_file);

    CompoundStmtStripper stripper;
    auto proc = run_process(argv, {}, 60, false, false, [&](std::string_view chunk) { stripper.feed(chunk); });
    stripper.finish();
    if (proc.exit_code != 0) {
        std::string msg = "clang AST dump failed with exit code " + std::to_string(proc.exit_code);
        if (!proc.stderr_output.empty()) {
            msg += ": " + proc.stderr_output.substr(0, 400);
        }
        throw std::runtime_error(msg);
    }
    return extract_protocol_ir_from_ast(Json::parse(stripper.output()), source_file, symbol_filter);
}

} // namespace mutforge
