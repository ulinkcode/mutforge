#include "cli_common.hpp"

#include <mutforge/json.hpp>
#include <mutforge/process.hpp>

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <optional>
#include <unistd.h>
#include <vector>

namespace mutforge::cli {

namespace {

void print_setup_help() {
    std::cout << "Usage: mutforge setup <subcommand> [args...]\n\n"
              << "Build helpers, project scaffolding, and toolchain diagnostics.\n\n"
              << "Subcommands:\n"
              << "  build <srcs...> -o <out>  Compile a LibFuzzer/AFL++ harness with MutForge in 1 line\n"
              << "  init                      Scaffold a dual-mode LibFuzzer/AFL++ project\n"
              << "  doctor                    Diagnose compilers, LLVM tools, AFL++, libs, and specs\n";
}

std::optional<fs::path> find_static_lib(std::string_view name) {
    const fs::path exe_dir = get_executable_dir();
    const std::vector<fs::path> candidates = {
        exe_dir / name,
        exe_dir / ".." / "lib" / name,
        exe_dir / ".." / "lib64" / name,
    };
    for (const auto& c : candidates) {
        std::error_code ec;
        if (fs::exists(c, ec) && fs::is_regular_file(c, ec)) {
            return fs::absolute(c).lexically_normal();
        }
    }
    return std::nullopt;
}

std::optional<fs::path> find_include_dir() {
    const fs::path exe_dir = get_executable_dir();
    std::vector<fs::path> candidates = {
        exe_dir / ".." / "include",
    };
#ifdef MUTFORGE_SOURCE_DIR
    candidates.emplace_back(fs::path(MUTFORGE_SOURCE_DIR) / "include");
#endif
    for (const auto& c : candidates) {
        std::error_code ec;
        if (fs::exists(c / "mutforge" / "mutator.hpp", ec)) {
            return fs::absolute(c).lexically_normal();
        }
    }
    return std::nullopt;
}

bool tool_available(const std::string& name, std::string& out_ver, bool use_help_subcmd = false) {
    const std::vector<std::string> argv = use_help_subcmd ? std::vector<std::string>{name, "show", "--help"}
                                                          : std::vector<std::string>{name, "--version"};
    auto res = run_process(argv, {}, 5, true, false);
    if (res.launch_failed) {
        out_ver.clear();
        return false;
    }
    const size_t nl = res.output.find('\n');
    out_ver = trim_copy(nl == std::string::npos ? res.output : res.output.substr(0, nl));
    return res.exit_code == 0;
}

bool probe_libfuzzer_support(const std::string& cxx) {
    const std::string tmpl = (fs::temp_directory_path() / "mf_probe_lf_XXXXXX").string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    const int fd = ::mkstemp(buf.data());
    if (fd < 0) {
        return false;
    }
    ::close(fd);
    const fs::path src = std::string(buf.data()) + ".cpp";
    const fs::path out = std::string(buf.data()) + ".bin";
    std::error_code ec;
    fs::remove(buf.data(), ec);
    write_text_file(src, "#include <cstddef>\n#include <cstdint>\n"
                         "extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t*, size_t) { return 0; }\n");
    auto res =
        run_process({cxx, "-std=c++20", "-fsanitize=fuzzer", src.string(), "-o", out.string()}, {}, 15, true, false);
    fs::remove(src, ec);
    fs::remove(out, ec);
    return !res.launch_failed && res.exit_code == 0;
}

bool is_c_source(std::string_view path) noexcept { return path.size() >= 2 && path.substr(path.size() - 2) == ".c"; }

int cmd_setup_build(const std::vector<std::string>& args) {
    if (has_help_flag(args)) {
        std::cout << "Usage: mutforge setup build <src1.cpp> [src2.c ...] -o <out_bin> [options] [-- <flags>]\n\n"
                  << "Compile a fuzz harness linked with mutforge::fuzzer_rt (LibFuzzer) or AFL++ in 1 command.\n\n"
                  << "Options:\n"
                  << "  -o, --out <bin>           Output binary path (required)\n"
                  << "  --engine <name>           libfuzzer (default) or aflpp\n"
                  << "  --no-cov                  Disable -fprofile-instr-generate -fcoverage-mapping\n"
                  << "  --no-asan                 Disable ASan/UBSan instrumentation\n"
                  << "  --                        Forward remaining flags directly to compiler\n";
        return 0;
    }
    std::vector<std::string> sources;
    std::vector<std::string> extra_flags;
    std::string out_bin;
    std::string engine = "libfuzzer";
    bool with_cov = true;
    bool with_asan = true;
    bool force_json = false;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--") {
            for (size_t j = i + 1; j < args.size(); ++j) {
                extra_flags.push_back(args[j]);
            }
            break;
        }
        if (args[i] == "-o" || args[i] == "--out") {
            out_bin = require_value(args, i, args[i]);
        } else if (args[i] == "--engine") {
            engine = to_lower_copy(require_value(args, i, "--engine"));
            if (engine != "libfuzzer" && engine != "aflpp") {
                throw CliUsageError("--engine must be 'libfuzzer' or 'aflpp'");
            }
        } else if (args[i] == "--no-cov") {
            with_cov = false;
        } else if (args[i] == "--no-asan") {
            with_asan = false;
        } else if (args[i] == "--json") {
            force_json = true;
        } else if (!args[i].empty() && args[i][0] == '-') {
            extra_flags.push_back(args[i]);
        } else {
            sources.push_back(args[i]);
        }
    }
    if (sources.empty() || out_bin.empty()) {
        throw CliUsageError("setup build requires <sources...> and -o <out_bin>");
    }

    std::vector<fs::path> temp_objs;
    struct ObjCleanup {
        std::vector<fs::path>& objs;
        ~ObjCleanup() {
            std::error_code ec;
            for (const auto& o : objs) {
                fs::remove(o, ec);
            }
        }
    } cleanup{temp_objs};

    std::vector<std::string> link_inputs;
    std::vector<std::string> argv;
    std::vector<std::pair<std::string, std::string>> env;
    if (engine == "libfuzzer") {
        const std::string cc = read_env_or("MUTFORGE_CLANG", "clang");
        const std::string cxx = read_env_or("MUTFORGE_CLANGXX", "clang++");
        std::string san = "fuzzer";
        if (with_asan) {
            san += ",address,undefined";
        }
        auto inc = find_include_dir();
        for (const auto& s : sources) {
            if (is_c_source(s)) {
                const std::string tmpl = (fs::temp_directory_path() / "mf_obj_XXXXXX").string();
                std::vector<char> tbuf(tmpl.begin(), tmpl.end());
                tbuf.push_back('\0');
                const int fd = ::mkstemp(tbuf.data());
                if (fd < 0) {
                    throw std::runtime_error("mkstemp failed for C object compilation");
                }
                ::close(fd);
                std::error_code ec;
                fs::remove(tbuf.data(), ec);
                const fs::path obj = std::string(tbuf.data()) + ".o";
                temp_objs.push_back(obj);
                std::vector<std::string> c_argv = {cc, "-c", "-g", "-O1", "-fsanitize=" + san};
                if (with_cov) {
                    c_argv.push_back("-fprofile-instr-generate");
                    c_argv.push_back("-fcoverage-mapping");
                }
                if (inc) {
                    c_argv.push_back("-I" + inc->string());
                }
                c_argv.push_back(s);
                for (const auto& f : extra_flags) {
                    c_argv.push_back(f);
                }
                c_argv.push_back("-o");
                c_argv.push_back(obj.string());
                auto cres = run_process(c_argv, env, 120, true, false);
                if (cres.launch_failed || cres.exit_code != 0) {
                    std::cerr << (cres.launch_failed ? ("mutforge setup build: " + cres.launch_error + "\n")
                                                     : cres.output);
                    return cres.launch_failed ? 1 : cres.exit_code;
                }
                link_inputs.push_back(obj.string());
            } else {
                link_inputs.push_back(s);
            }
        }
        argv.push_back(cxx);
        argv.push_back("-std=c++20");
        argv.push_back("-g");
        argv.push_back("-O1");
        argv.push_back("-fsanitize=" + san);
        if (with_cov) {
            argv.push_back("-fprofile-instr-generate");
            argv.push_back("-fcoverage-mapping");
        }
        if (inc) {
            argv.push_back("-I" + inc->string());
        }
        for (const auto& li : link_inputs) {
            argv.push_back(li);
        }
        for (const auto& f : extra_flags) {
            argv.push_back(f);
        }
        auto rt = find_static_lib("libmutforge_fuzzer_rt.a");
        auto eng = find_static_lib("libmutforge_engine.a");
        if (!rt || !eng) {
            throw std::runtime_error(
                "cannot locate libmutforge_fuzzer_rt.a / libmutforge_engine.a next to mutforge binary");
        }
#ifdef __APPLE__
        argv.push_back("-Wl,-u,_LLVMFuzzerCustomMutator");
        argv.push_back("-Wl,-u,_LLVMFuzzerCustomCrossOver");
#else
        argv.push_back("-Wl,-u,LLVMFuzzerCustomMutator");
        argv.push_back("-Wl,-u,LLVMFuzzerCustomCrossOver");
#endif
        argv.push_back(rt->string());
        argv.push_back(eng->string());
        argv.push_back("-o");
        argv.push_back(out_bin);
    } else {
        if (with_asan) {
            env.emplace_back("AFL_USE_ASAN", "1");
            env.emplace_back("AFL_USE_UBSAN", "1");
        }
        auto inc = find_include_dir();
        for (const auto& s : sources) {
            if (is_c_source(s)) {
                const std::string tmpl = (fs::temp_directory_path() / "mf_obj_XXXXXX").string();
                std::vector<char> tbuf(tmpl.begin(), tmpl.end());
                tbuf.push_back('\0');
                const int fd = ::mkstemp(tbuf.data());
                if (fd < 0) {
                    throw std::runtime_error("mkstemp failed for C object compilation");
                }
                ::close(fd);
                std::error_code ec;
                fs::remove(tbuf.data(), ec);
                const fs::path obj = std::string(tbuf.data()) + ".o";
                temp_objs.push_back(obj);
                std::vector<std::string> c_argv = {"afl-clang-fast", "-c", "-g", "-O1"};
                if (inc) {
                    c_argv.push_back("-I" + inc->string());
                }
                c_argv.push_back(s);
                for (const auto& f : extra_flags) {
                    c_argv.push_back(f);
                }
                c_argv.push_back("-o");
                c_argv.push_back(obj.string());
                auto cres = run_process(c_argv, env, 120, true, false);
                if (cres.launch_failed || cres.exit_code != 0) {
                    std::cerr << (cres.launch_failed ? ("mutforge setup build: " + cres.launch_error + "\n")
                                                     : cres.output);
                    return cres.launch_failed ? 1 : cres.exit_code;
                }
                link_inputs.push_back(obj.string());
            } else {
                link_inputs.push_back(s);
            }
        }
        argv.push_back("afl-clang-fast++");
        argv.push_back("-std=c++20");
        argv.push_back("-DMUTFORGE_AFL_STANDALONE");
        argv.push_back("-g");
        argv.push_back("-O1");
        if (inc) {
            argv.push_back("-I" + inc->string());
        }
        for (const auto& li : link_inputs) {
            argv.push_back(li);
        }
        for (const auto& f : extra_flags) {
            argv.push_back(f);
        }
        argv.push_back("-o");
        argv.push_back(out_bin);
    }

    auto res = run_process(argv, env, 120, true, false);
    if (res.launch_failed) {
        std::cerr << "mutforge setup build: " << res.launch_error << "\n";
        return 1;
    }
    if (res.exit_code != 0) {
        std::cerr << res.output;
        return res.exit_code;
    }
    if (force_json) {
        Json j = Json::object();
        j["ok"] = true;
        j["engine"] = engine;
        j["out_bin"] = out_bin;
        std::cout << j.dump(2) << "\n";
    } else {
        std::cout << "Built " << engine << " target: " << out_bin << "\n";
    }
    return 0;
}

int cmd_setup_doctor(const std::vector<std::string>& args) {
    bool force_json = false;
    for (const auto& a : args) {
        if (a == "-h" || a == "--help") {
            std::cout << "Usage: mutforge setup doctor [--json]\n";
            return 0;
        }
        if (a == "--json") {
            force_json = true;
        } else {
            throw CliUsageError("unknown option for setup doctor: " + a);
        }
    }

    Json tools = Json::object();
    std::vector<std::pair<std::string, std::string>> checks = {
        {"clang", read_env_or("MUTFORGE_CLANG", "clang")},
        {"clang++", read_env_or("MUTFORGE_CLANGXX", "clang++")},
        {"llvm-cov", read_env_or("MUTFORGE_LLVM_COV", "llvm-cov")},
        {"llvm-profdata", read_env_or("MUTFORGE_LLVM_PROFDATA", "llvm-profdata")},
        {"afl-fuzz", "afl-fuzz"},
        {"python3", "python3"},
    };
    for (const auto& [label, bin] : checks) {
        std::string ver;
        const bool ok = tool_available(bin, ver, label == "llvm-profdata");
        Json tj = Json::object();
        tj["available"] = ok;
        tj["version"] = ver;
        tools[label] = std::move(tj);
    }
    const bool libfuzzer_ok = tools.at("clang++").at("available").as_bool() &&
                              probe_libfuzzer_support(read_env_or("MUTFORGE_CLANGXX", "clang++"));

    const auto rt_lib = find_static_lib("libmutforge_fuzzer_rt.a");
    const auto eng_lib = find_static_lib("libmutforge_engine.a");
    const auto afl_so = find_static_lib("libmutforge_afl.so").has_value() ? find_static_lib("libmutforge_afl.so")
                                                                          : find_static_lib("libmutforge_afl.dylib");
    const auto specs = list_builtin_specs();

    bool is_wsl = false;
    {
        std::ifstream ifs("/proc/version");
        std::string line;
        if (std::getline(ifs, line)) {
            const std::string low = to_lower_copy(line);
            is_wsl = low.find("microsoft") != std::string::npos || low.find("wsl") != std::string::npos;
        }
    }

    Json root = Json::object();
    root["exe_dir"] = get_executable_dir().string();
    root["fuzzer_rt_found"] = rt_lib.has_value();
    root["engine_lib_found"] = eng_lib.has_value();
    root["afl_plugin_found"] = afl_so.has_value();
    root["builtin_specs_count"] = static_cast<uint64_t>(specs.size());
    root["is_wsl"] = is_wsl;
    root["libfuzzer_supported"] = libfuzzer_ok;
    root["tools"] = tools;

    if (force_json || !is_stdout_tty()) {
        std::cout << root.dump(2) << "\n";
        return 0;
    }

    std::cout << "MutForge Doctor\n"
              << "  exe_dir        : " << get_executable_dir().string() << "\n"
              << "  fuzzer_rt.a    : " << (rt_lib ? rt_lib->string() : "MISSING") << "\n"
              << "  engine.a       : " << (eng_lib ? eng_lib->string() : "MISSING") << "\n"
              << "  afl plugin     : " << (afl_so ? afl_so->string() : "MISSING") << "\n"
              << "  built-in specs : " << specs.size() << "\n";
    for (const auto& [label, bin] : checks) {
        (void)bin;
        const auto& tj = tools.at(label);
        std::cout << "  " << label << " : "
                  << (tj.at("available").as_bool() ? ("OK (" + tj.at("version").as_string() + ")") : "not found")
                  << "\n";
    }
    std::cout << "  libfuzzer      : "
              << (libfuzzer_ok ? "OK" : "NOT SUPPORTED (install Homebrew LLVM on macOS and set MUTFORGE_CLANGXX)")
              << "\n";
    if (is_wsl) {
        std::cout
            << "  note           : WSL2 detected; wrap standalone ASan binaries with `setarch x86_64 -R` if needed\n";
    }
    return 0;
}

} // namespace

int cmd_setup(const std::vector<std::string>& args) {
    if (args.empty() || has_help_flag({args[0]})) {
        print_setup_help();
        return args.empty() ? 2 : 0;
    }
    const std::string sub = args[0];
    std::vector<std::string> rest(args.begin() + 1, args.end());
    if (sub == "build") {
        return cmd_setup_build(rest);
    }
    if (sub == "init") {
        return cmd_init(rest);
    }
    if (sub == "doctor") {
        return cmd_setup_doctor(rest);
    }
    throw CliUsageError("unknown setup subcommand: " + sub + " (see `mutforge setup --help`)");
}

} // namespace mutforge::cli
