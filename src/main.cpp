#include "cli/cli_common.hpp"

#include <iostream>
#include <string>
#include <vector>

#ifndef MUTFORGE_VERSION
#define MUTFORGE_VERSION "0.4.0"
#endif

namespace {

void print_usage() {
    std::cout << "MutForge v" << MUTFORGE_VERSION << " - C++20 Structure-Aware Fuzzing & Crash-Proving Engine\n\n"
              << "Usage:\n"
              << "  mutforge --version\n"
              << "  mutforge <command> --help\n\n"
              << "Commands:\n"
              << "  extract       Extract Clang AST IR (functions, structs, enums) from C/C++ source\n"
              << "  draft         Scaffold an editable FrameSpec skeleton from a C/C++ struct\n"
              << "  validate      Validate FrameSpec schema, self-roundtrip, and optional --sample files\n"
              << "  inspect       Decode a binary sample field-by-field against a FrameSpec\n"
              << "  seed          Generate structured seed inputs into a corpus directory\n"
              << "  fuzz          Run a fail-closed LibFuzzer campaign in an isolated run directory\n"
              << "  frontier      Find stuck coverage frontier branches from llvm-cov profdata\n"
              << "  prove         Reproduce a crash (sanitizer or fatal signal), minimize PoC, emit C harness\n"
              << "  verify-patch  Verify a PoC crashes --before and exits cleanly on --after\n"
              << "  bench         Fair A/B benchmark (identical initial corpus & time budget) of Plain vs MutForge\n";
}

} // namespace

int main(int argc, char** argv) {
    using namespace mutforge::cli;
    try {
        if (argc < 2) {
            print_usage();
            return 2;
        }
        const std::string cmd = argv[1];
        std::vector<std::string> args;
        for (int i = 2; i < argc; ++i) {
            args.emplace_back(argv[i]);
        }

        if (cmd == "-h" || cmd == "--help" || cmd == "help") {
            print_usage();
            return 0;
        }
        if (cmd == "-V" || cmd == "--version" || cmd == "version") {
            std::cout << "mutforge " << MUTFORGE_VERSION << "\n";
            return 0;
        }
        if (cmd == "extract") {
            return cmd_extract(args);
        }
        if (cmd == "draft") {
            return cmd_draft(args);
        }
        if (cmd == "validate") {
            return cmd_validate(args);
        }
        if (cmd == "inspect") {
            return cmd_inspect(args);
        }
        if (cmd == "seed") {
            return cmd_seed(args);
        }
        if (cmd == "fuzz") {
            return cmd_fuzz(args);
        }
        if (cmd == "frontier") {
            return cmd_frontier(args);
        }
        if (cmd == "prove") {
            return cmd_prove(args);
        }
        if (cmd == "verify-patch") {
            return cmd_verify_patch(args);
        }
        if (cmd == "bench") {
            return cmd_bench(args);
        }

        std::cerr << "unknown command: " << cmd << "\n";
        print_usage();
        return 2;
    } catch (const CliUsageError& e) {
        std::cerr << "mutforge usage error: " << e.what() << "\n";
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "mutforge error: " << e.what() << "\n";
        return 1;
    }
}
