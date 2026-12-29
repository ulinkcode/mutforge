#include "cli/cli_common.hpp"

#include <iostream>
#include <string>
#include <vector>

#ifndef MUTFORGE_VERSION
#define MUTFORGE_VERSION "0.8.0"
#endif

namespace {

void print_usage() {
    std::cout << "MutForge v" << MUTFORGE_VERSION
              << " - Zero-dependency C++20 structure-aware mutator & sanitizer crash prover\n\n"
              << "Usage:\n"
              << "  mutforge <command> --help\n\n"
              << "Core Commands:\n"
              << "  mutate   Zero-config structure-aware mutations from samples/.pcap (--exec)\n"
              << "  fuzz     Run LibFuzzer/AFL++ campaign with built-in/custom spec & --evolve (alias: run)\n"
              << "  prove    Reproduce, minimize & bundle any C/C++ crash (argv[1], --stdin, -- @@)\n"
              << "  verify   Verify patch fixes PoC with zero --corpus regressions (alias: verify-patch)\n"
              << "  spec     Manage specs: list | infer | validate | inspect | repair | seed | scan | check-all\n"
              << "  setup    Toolchain helpers: build | init | doctor\n\n"
              << "Compat Aliases (prefer `spec *` / `setup *` / `verify`):\n"
              << "  frontier, bench, init, extract, draft, dict, validate, inspect, seed\n";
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
        // Core 6 verbs (+ intuitive aliases)
        if (cmd == "mutate") {
            return cmd_mutate(args);
        }
        if (cmd == "fuzz" || cmd == "run") {
            return cmd_fuzz(args);
        }
        if (cmd == "prove") {
            return cmd_prove(args);
        }
        if (cmd == "verify" || cmd == "verify-patch") {
            return cmd_verify_patch(args);
        }
        if (cmd == "spec") {
            return cmd_spec(args);
        }
        if (cmd == "setup") {
            return cmd_setup(args);
        }
        // Analysis & backward-compatible legacy aliases
        if (cmd == "frontier") {
            return cmd_frontier(args);
        }
        if (cmd == "bench") {
            return cmd_bench(args);
        }
        if (cmd == "init") {
            return cmd_init(args);
        }
        if (cmd == "extract") {
            return cmd_extract(args);
        }
        if (cmd == "draft") {
            return cmd_draft(args);
        }
        if (cmd == "dict") {
            return cmd_dict(args);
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
