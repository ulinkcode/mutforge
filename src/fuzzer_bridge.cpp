#include "handshake_internal.hpp"
#include <mutforge/checksum.hpp>
#include <mutforge/json.hpp>
#include <mutforge/mutator.hpp>

#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>

extern "C" size_t LLVMFuzzerMutate(uint8_t* Data, size_t Size, size_t MaxSize);

namespace {

const mutforge::StructureMutator* get_mutator() {
    static std::unique_ptr<mutforge::StructureMutator> instance = []() -> std::unique_ptr<mutforge::StructureMutator> {
        const char* spec_path = std::getenv("MUTFORGE_SPEC");
        if (!spec_path || !*spec_path) {
            return nullptr;
        }
        try {
            const std::string spec_sha256 = mutforge::sha256_file_hex(spec_path);
            auto spec = mutforge::FrameSpec::load_file(spec_path);
            const std::string spec_name = spec.name;
            auto mut = std::make_unique<mutforge::StructureMutator>(std::move(spec),
                                                                    mutforge::mutator_config_from_env_strict());
            (void)mutforge::internal::write_handshake_if_requested(spec_name, spec_sha256, "[mutforge_rt]", true);
            return mut;
        } catch (const std::exception& e) {
            // Fail closed: never silently degrade to raw byte mutation when MUTFORGE_SPEC is explicitly configured.
            std::fprintf(stderr, "[mutforge_rt] fatal: failed to load MUTFORGE_SPEC '%s': %s\n", spec_path, e.what());
            std::fflush(stderr);
            std::_Exit(2);
        }
    }();
    return instance.get();
}

// Validate and load MUTFORGE_SPEC eagerly at process startup when configured, so even short runs fail closed
// immediately rather than silently executing without structure-aware mutation.
struct EagerSpecLoader {
    EagerSpecLoader() {
        if (const char* spec_path = std::getenv("MUTFORGE_SPEC"); spec_path && *spec_path) {
            (void)get_mutator();
        }
    }
};

const EagerSpecLoader kEagerSpecLoader{};

} // namespace

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* Data, size_t Size, size_t MaxSize, unsigned int Seed) {
    if (const auto* m = get_mutator()) {
        return m->mutate(Data, Size, MaxSize, Seed, &LLVMFuzzerMutate);
    }
    return LLVMFuzzerMutate(Data, Size, MaxSize);
}

extern "C" size_t LLVMFuzzerCustomCrossOver(const uint8_t* Data1, size_t Size1, const uint8_t* Data2, size_t Size2,
                                            uint8_t* Out, size_t MaxOutSize, unsigned int Seed) {
    if (const auto* m = get_mutator()) {
        return m->crossover({Data1, Size1}, {Data2, Size2}, Out, MaxOutSize, Seed);
    }
    return 0;
}
