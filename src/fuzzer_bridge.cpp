#include <mutforge/json.hpp>
#include <mutforge/mutator.hpp>

#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>

extern "C" size_t LLVMFuzzerMutate(uint8_t* Data, size_t Size, size_t MaxSize);

namespace {

std::string fnv1a_file_hex(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        return "";
    }
    uint64_t h = 14695981039346656037ULL;
    char buf[4096];
    while (ifs.read(buf, sizeof(buf)) || ifs.gcount() > 0) {
        const std::streamsize n = ifs.gcount();
        for (std::streamsize i = 0; i < n; ++i) {
            h ^= static_cast<unsigned char>(buf[i]);
            h *= 1099511628211ULL;
        }
    }
    char hex[17];
    std::snprintf(hex, sizeof(hex), "%016llx", static_cast<unsigned long long>(h));
    return std::string(hex);
}

void write_handshake_if_requested(const std::string& spec_name, const std::string& spec_hash) {
    const char* hs_path = std::getenv("MUTFORGE_HANDSHAKE_FILE");
    if (!hs_path || !*hs_path) {
        return;
    }
    const char* nonce = std::getenv("MUTFORGE_HANDSHAKE_NONCE");

    mutforge::Json obj = mutforge::Json::object();
    obj["ready"] = true;
    obj["nonce"] = nonce ? std::string(nonce) : std::string();
    obj["spec_hash"] = spec_hash;
    obj["spec_name"] = spec_name;
    obj["pid"] = static_cast<int64_t>(getpid());

    const std::string tmp_path = std::string(hs_path) + ".tmp";
    {
        std::ofstream ofs(tmp_path, std::ios::trunc);
        if (!ofs) {
            std::fprintf(stderr, "[mutforge_rt] fatal: failed to write MUTFORGE_HANDSHAKE_FILE '%s'\n", hs_path);
            std::fflush(stderr);
            std::_Exit(2);
        }
        ofs << obj.dump() << "\n";
        ofs.flush();
        if (!ofs) {
            std::fprintf(stderr, "[mutforge_rt] fatal: failed to flush MUTFORGE_HANDSHAKE_FILE '%s'\n", hs_path);
            std::fflush(stderr);
            std::_Exit(2);
        }
    }
    if (std::rename(tmp_path.c_str(), hs_path) != 0) {
        std::fprintf(stderr, "[mutforge_rt] fatal: failed to commit MUTFORGE_HANDSHAKE_FILE '%s'\n", hs_path);
        std::fflush(stderr);
        std::_Exit(2);
    }
}

const mutforge::StructureMutator* get_mutator() {
    static std::unique_ptr<mutforge::StructureMutator> instance = []() -> std::unique_ptr<mutforge::StructureMutator> {
        const char* spec_path = std::getenv("MUTFORGE_SPEC");
        if (!spec_path || !*spec_path) {
            return nullptr;
        }
        try {
            const std::string spec_hash = fnv1a_file_hex(spec_path);
            auto spec = mutforge::FrameSpec::load_file(spec_path);
            const std::string spec_name = spec.name;
            auto mut =
                std::make_unique<mutforge::StructureMutator>(std::move(spec), mutforge::mutator_config_from_env());
            write_handshake_if_requested(spec_name, spec_hash);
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
