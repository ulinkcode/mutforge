#pragma once

#include <mutforge/json.hpp>

#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>

namespace mutforge::internal {

// Atomically writes the per-PID JSON handshake expected by `mutforge fuzz` / `bench`.
// Returns true if no handshake was requested or if it was committed successfully.
inline bool write_handshake_if_requested(const std::string& spec_name, const std::string& spec_sha256,
                                         const char* log_tag, bool exit_on_error) {
    const char* hs_path = std::getenv("MUTFORGE_HANDSHAKE_FILE");
    if (!hs_path || !*hs_path) {
        return true;
    }
    const char* nonce = std::getenv("MUTFORGE_HANDSHAKE_NONCE");
    const long pid = static_cast<long>(getpid());

    Json obj = Json::object();
    obj["ready"] = true;
    obj["hash_algorithm"] = "sha256";
    obj["nonce"] = nonce ? std::string(nonce) : std::string();
    obj["spec_sha256"] = spec_sha256;
    obj["spec_name"] = spec_name;
    obj["pid"] = static_cast<int64_t>(pid);

    auto fail = [&](const char* msg) -> bool {
        std::fprintf(stderr, "%s fatal: %s '%s'\n", log_tag, msg, hs_path);
        std::fflush(stderr);
        if (exit_on_error) {
            std::_Exit(2);
        }
        return false;
    };

    // Per-PID staging filename prevents concurrent -jobs/-workers processes from racing on a shared .tmp file.
    const std::string tmp_path = std::string(hs_path) + ".tmp." + std::to_string(pid);
    {
        std::ofstream ofs(tmp_path, std::ios::trunc);
        if (!ofs) {
            return fail("failed to write MUTFORGE_HANDSHAKE_FILE");
        }
        ofs << obj.dump() << "\n";
        ofs.flush();
        if (!ofs) {
            std::remove(tmp_path.c_str());
            return fail("failed to flush MUTFORGE_HANDSHAKE_FILE");
        }
    }
    if (std::rename(tmp_path.c_str(), hs_path) != 0) {
        std::remove(tmp_path.c_str());
        return fail("failed to commit MUTFORGE_HANDSHAKE_FILE");
    }
    return true;
}

} // namespace mutforge::internal
