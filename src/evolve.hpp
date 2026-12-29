#pragma once

#include <mutforge/cov_frontier.hpp>
#include <mutforge/frame_spec.hpp>
#include <mutforge/mutator.hpp>

#include <string>

namespace mutforge {

struct EvolveArtifacts {
    std::string overlay_json_path;
    std::string dict_path;
    size_t added_tokens = 0;
    size_t added_numbers = 0;
    size_t boosted_fields = 0;
    MutatorOverlay overlay;
};

// Synthesizes an incremental MutatorOverlay JSON and merged .dict file from stuck frontier branches.
[[nodiscard]] EvolveArtifacts synthesize_overlay(const FrameSpec& spec, const FrontierReport& report,
                                                 const MutatorOverlay& prev, int wave, const std::string& out_dir);

} // namespace mutforge
