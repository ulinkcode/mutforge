#include "test_framework.hpp"
#include <mutforge/cov_frontier.hpp>

using namespace mutforge;

MF_TEST(frontier_ranks_stuck_branches) {
    const std::string demo_c = std::string(MUTFORGE_SOURCE_DIR) + "/targets/demo_proto/demo_proto.c";
    Json cov = Json::parse(R"({
      "data": [{
        "files": [{
          "filename": ")" + demo_c +
                           R"(",
          "summary": {
            "branches": {"count": 10, "covered": 4},
            "lines": {"count": 20, "covered": 10},
            "functions": {"count": 2, "covered": 1}
          },
          "branches": [
            [40, 9, 40, 29, 0, 50000, 0, 0, 4],
            [44, 9, 44, 29, 120, 0, 0, 0, 4],
            [48, 9, 48, 29, 50, 50, 0, 0, 4],
            [52, 9, 52, 29, 0, 2, 0, 0, 4]
          ]
        }]
      }]
    })");

    FrontierOptions opts;
    opts.min_hits = 10;
    opts.top_k = 5;
    opts.context_lines = 2;

    auto rep = analyze_llvm_cov_json(cov, opts);
    MF_EXPECT_EQ(rep.summary.branches_total, uint64_t{10});
    MF_EXPECT_EQ(rep.summary.branches_covered, uint64_t{4});
    // Line 48 is fully covered, line 52 is below min_hits=10 -> only 2 stuck frontier branches
    MF_EXPECT_EQ(rep.branches.size(), size_t{2});
    MF_EXPECT_EQ(rep.branches[0].line_start, uint64_t{40});
    MF_EXPECT_EQ(rep.branches[0].stuck_side, std::string("true"));
    MF_EXPECT_EQ(rep.branches[1].line_start, uint64_t{44});
    MF_EXPECT_EQ(rep.branches[1].stuck_side, std::string("false"));
    MF_EXPECT(!rep.branches[0].snippet.empty());
}

int main() { return mutforge::test::run_all(); }
