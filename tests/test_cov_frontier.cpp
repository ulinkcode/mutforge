#include "test_framework.hpp"
#include <mutforge/cov_frontier.hpp>

#include <cstdio>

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
    MF_EXPECT(!rep.branches[0].blocker_hint.empty());
}

MF_TEST(frontier_classifies_blocker_hints_and_literals) {
    const std::string tmp_src = "/tmp/mutforge_frontier_hint_test.c";
    {
        FILE* fp = std::fopen(tmp_src.c_str(), "w");
        MF_EXPECT(fp != nullptr);
        std::fputs("int parse(const unsigned char* p, int len) {\n"
                   "  if (memcmp(p, \"MFP1\", 4) != 0) return -1;\n"
                   "  if (crc != 0xdeadbeef) return -2;\n"
                   "  if (len < 16) return -3;\n"
                   "  return 0;\n"
                   "}\n",
                   fp);
        std::fclose(fp);
    }
    Json cov = Json::parse(R"({
      "data": [{
        "files": [{
          "filename": ")" + tmp_src +
                           R"(",
          "branches": [
            [2, 7, 2, 30, 0, 1000, 0, 0, 4],
            [3, 7, 3, 25, 0, 500, 0, 0, 4],
            [4, 7, 4, 15, 0, 200, 0, 0, 4]
          ]
        }]
      }]
    })");
    auto rep = analyze_llvm_cov_json(cov);
    std::remove(tmp_src.c_str());
    MF_EXPECT_EQ(rep.branches.size(), size_t{3});
    MF_EXPECT_EQ(rep.branches[0].blocker_hint, std::string("magic_or_string_cmp"));
    MF_EXPECT_EQ(rep.branches[0].extracted_literals.size(), size_t{1});
    MF_EXPECT_EQ(rep.branches[0].extracted_literals[0], std::string("MFP1"));
    MF_EXPECT_EQ(rep.branches[1].blocker_hint, std::string("checksum_check"));
    MF_EXPECT_EQ(rep.branches[1].extracted_literals.size(), size_t{1});
    MF_EXPECT_EQ(rep.branches[1].extracted_literals[0], std::string("0xdeadbeef"));
    MF_EXPECT_EQ(rep.branches[2].blocker_hint, std::string("length_or_bounds_check"));
}

MF_TEST(frontier_extracts_char_magic_runs_and_fourcc) {
    const std::string tmp_src = "/tmp/mutforge_frontier_char_magic_test.c";
    {
        FILE* fp = std::fopen(tmp_src.c_str(), "w");
        MF_EXPECT(fp != nullptr);
        std::fputs("int parse(const unsigned char* buf, unsigned tag) {\n"
                   "  if (buf[0] != 'M' || buf[1] != 'F' || buf[2] != 'P' || buf[3] != '1') return -1;\n"
                   "  if (tag == 'PNG!') return -2;\n"
                   "  return 0;\n"
                   "}\n",
                   fp);
        std::fclose(fp);
    }
    Json cov = Json::parse(R"({
      "data": [{
        "files": [{
          "filename": ")" + tmp_src +
                           R"(",
          "branches": [
            [2, 7, 2, 70, 0, 900, 0, 0, 4],
            [3, 7, 3, 22, 0, 400, 0, 0, 4]
          ]
        }]
      }]
    })");
    auto rep = analyze_llvm_cov_json(cov);
    std::remove(tmp_src.c_str());
    MF_EXPECT_EQ(rep.branches.size(), size_t{2});
    MF_EXPECT_EQ(rep.branches[0].blocker_hint, std::string("magic_or_string_cmp"));
    MF_EXPECT_EQ(rep.branches[0].extracted_literals.size(), size_t{1});
    MF_EXPECT_EQ(rep.branches[0].extracted_literals[0], std::string("MFP1"));
    MF_EXPECT_EQ(rep.branches[1].blocker_hint, std::string("magic_or_string_cmp"));
    MF_EXPECT_EQ(rep.branches[1].extracted_literals.size(), size_t{1});
    MF_EXPECT_EQ(rep.branches[1].extracted_literals[0], std::string("PNG!"));
}

int main() { return mutforge::test::run_all(); }
