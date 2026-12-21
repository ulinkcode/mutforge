#include "test_framework.hpp"
#include <mutforge/proto_extract.hpp>

#include <filesystem>
#include <fstream>

using namespace mutforge;

MF_TEST(extract_demo_proto_ir) {
    const std::string src = std::string(MUTFORGE_SOURCE_DIR) + "/targets/demo_proto/demo_proto.c";
    auto ir = extract_protocol_ir(src, "demo_proto_parse");
    MF_EXPECT_EQ(ir.functions.size(), size_t{1});
    MF_EXPECT_EQ(ir.functions[0].name, std::string("demo_proto_parse"));
    MF_EXPECT(ir.functions[0].looks_like_buffer_entry);
    MF_EXPECT_EQ(ir.functions[0].params.size(), size_t{2});
    MF_EXPECT(!ir.structs.empty());
    MF_EXPECT_EQ(ir.structs[0].name, std::string("DemoFrameHeader"));
    MF_EXPECT(ir.enums.size() >= 2);
}

MF_TEST(load_compile_db_extracts_inc_and_defines) {
    namespace fs = std::filesystem;
    const fs::path tmp = fs::temp_directory_path() / "mutforge_test_cdb";
    fs::create_directories(tmp);
    const fs::path cdb = tmp / "compile_commands.json";
    {
        std::ofstream ofs(cdb);
        ofs << R"([
          {
            "directory": "/proj/build",
            "file": "/proj/src/parser.c",
            "command": "clang -I../include -DFOO=1 -std=c11 -O2 -c /proj/src/parser.c -o parser.o"
          }
        ])";
    }
    auto flags = load_compile_db_flags(cdb.string(), "/proj/src/parser.c");
    MF_EXPECT_EQ(flags.size(), size_t{3});
    MF_EXPECT_EQ(flags[0], std::string("-I/proj/include"));
    MF_EXPECT_EQ(flags[1], std::string("-DFOO=1"));
    MF_EXPECT_EQ(flags[2], std::string("-std=c11"));
    fs::remove_all(tmp);
}

int main() { return mutforge::test::run_all(); }
