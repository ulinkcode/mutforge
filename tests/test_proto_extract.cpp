#include "test_framework.hpp"
#include <mutforge/proto_extract.hpp>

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

int main() { return mutforge::test::run_all(); }
