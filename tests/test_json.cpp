#include "test_framework.hpp"
#include <mutforge/json.hpp>

using namespace mutforge;

MF_TEST(parse_primitives_and_nested) {
    auto j = Json::parse(R"({
        "null_v": null,
        "bool_t": true,
        "bool_f": false,
        "neg": -42,
        "dbl": 3.5e1,
        "str": "hello\n\"world\"\u0041",
        "arr": [1, 2, {"k": "v"}]
    })");
    MF_EXPECT(j.is_object());
    MF_EXPECT(j.at("null_v").is_null());
    MF_EXPECT_EQ(j.at("bool_t").as_bool(), true);
    MF_EXPECT_EQ(j.at("bool_f").as_bool(), false);
    MF_EXPECT_EQ(j.at("neg").as_int(), -42);
    MF_EXPECT(j.at("dbl").as_double() > 34.9 && j.at("dbl").as_double() < 35.1);
    MF_EXPECT_EQ(j.at("str").as_string(), std::string("hello\n\"world\"A"));
    MF_EXPECT_EQ(j.at("arr").as_array().size(), size_t{3});
    MF_EXPECT_EQ(j.at("arr").as_array()[2].at("k").as_string(), std::string("v"));
}

MF_TEST(roundtrip_dump_and_parse) {
    Json obj = Json::object();
    obj["name"] = "mutforge";
    obj["count"] = 123;
    Json arr = Json::array();
    arr.as_array().push_back(Json(true));
    arr.as_array().push_back(Json("line1\nline2"));
    obj["items"] = std::move(arr);

    auto dumped = obj.dump(2);
    auto reparsed = Json::parse(dumped);
    MF_EXPECT_EQ(reparsed.at("name").as_string(), std::string("mutforge"));
    MF_EXPECT_EQ(reparsed.at("count").as_int(), 123);
    MF_EXPECT_EQ(reparsed.at("items").as_array()[1].as_string(), std::string("line1\nline2"));
}

MF_TEST(rejects_malformed_json) {
    bool threw = false;
    try {
        (void)Json::parse("{\"a\": [1, 2,]}");
    } catch (const JsonError&) {
        threw = true;
    }
    MF_EXPECT(threw);

    threw = false;
    try {
        (void)Json::parse("123 trailing");
    } catch (const JsonError&) {
        threw = true;
    }
    MF_EXPECT(threw);
}

int main() { return mutforge::test::run_all(); }
