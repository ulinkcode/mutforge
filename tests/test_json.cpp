#include "test_framework.hpp"
#include <clocale>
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

MF_TEST(uint64_max_roundtrip_and_bounds) {
    auto j = Json::parse("{\"u64_max\": 18446744073709551615, \"neg\": -5}");
    MF_EXPECT(j.at("u64_max").is_uint());
    MF_EXPECT_EQ(j.at("u64_max").as_uint(), UINT64_MAX);
    auto reparsed = Json::parse(j.dump());
    MF_EXPECT_EQ(reparsed.at("u64_max").as_uint(), UINT64_MAX);

    bool threw = false;
    try {
        (void)j.at("u64_max").as_int();
    } catch (const JsonError&) {
        threw = true;
    }
    MF_EXPECT(threw);

    threw = false;
    try {
        (void)j.at("neg").as_uint();
    } catch (const JsonError&) {
        threw = true;
    }
    MF_EXPECT(threw);
}

MF_TEST(utf16_surrogate_pairs_and_depth_limit) {
    // U+1F600 (😀) encoded as surrogate pair \uD83D\uDE00 -> UTF-8 F0 9F 98 80
    auto j = Json::parse("{\"emoji\": \"\\uD83D\\uDE00\"}");
    MF_EXPECT_EQ(j.at("emoji").as_string(), std::string("\xF0\x9F\x98\x80"));

    bool threw = false;
    try {
        (void)Json::parse("\"\\uD83D\""); // unpaired high surrogate
    } catch (const JsonError&) {
        threw = true;
    }
    MF_EXPECT(threw);

    std::string deep(300, '[');
    deep.append(300, ']');
    threw = false;
    try {
        (void)Json::parse(deep);
    } catch (const JsonError&) {
        threw = true;
    }
    MF_EXPECT(threw);
}

MF_TEST(rejects_fractional_float_as_integer) {
    auto j = Json::parse("{\"frac\": 2.75, \"whole\": 4.0}");
    MF_EXPECT_EQ(j.at("whole").as_uint(), uint64_t{4});
    MF_EXPECT_EQ(j.at("whole").as_int(), int64_t{4});

    bool threw_uint = false;
    try {
        (void)j.at("frac").as_uint();
    } catch (const JsonError&) {
        threw_uint = true;
    }
    MF_EXPECT(threw_uint);

    bool threw_int = false;
    try {
        (void)j.at("frac").as_int();
    } catch (const JsonError&) {
        threw_int = true;
    }
    MF_EXPECT(threw_int);
}

MF_TEST(rejects_unpaired_low_surrogate_and_overflow_float) {
    for (const char* bad : {"\"\\uDC00\"", "\"\\uDE00\\uD83D\"", "1e500", "-1e500"}) {
        bool threw = false;
        try {
            (void)Json::parse(bad);
        } catch (const JsonError&) {
            threw = true;
        }
        MF_EXPECT(threw);
    }
}

MF_TEST(float_roundtrip_locale_independent) {
    const char* prev = std::setlocale(LC_NUMERIC, nullptr);
    const std::string saved = prev ? prev : "C";
    (void)std::setlocale(LC_NUMERIC, "de_DE.UTF-8");
    const std::string raw = R"({"pi": 3.141592653589793, "neg": -0.00025, "sci": 1.25e6})";
    auto j = Json::parse(raw);
    const double pi = j.at("pi").as_double();
    MF_EXPECT(pi > 3.14159 && pi < 3.14160);
    const std::string dumped = j.dump();
    MF_EXPECT(dumped.find("3.14159") != std::string::npos);
    MF_EXPECT(dumped.find(',') == dumped.find("\",") || dumped.find("3,14") == std::string::npos);
    auto j2 = Json::parse(dumped);
    MF_EXPECT(j2.at("neg").as_double() < -0.00024 && j2.at("neg").as_double() > -0.00026);
    MF_EXPECT(j2.at("sci").as_double() > 1249999.0 && j2.at("sci").as_double() < 1250001.0);
    (void)std::setlocale(LC_NUMERIC, saved.c_str());
}

int main() { return mutforge::test::run_all(); }
