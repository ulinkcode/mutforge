#include <mutforge/json.hpp>

#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <sstream>
#ifdef __APPLE__
#include <clocale>
#include <xlocale.h>
#endif

namespace mutforge {

bool Json::as_bool() const {
    if (!is_bool()) {
        throw JsonError("JSON value is not a boolean");
    }
    return std::get<bool>(data_);
}

int64_t Json::as_int() const {
    if (is_int()) {
        return std::get<int64_t>(data_);
    }
    if (is_uint()) {
        const uint64_t u = std::get<uint64_t>(data_);
        if (u > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            throw JsonError("JSON unsigned integer overflows int64_t");
        }
        return static_cast<int64_t>(u);
    }
    if (is_double()) {
        const double d = std::get<double>(data_);
        if (!std::isfinite(d) || std::trunc(d) != d || d < -9223372036854775808.0 || d >= 9223372036854775808.0) {
            throw JsonError("JSON floating number is not an exact int64_t");
        }
        return static_cast<int64_t>(d);
    }
    throw JsonError("JSON value is not an integer");
}

uint64_t Json::as_uint() const {
    if (is_uint()) {
        return std::get<uint64_t>(data_);
    }
    if (is_int()) {
        const int64_t v = std::get<int64_t>(data_);
        if (v < 0) {
            throw JsonError("JSON integer is negative where unsigned expected");
        }
        return static_cast<uint64_t>(v);
    }
    if (is_double()) {
        const double d = std::get<double>(data_);
        if (!std::isfinite(d) || std::trunc(d) != d || d < 0.0 || d >= 18446744073709551616.0) {
            throw JsonError("JSON floating number is not an exact uint64_t");
        }
        return static_cast<uint64_t>(d);
    }
    throw JsonError("JSON value is not an unsigned integer");
}

double Json::as_double() const {
    if (is_double()) {
        return std::get<double>(data_);
    }
    if (is_int()) {
        return static_cast<double>(std::get<int64_t>(data_));
    }
    if (is_uint()) {
        return static_cast<double>(std::get<uint64_t>(data_));
    }
    throw JsonError("JSON value is not a number");
}

const std::string& Json::as_string() const {
    if (!is_string()) {
        throw JsonError("JSON value is not a string");
    }
    return std::get<std::string>(data_);
}

const Json::Array& Json::as_array() const {
    if (!is_array()) {
        throw JsonError("JSON value is not an array");
    }
    return std::get<Array>(data_);
}

Json::Array& Json::as_array() {
    if (!is_array()) {
        throw JsonError("JSON value is not an array");
    }
    return std::get<Array>(data_);
}

const Json::Object& Json::as_object() const {
    if (!is_object()) {
        throw JsonError("JSON value is not an object");
    }
    return std::get<Object>(data_);
}

Json::Object& Json::as_object() {
    if (!is_object()) {
        throw JsonError("JSON value is not an object");
    }
    return std::get<Object>(data_);
}

bool Json::contains(std::string_view key) const { return find(key) != nullptr; }

const Json* Json::find(std::string_view key) const {
    if (!is_object()) {
        return nullptr;
    }
    const auto& obj = std::get<Object>(data_);
    const auto it = obj.find(key);
    return it == obj.end() ? nullptr : &it->second;
}

const Json& Json::at(std::string_view key) const {
    const Json* v = find(key);
    if (!v) {
        throw JsonError("JSON key not found: " + std::string(key));
    }
    return *v;
}

Json& Json::operator[](const std::string& key) {
    if (is_null()) {
        data_ = Object{};
    }
    if (!is_object()) {
        throw JsonError("JSON value is not an object");
    }
    return std::get<Object>(data_)[key];
}

namespace {

#ifdef __APPLE__
locale_t apple_c_locale() noexcept {
    static locale_t loc = newlocale(LC_NUMERIC_MASK, "C", nullptr);
    return loc;
}
#endif

void append_escaped_string(std::string& out, std::string_view s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
        case '"':
            out += "\\\"";
            break;
        case '\\':
            out += "\\\\";
            break;
        case '\b':
            out += "\\b";
            break;
        case '\f':
            out += "\\f";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                out += buf;
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    out.push_back('"');
}

void dump_impl(const Json& j, std::string& out, int indent, int depth) {
    if (j.is_null()) {
        out += "null";
    } else if (j.is_bool()) {
        out += j.as_bool() ? "true" : "false";
    } else if (j.is_int()) {
        out += std::to_string(j.as_int());
    } else if (j.is_uint()) {
        out += std::to_string(j.as_uint());
    } else if (j.is_double()) {
        double d = j.as_double();
        if (!std::isfinite(d)) {
            out += "null";
        } else {
            char buf[64];
#if defined(__cpp_lib_to_chars) && __cpp_lib_to_chars >= 201611L && !defined(__APPLE__)
            auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), d);
            if (ec == std::errc{}) {
                out.append(buf, static_cast<size_t>(ptr - buf));
            } else {
                out += "null";
            }
#else
#ifdef __APPLE__
            if (locale_t loc = apple_c_locale()) {
                snprintf_l(buf, sizeof(buf), loc, "%.17g", d);
            } else {
                std::snprintf(buf, sizeof(buf), "%.17g", d);
            }
#else
            std::snprintf(buf, sizeof(buf), "%.17g", d);
#endif
            for (char* p = buf; *p; ++p) {
                if (*p == ',') {
                    *p = '.';
                }
            }
            out += buf;
#endif
        }
    } else if (j.is_string()) {
        append_escaped_string(out, j.as_string());
    } else if (j.is_array()) {
        const auto& arr = j.as_array();
        if (arr.empty()) {
            out += "[]";
            return;
        }
        out.push_back('[');
        for (size_t i = 0; i < arr.size(); ++i) {
            if (i > 0) {
                out.push_back(',');
            }
            if (indent >= 0) {
                out.push_back('\n');
                out.append(static_cast<size_t>((depth + 1) * indent), ' ');
            }
            dump_impl(arr[i], out, indent, depth + 1);
        }
        if (indent >= 0) {
            out.push_back('\n');
            out.append(static_cast<size_t>(depth * indent), ' ');
        }
        out.push_back(']');
    } else if (j.is_object()) {
        const auto& obj = j.as_object();
        if (obj.empty()) {
            out += "{}";
            return;
        }
        out.push_back('{');
        size_t i = 0;
        for (const auto& [k, v] : obj) {
            if (i++ > 0) {
                out.push_back(',');
            }
            if (indent >= 0) {
                out.push_back('\n');
                out.append(static_cast<size_t>((depth + 1) * indent), ' ');
            }
            append_escaped_string(out, k);
            out += (indent >= 0) ? ": " : ":";
            dump_impl(v, out, indent, depth + 1);
        }
        if (indent >= 0) {
            out.push_back('\n');
            out.append(static_cast<size_t>(depth * indent), ' ');
        }
        out.push_back('}');
    }
}

class Parser {
  public:
    explicit Parser(std::string_view src) : src_(src) {}

    Json parse_root() {
        skip_ws();
        Json v = parse_value(0);
        skip_ws();
        if (pos_ != src_.size()) {
            fail("trailing characters after JSON root value");
        }
        return v;
    }

  private:
    static constexpr int kMaxDepth = 256;
    std::string_view src_;
    size_t pos_ = 0;
    size_t line_ = 1;
    size_t col_ = 1;

    [[noreturn]] void fail(const std::string& msg) const {
        throw JsonError("JSON parse error at line " + std::to_string(line_) + ", col " + std::to_string(col_) + ": " +
                        msg);
    }

    bool eof() const noexcept { return pos_ >= src_.size(); }
    char peek() const noexcept { return eof() ? '\0' : src_[pos_]; }

    char get() {
        if (eof()) {
            fail("unexpected end of input");
        }
        char c = src_[pos_++];
        if (c == '\n') {
            ++line_;
            col_ = 1;
        } else {
            ++col_;
        }
        return c;
    }

    void skip_ws() noexcept {
        while (!eof()) {
            char c = src_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                get();
            } else {
                break;
            }
        }
    }

    Json parse_value(int depth) {
        if (depth > kMaxDepth) {
            fail("maximum nesting depth exceeded");
        }
        skip_ws();
        if (eof()) {
            fail("expected JSON value");
        }
        char c = peek();
        if (c == '{')
            return parse_object(depth + 1);
        if (c == '[')
            return parse_array(depth + 1);
        if (c == '"')
            return Json(parse_string());
        if (c == 't')
            return parse_literal("true", Json(true));
        if (c == 'f')
            return parse_literal("false", Json(false));
        if (c == 'n')
            return parse_literal("null", Json(nullptr));
        if (c == '-' || (c >= '0' && c <= '9'))
            return parse_number();
        fail(std::string("unexpected character '") + c + "'");
    }

    Json parse_literal(std::string_view lit, Json val) {
        for (char expected : lit) {
            if (eof() || get() != expected) {
                fail("invalid literal, expected '" + std::string(lit) + "'");
            }
        }
        return val;
    }

    uint32_t parse_hex4() {
        uint32_t code = 0;
        for (int i = 0; i < 4; ++i) {
            char c = get();
            code <<= 4;
            if (c >= '0' && c <= '9')
                code |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f')
                code |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                code |= static_cast<uint32_t>(c - 'A' + 10);
            else
                fail("invalid hex digit in \\u escape");
        }
        return code;
    }

    static void append_utf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    std::string parse_string() {
        if (get() != '"') {
            fail("expected '\"'");
        }
        std::string out;
        while (!eof()) {
            char c = get();
            if (c == '"') {
                return out;
            }
            if (static_cast<unsigned char>(c) < 0x20) {
                fail("unescaped control character in string");
            }
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            char esc = get();
            switch (esc) {
            case '"':
                out.push_back('"');
                break;
            case '\\':
                out.push_back('\\');
                break;
            case '/':
                out.push_back('/');
                break;
            case 'b':
                out.push_back('\b');
                break;
            case 'f':
                out.push_back('\f');
                break;
            case 'n':
                out.push_back('\n');
                break;
            case 'r':
                out.push_back('\r');
                break;
            case 't':
                out.push_back('\t');
                break;
            case 'u': {
                uint32_t cp = parse_hex4();
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    if (pos_ + 2 <= src_.size() && src_[pos_] == '\\' && src_[pos_ + 1] == 'u') {
                        get();
                        get();
                        uint32_t low = parse_hex4();
                        if (low < 0xDC00 || low > 0xDFFF) {
                            fail("invalid low surrogate in \\u escape");
                        }
                        cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                    } else {
                        fail("unpaired high surrogate");
                    }
                } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                    fail("unpaired low surrogate in \\u escape");
                }
                append_utf8(out, cp);
                break;
            }
            default:
                fail("invalid escape sequence");
            }
        }
        fail("unterminated string");
    }

    Json parse_number() {
        size_t start = pos_;
        bool is_float = false;
        if (peek() == '-') {
            get();
        }
        if (eof()) {
            fail("incomplete number");
        }
        if (peek() == '0') {
            get();
        } else if (peek() >= '1' && peek() <= '9') {
            while (!eof() && peek() >= '0' && peek() <= '9')
                get();
        } else {
            fail("invalid number");
        }
        if (!eof() && peek() == '.') {
            is_float = true;
            get();
            if (eof() || peek() < '0' || peek() > '9') {
                fail("expected digit after decimal point");
            }
            while (!eof() && peek() >= '0' && peek() <= '9')
                get();
        }
        if (!eof() && (peek() == 'e' || peek() == 'E')) {
            is_float = true;
            get();
            if (!eof() && (peek() == '+' || peek() == '-'))
                get();
            if (eof() || peek() < '0' || peek() > '9') {
                fail("expected digit in exponent");
            }
            while (!eof() && peek() >= '0' && peek() <= '9')
                get();
        }

        std::string_view token = src_.substr(start, pos_ - start);
        if (!is_float) {
            if (!token.empty() && token[0] == '-') {
                int64_t val = 0;
                auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), val);
                if (ec == std::errc{} && ptr == token.data() + token.size()) {
                    return Json(val);
                }
            } else {
                int64_t sval = 0;
                auto [sptr, sec] = std::from_chars(token.data(), token.data() + token.size(), sval);
                if (sec == std::errc{} && sptr == token.data() + token.size()) {
                    return Json(sval);
                }
                uint64_t uval = 0;
                auto [uptr, uec] = std::from_chars(token.data(), token.data() + token.size(), uval);
                if (uec == std::errc{} && uptr == token.data() + token.size()) {
                    return Json(uval);
                }
            }
        }
        double d = 0.0;
#if defined(__cpp_lib_to_chars) && __cpp_lib_to_chars >= 201611L && !defined(__APPLE__)
        auto [dptr, dec] = std::from_chars(token.data(), token.data() + token.size(), d);
        if (dec != std::errc{} || dptr != token.data() + token.size()) {
            fail("invalid or out-of-range numeric literal: " + std::string(token));
        }
#else
        std::string tmp(token);
        char* endptr = nullptr;
#ifdef __APPLE__
        d = apple_c_locale() ? strtod_l(tmp.c_str(), &endptr, apple_c_locale()) : std::strtod(tmp.c_str(), &endptr);
#else
        d = std::strtod(tmp.c_str(), &endptr);
#endif
        if (endptr != tmp.c_str() + tmp.size()) {
            fail("invalid numeric literal: " + tmp);
        }
#endif
        if (!std::isfinite(d)) {
            fail("numeric literal out of range: " + std::string(token));
        }
        return Json(d);
    }

    Json parse_array(int depth) {
        get(); // '['
        Json::Array arr;
        skip_ws();
        if (!eof() && peek() == ']') {
            get();
            return Json(std::move(arr));
        }
        for (;;) {
            arr.push_back(parse_value(depth));
            skip_ws();
            char c = get();
            if (c == ']') {
                return Json(std::move(arr));
            }
            if (c != ',') {
                fail("expected ',' or ']' in array");
            }
        }
    }

    Json parse_object(int depth) {
        get(); // '{'
        Json::Object obj;
        skip_ws();
        if (!eof() && peek() == '}') {
            get();
            return Json(std::move(obj));
        }
        for (;;) {
            skip_ws();
            if (peek() != '"') {
                fail("expected string key in object");
            }
            std::string key = parse_string();
            skip_ws();
            if (get() != ':') {
                fail("expected ':' after object key");
            }
            Json val = parse_value(depth);
            obj.insert_or_assign(std::move(key), std::move(val));
            skip_ws();
            char c = get();
            if (c == '}') {
                return Json(std::move(obj));
            }
            if (c != ',') {
                fail("expected ',' or '}' in object");
            }
        }
    }
};

} // namespace

std::string Json::dump(int indent) const {
    std::string out;
    dump_impl(*this, out, indent, 0);
    return out;
}

Json Json::parse(std::string_view input) {
    Parser p(input);
    return p.parse_root();
}

} // namespace mutforge
