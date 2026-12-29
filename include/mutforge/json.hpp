#pragma once

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace mutforge {

namespace detail {
template <typename T>
concept SignedNonBoolIntegral = std::signed_integral<T> && !std::same_as<std::remove_cv_t<T>, bool>;
template <typename T>
concept UnsignedNonBoolIntegral = std::unsigned_integral<T> && !std::same_as<std::remove_cv_t<T>, bool>;
} // namespace detail

class JsonError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

class Json {
  public:
    using Array = std::vector<Json>;
    using Object = std::map<std::string, Json, std::less<>>;
    using Storage = std::variant<std::nullptr_t, bool, int64_t, uint64_t, double, std::string, Array, Object>;

    Json() noexcept : data_(nullptr) {}
    Json(std::nullptr_t) noexcept : data_(nullptr) {}
    Json(bool v) noexcept : data_(v) {}
    template <detail::SignedNonBoolIntegral T> Json(T v) noexcept : data_(static_cast<int64_t>(v)) {}
    template <detail::UnsignedNonBoolIntegral T> Json(T v) noexcept : data_(static_cast<uint64_t>(v)) {}
    Json(double v) noexcept : data_(v) {}
    Json(const char* s) : data_(std::string(s)) {}
    Json(std::string s) noexcept : data_(std::move(s)) {}
    Json(std::string_view s) : data_(std::string(s)) {}
    Json(Array a) noexcept : data_(std::move(a)) {}
    Json(Object o) noexcept : data_(std::move(o)) {}

    [[nodiscard]] static Json array() { return Json(Array{}); }
    [[nodiscard]] static Json object() { return Json(Object{}); }

    [[nodiscard]] bool is_null() const noexcept { return std::holds_alternative<std::nullptr_t>(data_); }
    [[nodiscard]] bool is_bool() const noexcept { return std::holds_alternative<bool>(data_); }
    [[nodiscard]] bool is_int() const noexcept { return std::holds_alternative<int64_t>(data_); }
    [[nodiscard]] bool is_uint() const noexcept { return std::holds_alternative<uint64_t>(data_); }
    [[nodiscard]] bool is_double() const noexcept { return std::holds_alternative<double>(data_); }
    [[nodiscard]] bool is_number() const noexcept { return is_int() || is_uint() || is_double(); }
    [[nodiscard]] bool is_string() const noexcept { return std::holds_alternative<std::string>(data_); }
    [[nodiscard]] bool is_array() const noexcept { return std::holds_alternative<Array>(data_); }
    [[nodiscard]] bool is_object() const noexcept { return std::holds_alternative<Object>(data_); }

    [[nodiscard]] bool as_bool() const;
    [[nodiscard]] int64_t as_int() const;
    [[nodiscard]] uint64_t as_uint() const;
    [[nodiscard]] double as_double() const;
    [[nodiscard]] const std::string& as_string() const;
    [[nodiscard]] const Array& as_array() const;
    [[nodiscard]] Array& as_array();
    [[nodiscard]] const Object& as_object() const;
    [[nodiscard]] Object& as_object();

    [[nodiscard]] bool contains(std::string_view key) const;
    [[nodiscard]] const Json* find(std::string_view key) const;
    [[nodiscard]] const Json& at(std::string_view key) const;
    Json& operator[](const std::string& key);

    [[nodiscard]] std::string dump(int indent = -1) const;
    [[nodiscard]] static Json parse(std::string_view input);

  private:
    Storage data_;
};

} // namespace mutforge
