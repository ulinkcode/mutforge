#pragma once

#include <exception>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace mutforge::test {

struct Case {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<Case>& registry() {
    static std::vector<Case> cases;
    return cases;
}

struct Registrar {
    Registrar(std::string name, std::function<void()> fn) { registry().push_back({std::move(name), std::move(fn)}); }
};

inline int run_all() {
    int passed = 0;
    int failed = 0;
    for (const auto& tc : registry()) {
        try {
            tc.fn();
            ++passed;
            std::cout << "[PASS] " << tc.name << "\n";
        } catch (const std::exception& e) {
            ++failed;
            std::cerr << "[FAIL] " << tc.name << ": " << e.what() << "\n";
        } catch (...) {
            ++failed;
            std::cerr << "[FAIL] " << tc.name << ": unknown exception\n";
        }
    }
    std::cout << "Summary: " << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}

} // namespace mutforge::test

#define MF_TEST(name)                                                                                                  \
    static void mf_test_##name();                                                                                      \
    static ::mutforge::test::Registrar mf_reg_##name(#name, mf_test_##name);                                           \
    static void mf_test_##name()

#define MF_EXPECT(cond)                                                                                                \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            std::ostringstream oss_;                                                                                   \
            oss_ << __FILE__ << ":" << __LINE__ << ": expectation failed: " #cond;                                     \
            throw std::runtime_error(oss_.str());                                                                      \
        }                                                                                                              \
    } while (0)

#define MF_EXPECT_EQ(a, b)                                                                                             \
    do {                                                                                                               \
        const auto& va_ = (a);                                                                                         \
        const auto& vb_ = (b);                                                                                         \
        if (!(va_ == vb_)) {                                                                                           \
            std::ostringstream oss_;                                                                                   \
            oss_ << __FILE__ << ":" << __LINE__ << ": expected " #a " == " #b << " (got '" << va_ << "' vs '" << vb_   \
                 << "')";                                                                                              \
            throw std::runtime_error(oss_.str());                                                                      \
        }                                                                                                              \
    } while (0)
