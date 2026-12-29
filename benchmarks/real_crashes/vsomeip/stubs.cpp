#include <vsomeip/internal/logger.hpp>
#include <vsomeip/runtime.hpp>

#include "implementation/message/include/payload_impl.hpp"

namespace vsomeip_v3 {
namespace logger {
message::message(level_e l) : level_(l) {}
message::~message() {}
std::streambuf::int_type message::buffer::overflow(std::streambuf::int_type c) { return c; }
std::streamsize message::buffer::xsputn(const char*, std::streamsize n) { return n; }
} // namespace logger

class endpoint_definition {
  public:
    bool is_reliable() const;
};
bool endpoint_definition::is_reliable() const { return false; }

class stub_runtime final : public runtime {
  public:
    std::shared_ptr<application> create_application(const std::string&) override { return nullptr; }
    std::shared_ptr<message> create_message(bool) const override { return nullptr; }
    std::shared_ptr<message> create_request(bool) const override { return nullptr; }
    std::shared_ptr<message> create_response(const std::shared_ptr<message>&) const override { return nullptr; }
    std::shared_ptr<message> create_notification(bool) const override { return nullptr; }
    std::shared_ptr<payload> create_payload() const override { return std::make_shared<payload_impl>(); }
    std::shared_ptr<payload> create_payload(const byte_t* d, uint32_t s) const override {
        return std::make_shared<payload_impl>(d, s);
    }
    std::shared_ptr<payload> create_payload(const std::vector<byte_t>& d) const override {
        return std::make_shared<payload_impl>(d);
    }
    std::shared_ptr<application> get_application(const std::string&) const override { return nullptr; }
    void remove_application(const std::string&) override {}
    std::shared_ptr<application> create_application(const std::string&, const std::string&) override { return nullptr; }
};

std::shared_ptr<runtime> runtime::get() {
    static auto inst = std::make_shared<stub_runtime>();
    return inst;
}
} // namespace vsomeip_v3
