// netfw/detail/transport.hpp - 内部 socket/TLS 抽象（非公共 API）
#pragma once

#include "netfw/compat.hpp"

#include <functional>
#include <memory>

namespace netfw {
namespace detail {

// 对纯 TCP 流与 TLS 流的轻量抽象，使 Session 可以是单一的非模板类
// （session_ptr = shared_ptr<Session>）。
class Transport {
public:
    virtual ~Transport() = default;

    using read_handler = std::function<void(const error_code&, std::size_t)>;
    using write_handler = std::function<void(const error_code&)>;
    using handshake_handler = std::function<void(const error_code&)>;

    virtual net::ip::tcp::socket& socket() = 0;
    virtual bool is_tls() const = 0;

    // 流模式：读取当前可用的数据，commit 到 buf 的 get 区。
    virtual void async_read_some(streambuf& buf, read_handler handler) = 0;

    // 包模式：读到用户的 matcher 报告有完整包为止。
    // 成功时 handler 收到 (success, matched_bytes)；已匹配的字节仍留在
    // buf 中（由应用决定何时消费），与 asio 的 async_read_until
    // match-condition 语义一致。
    virtual void async_read_until(streambuf& buf, const matcher_fn& matcher,
                                  read_handler handler) = 0;

    virtual void async_write(const net::const_buffer& buffer,
                             write_handler handler) = 0;

    // 默认实现：不支持该操作（纯传输）。
    virtual void async_handshake(handshake_handler handler) {
        if (handler)
            handler(net::error::operation_not_supported);
    }

    virtual void shutdown_and_close() = 0;
};

std::unique_ptr<Transport> make_plain_transport(net::ip::tcp::socket&& socket);

#ifdef NETFW_HAS_TLS
// as_client 选择 TLS 握手角色。
std::unique_ptr<Transport> make_tls_transport(
    net::ip::tcp::socket&& socket, std::unique_ptr<net::ssl::context> context,
    bool as_client);
#endif

} // namespace detail
} // namespace netfw