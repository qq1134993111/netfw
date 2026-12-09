// netfw/detail/connect_flow.hpp - 客户端一次连接尝试（内部）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/socket_options.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace netfw {
namespace detail {

// 一次连接尝试：resolve → open → async_connect（多 endpoint）→ 超时。
//
// 线程约定：begin()/Cancel() 以及所有成员只在客户端 io 线程上访问。
// 异步 handler 捕获 shared_ptr<ConnectFlow> 保活；Client 析构时把 flow
// 投递回 io 线程执行 Cancel()，保证 resolver/socket/timer 在所属线程销毁。
class ConnectFlow : public std::enable_shared_from_this<ConnectFlow> {
public:
    using socket_handler = std::function<void(net::ip::tcp::socket&&)>;
    using error_handler = std::function<void(const error_code&)>;

    ConnectFlow() = default;

    // 开始一次尝试。timeout_ms <= 0 表示不设连接超时。
    void Begin(net::io_context& io, std::string host, std::uint16_t port,
               int timeout_ms, const SocketOptions& opts,
               socket_handler on_socket, error_handler on_error);

    // 安静地取消当前尝试（不回调 on_error）；可重复调用。
    void Cancel();

private:
    void DoResolve();
    void DoConnect(const net::ip::tcp::resolver::results_type& results);
    void Fail(const error_code& ec);
    void ArmTimeout();
    void StopTimer();

    net::io_context* io_ = nullptr;
    std::unique_ptr<net::ip::tcp::resolver> resolver_;
    std::unique_ptr<net::steady_timer> timer_;
    std::unique_ptr<net::ip::tcp::socket> socket_;
    std::string host_;
    std::string port_str_;
    int timeout_ms_ = 0;
    SocketOptions opts_;
    socket_handler on_socket_;
    error_handler on_error_;
    bool active_ = false;
};

} // namespace detail
} // namespace netfw
