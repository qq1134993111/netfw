// netfw/detail/connect_flow.cpp - 客户端一次连接尝试实现（内部）
#include "netfw/detail/connect_flow.hpp"

#include "netfw/log.hpp"

#include <chrono>

#include <utility>
#include <vector>

namespace netfw {
namespace detail {

void ConnectFlow::Begin(net::io_context& io, std::string host,
                         std::uint16_t port, int timeout_ms,
                         const SocketOptions& opts,
                         socket_handler on_socket, error_handler on_error) {
    io_ = &io;
    host_ = std::move(host);
    port_str_ = std::to_string(port);
    timeout_ms_ = timeout_ms;
    opts_ = opts;
    on_socket_ = std::move(on_socket);
    on_error_ = std::move(on_error);
    active_ = true;
    StopTimer();

    if (!resolver_)
        resolver_ = std::make_unique<net::ip::tcp::resolver>(io);
    DoResolve();
}

void ConnectFlow::Cancel() {
    active_ = false;
    StopTimer();
    if (socket_) {
        error_code ec;
        socket_->close(ec);
        socket_.reset();
    }
    if (resolver_)
        resolver_->cancel();
}

void ConnectFlow::DoResolve() {
    auto self = shared_from_this();
    resolver_->async_resolve(
        host_, port_str_,
        [self](const error_code& ec,
               net::ip::tcp::resolver::results_type results) {
            if (!self->active_)
                return;
            if (ec) {
                if (ec == net::error::operation_aborted)
                    return;
                NETFW_LOG(LogLevel::Warn, "client resolve failed: "
                    << ec.message());
                self->Fail(ec);
                return;
            }
            if (results.empty()) {
                self->Fail(net::error::host_not_found);
                return;
            }
            self->DoConnect(results);
        });
}

void ConnectFlow::DoConnect(
    const net::ip::tcp::resolver::results_type& results) {
    if (!active_ || !io_)
        return;

    std::vector<net::ip::tcp::endpoint> endpoints(results.begin(),
                                                  results.end());
    if (endpoints.empty()) {
        NETFW_LOG(LogLevel::Warn, "client resolve returned no endpoints");
        Fail(net::error::host_not_found);
        return;
    }

    auto socket = std::make_unique<net::ip::tcp::socket>(*io_);
    error_code open_ec;
    socket->open(endpoints.front().protocol(), open_ec);
    if (open_ec) {
        NETFW_LOG(LogLevel::Warn, "client socket open failed: "
            << open_ec.message());
        Fail(open_ec);
        return;
    }
    SocketOptions::Apply(*socket, opts_);
    socket_ = std::move(socket);

    if (timeout_ms_ > 0)
        ArmTimeout();

    // 在 socket_ 被 move 之前先绑定引用：参数求值顺序未指定，若 handler 的
    // 参数先求值，`*socket_` 可能已经指向被 move 走（为空）的指针。
    auto self = shared_from_this();
    net::ip::tcp::socket& sock_ref = *socket_;
    net::async_connect(
        sock_ref, endpoints,
        [self](const error_code& ec, const net::ip::tcp::endpoint&) {
            if (!self->active_)
                return;
            if (ec) {
                if (ec == net::error::operation_aborted)
                    return; // 被 Cancel()/超时路径取消
                NETFW_LOG(LogLevel::Warn, "client connect failed: "
                    << ec.message());
                self->Fail(ec);
                return;
            }
            self->active_ = false;
            self->StopTimer();
            auto socket = std::move(self->socket_);
            if (self->on_socket_)
                self->on_socket_(std::move(*socket));
        });
}

void ConnectFlow::Fail(const error_code& ec) {
    if (!active_)
        return;
    active_ = false;
    StopTimer();
    if (socket_) {
        error_code ignored;
        socket_->close(ignored);
        socket_.reset();
    }
    if (resolver_)
        resolver_->cancel();
    if (on_error_)
        on_error_(ec);
}

void ConnectFlow::ArmTimeout() {
    if (!timer_)
        timer_ = std::make_unique<net::steady_timer>(*io_);
    timer_->expires_after(std::chrono::milliseconds(timeout_ms_));
    auto self = shared_from_this();
    timer_->async_wait([self](const error_code& ec) {
        if (ec)
            return;
        if (!self->active_)
            return;
        NETFW_LOG(LogLevel::Warn, "client connect timed out");
        self->Fail(net::error::timed_out);
    });
}

void ConnectFlow::StopTimer() {
    if (!timer_)
        return;
    error_code ec;
    timer_->cancel(ec);
    timer_.reset();
}

} // namespace detail
} // namespace netfw
