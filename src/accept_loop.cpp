// netfw/detail/accept_loop.cpp - 服务端 accept 循环实现（内部）
#include "netfw/detail/accept_loop.hpp"

#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"

#include <chrono>
#include <exception>

namespace netfw {
namespace detail {

bool accept_loop::start(net::io_context& io, const std::string& host,
                        std::uint16_t port, socket_handler on_socket) {
    io_ = &io;
    on_socket_ = std::move(on_socket);

    // 上一轮监听阶段遗留的挂起退避已过时；丢弃它，使其既不会触发到
    // 本阶段，也不会在各轮之间累积。
    if (backoff_timer_) {
        error_code tec;
        backoff_timer_->cancel(tec);
        backoff_timer_.reset();
    }

    net::ip::tcp::resolver resolver(io);
    error_code ec;
    auto results = resolver.resolve(host, std::to_string(port), ec);
    if (ec || results.empty()) {
        NETFW_LOG(LogLevel::Error, "server resolve/bind-prep failed for "
            << host << ":" << port << ": "
            << (ec ? ec.message() : std::string("no results")));
        return false;
    }

    acceptor_ = std::make_unique<net::ip::tcp::acceptor>(io);
    acceptor_->open(results.begin()->endpoint().protocol(), ec);
    if (!ec)
        acceptor_->set_option(net::socket_base::reuse_address(true), ec);
    if (!ec)
        acceptor_->bind(*results.begin(), ec);
    if (!ec)
        acceptor_->listen(net::socket_base::max_listen_connections, ec);
    if (ec) {
        NETFW_LOG(LogLevel::Error, "server listen failed on " << host << ":"
            << port << ": " << ec.message());
        acceptor_.reset();
        return false;
    }

    running_ = true;
    NETFW_LOG(LogLevel::Info, "server listening on " << host << ":" << port);
    try {
        do_accept();
    } catch (const std::exception& e) {
        // 监听已经建立：accept 循环启动失败（例如分配失败）只记录日志，
        // 不让 listen() 误报失败。
        NETFW_LOG(LogLevel::Error, "server accept loop start failed: "
            << e.what());
    }
    return true;
}

void accept_loop::shutdown() {
    running_ = false;
    if (backoff_timer_) {
        error_code tec;
        backoff_timer_->cancel(tec);
        backoff_timer_.reset();
    }
    if (acceptor_) {
        error_code ec;
        acceptor_->close(ec);
        acceptor_.reset();
    }
}

void accept_loop::do_accept() {
    if (!running_ || !acceptor_)
        return;

    // 目标 io_context 必须在 accept 之前选定：asio 的 I/O 对象在构造时就把
    // 执行上下文固化进 executor，之后 move 也不换绑。用 accept_io 构造会让
    // 新连接的所有 I/O 都挤在 accept_io 上，池的轮询分发就失效了。
    const std::size_t idx = pool_.next_index();
    auto socket = std::make_shared<net::ip::tcp::socket>(pool_.at(idx));

    auto self = shared_from_this();
    acceptor_->async_accept(
        *socket, [self, socket, idx](const error_code& ec) {
            if (!ec) {
                self->consecutive_errors_ = 0;
                if (self->running_ && self->on_socket_)
                    self->on_socket_(std::move(*socket), idx);
                self->do_accept();
                return;
            }

            if (!self->running_ ||
                ec == net::error::operation_aborted)
                return;

            // 连续 accept 错误：计数饱和封顶后进入退避。
            const int errors = ++self->consecutive_errors_;
            if (errors >= kMaxConsecutiveErrors) {
                self->consecutive_errors_ = kMaxConsecutiveErrors;
                NETFW_LOG(LogLevel::Warn, "server accept error (count="
                    << kMaxConsecutiveErrors << "): " << ec.message()
                    << ", backing off for " << kBackoffDelayMs << "ms");
                self->schedule_backoff();
                return;
            }

            NETFW_LOG(LogLevel::Warn, "server accept error: " << ec.message());
            self->do_accept(); // 瞬时错误：继续接受连接
        });
}

void accept_loop::schedule_backoff() {
    if (!running_ || !io_)
        return;

    // 用成员 timer 延迟重试，避免忙循环；timer 由本组件拥有，
    // shutdown()/start() 会取消它。分配失败（OOM）时不能让 accept
    // 停摆：清零计数、立即重试，退化为没有退避。
    if (!backoff_timer_) {
        try {
            backoff_timer_ = std::make_unique<net::steady_timer>(*io_);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "server backoff timer allocation "
                "failed: " << e.what());
        }
    }
    if (!backoff_timer_) {
        NETFW_LOG(LogLevel::Error, "server backoff timer "
            "unavailable, retrying accept without backoff");
        consecutive_errors_ = 0;
        do_accept();
        return;
    }

    auto self = shared_from_this();
    backoff_timer_->expires_after(std::chrono::milliseconds(kBackoffDelayMs));
    backoff_timer_->async_wait([self](const error_code& tec) {
        if (tec)
            return; // 已取消
        self->consecutive_errors_ = 0;
        self->do_accept();
    });
}

} // namespace detail
} // namespace netfw
