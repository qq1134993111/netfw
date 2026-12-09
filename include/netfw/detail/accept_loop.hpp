// netfw/detail/accept_loop.hpp - 服务端 accept 循环（内部）
#pragma once

#include "netfw/compat.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace netfw {

class io_context_pool;

namespace detail {

// 监听 + accept + 错误退避。
//
// 线程约定：start()/shutdown() 以及所有成员只在 accept io 线程上访问。
// 异步 handler 捕获 shared_ptr<accept_loop> 保活；Server 析构时把 loop
// 投递到 accept 线程执行 shutdown()，因此 acceptor 始终在它所属的
// io_context 线程上关闭/销毁。
class accept_loop : public std::enable_shared_from_this<accept_loop> {
public:
    // 新连接回调：socket 已经绑定到 pool.at(idx) 这个 io_context。
    using socket_handler =
        std::function<void(net::ip::tcp::socket&&, std::size_t idx)>;

    explicit accept_loop(io_context_pool& pool) : pool_(pool) {}

    // accept io 线程：解析/绑定/监听并启动循环。成功返回 true。
    bool start(net::io_context& io, const std::string& host,
               std::uint16_t port, socket_handler on_socket);

    // accept io 线程：取消退避、关闭 acceptor；可重复调用。
    void shutdown();

    bool running() const noexcept { return running_; }

private:
    void do_accept();
    void schedule_backoff();

    io_context_pool& pool_;
    net::io_context* io_ = nullptr;
    std::unique_ptr<net::ip::tcp::acceptor> acceptor_;
    std::unique_ptr<net::steady_timer> backoff_timer_;
    // 连续 accept 错误计数；只在 accept_io 线程读写。
    int consecutive_errors_ = 0;
    bool running_ = false;
    socket_handler on_socket_;

    static constexpr int kMaxConsecutiveErrors = 100;
    static constexpr int kBackoffDelayMs = 100;
};

} // namespace detail
} // namespace netfw
