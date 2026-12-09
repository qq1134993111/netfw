// netfw/detail/reconnect_timer.hpp - 客户端重连等待定时器（内部）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/detail/timer_slot.hpp"

#include <functional>
#include <memory>

namespace netfw {
namespace detail {

// 一次性的“等待后重连”定时器。
//
// 线程约定：start()/cancel() 只在客户端 io 线程上调用。handler 捕获
// weak owner，客户端析构后迟到的回调安全地变成 no-op。组件可移动，
// Client 析构时把它 move 进 post 任务，保证 timer 在 io 线程销毁。
class reconnect_timer {
public:
    reconnect_timer() = default;
    reconnect_timer(const reconnect_timer&) = delete;
    reconnect_timer& operator=(const reconnect_timer&) = delete;
    reconnect_timer(reconnect_timer&&) = default;
    reconnect_timer& operator=(reconnect_timer&&) = default;

    void set_on_timeout(std::function<void()> callback) {
        on_timeout_ = std::move(callback);
    }

    // io 线程：wait_ms 后触发一次。返回 false 表示定时器不可用
    //（分配失败，调用方应记录日志并停止重连链）。
    bool start(net::io_context& io, int wait_ms, std::weak_ptr<void> owner);

    // io 线程：取消等待。
    void cancel() { timer_.cancel(); }

private:
    timer_slot timer_;
    std::function<void()> on_timeout_;
};

} // namespace detail
} // namespace netfw
