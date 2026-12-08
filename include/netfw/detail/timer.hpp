// netfw/detail/timer.hpp - 定时器操作的统一收口（内部）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/log.hpp"

#include <chrono>
#include <exception>
#include <memory>
#include <utility>

namespace netfw {
namespace detail {

// 创建绑定到指定 io_context 的定时器；分配失败返回 nullptr，不抛异常。
inline std::unique_ptr<net::steady_timer> make_timer(net::io_context& io) {
    try {
        return std::make_unique<net::steady_timer>(io);
    } catch (const std::exception& e) {
        NETFW_LOG(LogLevel::Error, "timer allocation failed: " << e.what());
        return nullptr;
    }
}

// 设置相对到期时间并挂起等待。不做异常保护：expires_after 不会失败，
// async_wait 只可能因分配操作对象抛 bad_alloc——那属于进程级内存枯竭，
// 交给 io_context::run() 处理。expires_after() 自身会取消该定时器上挂起
// 的等待（被取消的 handler 收到 operation_aborted），调用方无需先 cancel()。
template <typename Handler>
void arm_timer(net::steady_timer& timer, int millis, Handler&& handler) {
    timer.expires_after(std::chrono::milliseconds(millis));
    timer.async_wait(std::forward<Handler>(handler));
}

// 取消定时器上挂起的等待并释放它。用于关闭/拆除路径：这些路径绝不能因为
// 取消失败而中断（后面还有 socket 关闭、on_closed 通知等更要紧的事）。
// cancel() 有错误码重载，这里用它并忽略错误。
inline void cancel_timer(std::unique_ptr<net::steady_timer>& timer) {
    if (!timer)
        return;
    error_code ec;
    timer->cancel(ec);
    timer.reset();
}

} // namespace detail
} // namespace netfw
