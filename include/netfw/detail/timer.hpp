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

// 设定相对到期时间并挂起一个等待。
//
// 两个调用都不做异常保护：
// - expires_after 实际不会失败（service 的 expires_at 既不分配内存，结尾还会
//   把错误码清零，throw_error 永远拿到 success）；
// - async_wait 唯一的异常是分配操作对象失败（bad_alloc），那是进程级的内存
//   枯竭，不做会话级处理——异常会展开到 io_context::run()，由
//   io_context_pool::run_context 记日志并继续。
//
// 语义说明：expires_after() 自身会取消该定时器上挂起的等待（内部先 cancel，
// 被取消的 handler 收到 operation_aborted），因此调用方不需要先 cancel()。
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
