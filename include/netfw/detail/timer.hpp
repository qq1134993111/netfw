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

// 设定相对到期时间并挂起一个等待。返回 false 表示"没有挂上"，调用方按
// "该定时功能降级"处理，不要升级成会话/服务端故障。
//
// 为什么把异常收在这里：调用点几乎全在 completion handler 内部（读/写完成、
// accept 完成、定时器自身回调、close 路径），异常会一路展开到
// io_context::run()，把当前 handler 半途截断——accept 循环会停摆、会话读
// 循环会静默停止、close_internal 会漏掉 socket 关闭与 on_closed 通知。
// 定时器是"尽力而为"的辅助设施，失败只应降级。
//
// 为什么这里不能只用错误码：asio（含 1.29）对 cancel() 提供了
// error_code& 重载（见 cancel_timer），但 expires_after() 只有 throwing
// 版本，可以带 error_code 的 expires_at(time_point, ec) 已被标记
// deprecated 且受 ASIO_NO_DEPRECATED 控制；async_wait() 更没有错误码出口
//（错误是送给 handler 的，不是返回给调用方的）。所以挂表这段只能 catch。
//
// 语义说明：expires_after() 自身会取消该定时器上挂起的等待（内部先 cancel，
// 被取消的 handler 收到 operation_aborted），因此调用方不需要先 cancel()。
template <typename Handler>
bool arm_timer(net::steady_timer& timer, int millis, const char* what,
               Handler&& handler) {
    try {
        timer.expires_after(std::chrono::milliseconds(millis));
        timer.async_wait(std::forward<Handler>(handler));
        return true;
    } catch (const std::exception& e) {
        NETFW_LOG(LogLevel::Error, what << ": timer arm failed: " << e.what()
            << ", timed feature disabled");
        return false;
    } catch (...) {
        NETFW_LOG(LogLevel::Error, what
            << ": timer arm failed (unknown exception), timed feature disabled");
        return false;
    }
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
