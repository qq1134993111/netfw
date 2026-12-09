// netfw/detail/timer_slot.hpp - 单个 steady_timer 的轻量封装（内部）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/log.hpp"

#include <chrono>
#include <exception>
#include <memory>
#include <utility>

namespace netfw {
namespace detail {

// 持有一个 steady_timer，首次 arm 时才创建（创建失败则安静降级）。
//
// arm() 是模板：handler 直接交给 async_wait，不经过 std::function——
// type-erasure 会多一次堆分配和一次间接调用，而接收超时是每条读完成都会
// 重新 arm 的热路径。
//
// slot 不负责 handler 的生命周期：调用方捕获 weak_ptr/self，
// 定时器随所属组件销毁时 asio 会以 operation_aborted 派发一次迟到的回调。
class timer_slot {
public:
    timer_slot() = default;
    timer_slot(const timer_slot&) = delete;
    timer_slot& operator=(const timer_slot&) = delete;
    timer_slot(timer_slot&&) = default;
    timer_slot& operator=(timer_slot&&) = default;

    // 返回 false 表示定时器分配失败（调用方可据此决定是否降级/报错）。
    template <typename Handler>
    bool arm(net::io_context& io, int millis, Handler&& handler) {
        if (!timer_) {
            try {
                timer_ = std::make_unique<net::steady_timer>(io);
            } catch (const std::exception& e) {
                NETFW_LOG(LogLevel::Error,
                    "timer allocation failed: " << e.what());
                return false;
            }
        }
        timer_->expires_after(std::chrono::milliseconds(millis));
        timer_->async_wait(std::forward<Handler>(handler));
        return true;
    }

    // 取消挂起的等待并释放定时器（下次 arm 时重建）。
    // 用 error_code 版本：关闭/重置路径不能因为取消失败而抛出。
    void cancel() {
        if (!timer_)
            return;
        error_code ec;
        timer_->cancel(ec);
        timer_.reset();
    }

private:
    std::unique_ptr<net::steady_timer> timer_;
};

} // namespace detail
} // namespace netfw
