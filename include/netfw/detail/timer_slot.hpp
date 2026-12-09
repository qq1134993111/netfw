// netfw/detail/timer_slot.hpp - 单个 steady_timer 的轻量封装（内部）
#pragma once

#include "netfw/compat.hpp"

#include <chrono>
#include <memory>
#include <utility>

namespace netfw {
namespace detail {

// 持有一个 steady_timer，首次 Arm 时才创建。分配失败（OOM）不在这里
// 捕获：留给 io_context 的 runner 按进程级内存枯竭处理。
//
// Arm() 是模板：handler 直接交给 async_wait，不经过 std::function——
// type-erasure 会多一次堆分配和一次间接调用，而接收超时是每条读完成都会
// 重新 Arm 的热路径。
//
// slot 不负责 handler 的生命周期：调用方捕获 weak_ptr/self，
// 定时器随所属组件销毁时 asio 会以 operation_aborted 派发一次迟到的回调。
class TimerSlot {
public:
    TimerSlot() = default;
    TimerSlot(const TimerSlot&) = delete;
    TimerSlot& operator=(const TimerSlot&) = delete;
    TimerSlot(TimerSlot&&) = default;
    TimerSlot& operator=(TimerSlot&&) = default;

    template <typename Handler>
    void Arm(net::io_context& io, int millis, Handler&& handler) {
        if (!timer_)
            timer_ = std::make_unique<net::steady_timer>(io);
        timer_->expires_after(std::chrono::milliseconds(millis));
        timer_->async_wait(std::forward<Handler>(handler));
    }

    // 取消挂起的等待并释放定时器（下次 Arm 时重建）。
    // 用 error_code 版本：关闭/重置路径不能因为取消失败而抛出。
    void Cancel() {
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
