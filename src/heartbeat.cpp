// netfw/detail/heartbeat.cpp - 心跳定时器组件实现（内部）
#include "netfw/detail/heartbeat.hpp"

namespace netfw {
namespace detail {

void Heartbeat::Start(netfw::IoContext& io, std::weak_ptr<void> owner) {
    io_ = &io;
    owner_ = std::move(owner);
    running_ = true;
    Arm();
}

void Heartbeat::Reload() {
    if (running_) {
        Arm(); // Arm 内部处理 Interval <= 0 的取消
        return;
    }
    if (interval_ms_.load() <= 0)
        timer_.Cancel();
}

void Heartbeat::Stop() {
    running_ = false;
    owner_.reset();
    timer_.Cancel();
}

void Heartbeat::Arm() {
    if (!io_)
        return;
    const int ms = interval_ms_.load();
    if (!running_ || ms <= 0) {
        timer_.Cancel();
        return;
    }
    // 必须 weak：周期定时器若捕获强 self 会形成自引用环，Session 永不析构。
    auto weak = owner_;
    timer_.Arm(*io_, ms, [this, weak](const error_code& ec) {
        if (ec)
            return;
        // 必须把 lock 的结果存下来：临时 shared_ptr 在 if 条件结束后就析构，
        // 那之后再用 this 可能已经被 ~Session 释放。
        if (auto keep = weak.lock()) {
            if (on_tick_)
                on_tick_();
            if (running_) // on_tick 里可能调用了 Stop()
                Arm();    // 串联下一次心跳
        }
    });
}

} // namespace detail
} // namespace netfw
