// netfw/detail/heartbeat.cpp - 心跳定时器组件实现（内部）
#include "netfw/detail/heartbeat.hpp"

namespace netfw {
namespace detail {

void heartbeat::start() {
    running_ = true;
    arm();
}

void heartbeat::reload() {
    if (running_) {
        arm(); // arm 内部处理 interval <= 0 的取消
        return;
    }
    if (interval_ms_.load() <= 0)
        timer_.cancel();
}

void heartbeat::stop() {
    running_ = false;
    owner_.reset();
    timer_.cancel();
}

void heartbeat::arm() {
    const int ms = interval_ms_.load();
    if (!running_ || ms <= 0) {
        timer_.cancel();
        return;
    }
    // 必须 weak：周期定时器若捕获强 self 会形成自引用环，Session 永不析构。
    auto weak = owner_;
    timer_.arm(io_, ms, [this, weak](const error_code& ec) {
        if (ec)
            return;
        if (!weak.lock())
            return;
        if (on_tick_)
            on_tick_();
        if (running_) // on_tick 里可能调用了 stop()
            arm();    // 串联下一次心跳
    });
}

} // namespace detail
} // namespace netfw
