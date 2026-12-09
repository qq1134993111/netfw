// netfw/detail/recv_timeout.cpp - 接收超时组件实现（内部）
#include "netfw/detail/recv_timeout.hpp"

namespace netfw {
namespace detail {

void RecvTimeout::Start() {
    running_ = true;
    Arm();
}

void RecvTimeout::Touch() {
    if (running_)
        Arm();
}

void RecvTimeout::Reload() {
    if (running_) {
        Arm(); // Arm 内部处理 Interval <= 0 的取消
        return;
    }
    if (interval_ms_.load() <= 0)
        timer_.Cancel();
}

void RecvTimeout::Stop() {
    running_ = false;
    owner_.reset();
    timer_.Cancel();
}

void RecvTimeout::Arm() {
    const int ms = interval_ms_.load();
    if (!running_ || ms <= 0) {
        timer_.Cancel();
        return;
    }
    // handler 用弱引用：已取消的定时器仍会派发一次（operation_aborted），
    // 那次派发可能与 ~Session 竞争，lock 失败就安全地 no-op。
    auto weak = owner_;
    timer_.Arm(io_, ms, [this, weak](const error_code& ec) {
        if (ec)
            return; // 已取消 / 已关闭
        // 必须把 lock 的结果存下来：临时 shared_ptr 在 if 条件结束后就析构，
        // 那之后再用 this 可能已经被 ~Session 释放。
        if (auto keep = weak.lock()) {
            if (on_timeout_)
                on_timeout_();
        }
    });
}

} // namespace detail
} // namespace netfw
