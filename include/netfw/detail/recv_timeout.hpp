// netfw/detail/recv_timeout.hpp - 接收超时组件（内部）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/detail/timer_slot.hpp"

#include <atomic>
#include <functional>
#include <memory>

namespace netfw {
namespace detail {

// 入站静默看门狗：窗口内没有数据到达时调用 on_timeout。
//
// 线程约定：set_interval()/interval() 可从任意线程调用（atomic）；
// 其余方法只在会话 io 线程上调用。定时器 handler 捕获 weak owner，
// 会话析构后迟到的回调安全地变成 no-op。
class recv_timeout {
public:
    explicit recv_timeout(net::io_context& io) : io_(io) {}

    void set_interval(int millis) noexcept { interval_ms_.store(millis); }
    int interval() const noexcept { return interval_ms_.load(); }

    void set_on_timeout(std::function<void()> callback) {
        on_timeout_ = std::move(callback);
    }

    // io 线程：绑定存活检测用的 owner（由会话在 start() 时传入）。
    void bind(std::weak_ptr<void> owner) { owner_ = std::move(owner); }

    // io 线程：开始计时（interval <= 0 时不挂）。
    void start();
    // io 线程：读到数据，重置窗口。
    void touch();
    // io 线程：interval 变更后重挂/取消。
    void reload();
    // io 线程：取消并解绑。
    void stop();

private:
    void arm();

    net::io_context& io_;
    timer_slot timer_;
    std::atomic<int> interval_ms_{0};
    std::weak_ptr<void> owner_;
    std::function<void()> on_timeout_;
    bool running_ = false;
};

} // namespace detail
} // namespace netfw
