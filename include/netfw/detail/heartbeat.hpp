// netfw/detail/heartbeat.hpp - 心跳定时器组件（内部）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/detail/timer_slot.hpp"

#include <atomic>
#include <functional>
#include <memory>

namespace netfw {
namespace detail {

// 周期性驱动：每 interval 毫秒调用一次 on_tick，再由调用方决定发什么。
// 定时器 handler 捕获 weak owner——心跳是周期性的，捕获强 self 会让
// Session 形成自引用环（永不析构），所以这里必须用 weak。
//
// 线程约定：set_interval()/interval() 可从任意线程调用（atomic）；
// 其余方法只在会话 io 线程上调用。
class heartbeat {
public:
    explicit heartbeat(net::io_context& io) : io_(io) {}

    void set_interval(int millis) noexcept { interval_ms_.store(millis); }
    int interval() const noexcept { return interval_ms_.load(); }

    void set_on_tick(std::function<void()> callback) {
        on_tick_ = std::move(callback);
    }

    // io 线程：绑定存活检测用的 owner。
    void bind(std::weak_ptr<void> owner) { owner_ = std::move(owner); }

    // io 线程：开始心跳（interval <= 0 时不挂）。
    void start();
    // io 线程：interval 变更后重挂/取消。
    void reload();
    // io 线程：停止并解绑。
    void stop();

private:
    void arm();

    net::io_context& io_;
    timer_slot timer_;
    std::atomic<int> interval_ms_{0};
    std::weak_ptr<void> owner_;
    std::function<void()> on_tick_;
    bool running_ = false;
};

} // namespace detail
} // namespace netfw
