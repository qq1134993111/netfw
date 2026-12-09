// netfw/detail/reconnect_scheduler.hpp - 客户端重连决策 + 等待定时器（内部）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/detail/timer_slot.hpp"

#include <functional>
#include <memory>
#include <utility>

namespace netfw {
namespace detail {

// 重连调度：把"是否重连/等多久"的纯逻辑和"等待到期后重试"的定时器放在
// 一起，Client 只负责在合适时机调用 plan()/arm()。
//
// plan() 不碰 io，可直接单测；arm()/cancel() 只在客户端 io 线程调用。
// handler 捕获 weak owner，客户端析构后迟到的回调安全地变成 no-op。
class reconnect_scheduler {
public:
    using policy_fn =
        std::function<std::pair<bool, int>(int current, int max,
                                           int default_wait_ms)>;

    struct decision {
        bool will_reconnect = false;
        int wait_ms = -1; // -1 = 使用默认间隔
    };

    reconnect_scheduler() = default;
    reconnect_scheduler(const reconnect_scheduler&) = delete;
    reconnect_scheduler& operator=(const reconnect_scheduler&) = delete;
    reconnect_scheduler(reconnect_scheduler&&) = default;
    reconnect_scheduler& operator=(reconnect_scheduler&&) = default;

    void configure(int max_attempts, int interval_ms, policy_fn fn);
    // 只清除策略函数，保留次数/间隔配置（clear_callbacks 用）。
    void clear_policy_fn() noexcept { fn_ = {}; }
    int interval_ms() const noexcept { return interval_ms_; }

    // 纯逻辑：根据当前尝试次数和用户是否主动停止，决定是否重连、等待多久。
    decision plan(int current_attempts, bool user_stop) const;

    void set_on_timeout(std::function<void()> callback) {
        on_timeout_ = std::move(callback);
    }

    // decision 对应的实际等待毫秒数（负值/缺省归一化）。
    int wait_ms(const decision& d) const noexcept {
        int wait = d.wait_ms >= 0 ? d.wait_ms : interval_ms_;
        return wait < 0 ? 0 : wait;
    }

    // io 线程：按 decision 等待后触发 on_timeout。
    // 返回 false 表示定时器分配失败（调用方应记录日志并停止重连链）。
    bool arm(net::io_context& io, const decision& d,
             std::weak_ptr<void> owner);

    // io 线程：取消等待。
    void cancel() { timer_.cancel(); }

private:
    timer_slot timer_;
    std::function<void()> on_timeout_;
    int max_attempts_ = 0; // <= 0 表示不限次数
    int interval_ms_ = 3000;
    policy_fn fn_;
};

} // namespace detail
} // namespace netfw
