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
// 一起，Client 只负责在合适时机调用 Plan()/Arm()。
//
// Plan() 不碰 io，可直接单测；Arm()/Cancel() 只在客户端 io 线程调用。
// handler 捕获 weak owner，客户端析构后迟到的回调安全地变成 no-op。
class ReconnectScheduler {
public:
    using policy_fn =
        std::function<std::pair<bool, int>(int current, int max,
                                           int default_wait_ms)>;

    struct Decision {
        bool will_reconnect = false;
        int WaitMs = -1; // -1 = 使用默认间隔
    };

    ReconnectScheduler() = default;
    ReconnectScheduler(const ReconnectScheduler&) = delete;
    ReconnectScheduler& operator=(const ReconnectScheduler&) = delete;
    ReconnectScheduler(ReconnectScheduler&&) = default;
    ReconnectScheduler& operator=(ReconnectScheduler&&) = default;

    void Configure(int max_attempts, int interval_ms, policy_fn fn);
    // 只清除策略函数，保留次数/间隔配置（ClearCallbacks 用）。
    void ClearPolicyFn() noexcept { fn_ = {}; }
    int IntervalMs() const noexcept { return interval_ms_; }

    // 纯逻辑：根据当前尝试次数和用户是否主动停止，决定是否重连、等待多久。
    Decision Plan(int current_attempts, bool user_stop) const;

    void SetOnTimeout(std::function<void()> callback) {
        on_timeout_ = std::move(callback);
    }

    // Decision 对应的实际等待毫秒数（负值/缺省归一化）。
    int WaitMs(const Decision& d) const noexcept {
        int wait = d.WaitMs >= 0 ? d.WaitMs : interval_ms_;
        return wait < 0 ? 0 : wait;
    }

    // io 线程：按 Decision 等待后触发 on_timeout。
    // 定时器分配失败（OOM）按进程级异常处理，不在这里降级。
    void Arm(netfw::IoContext& io, const Decision& d,
             std::weak_ptr<void> owner);

    // io 线程：取消等待。
    void Cancel() { timer_.Cancel(); }

private:
    TimerSlot timer_;
    std::function<void()> on_timeout_;
    int max_attempts_ = 0; // <= 0 表示不限次数
    int interval_ms_ = 3000;
    policy_fn fn_;
};

} // namespace detail
} // namespace netfw
