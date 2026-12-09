// netfw/detail/reconnect_policy.hpp - 客户端重连策略（内部，纯逻辑）
#pragma once

#include <functional>
#include <utility>

namespace netfw {
namespace detail {

// 重连决策：根据当前尝试次数、上限、默认间隔和可选策略函数，
// 判断是否继续重连以及等待多久。不持有 io/定时器，可直接单测。
class reconnect_policy {
public:
    using policy_fn =
        std::function<std::pair<bool, int>(int current, int max,
                                           int default_wait_ms)>;

    void configure(int max_attempts, int interval_ms, policy_fn fn);

    // 只清除策略函数，保留次数/间隔配置（clear_callbacks 用）。
    void clear_policy_fn() noexcept { fn_ = {}; }

    int interval_ms() const noexcept { return interval_ms_; }
    int max_attempts() const noexcept { return max_attempts_; }

    // 返回 {是否重连, 等待毫秒}。等待为 -1 表示使用默认间隔。
    // user_stop 为 true 时永不重连。
    std::pair<bool, int> decide(int current_attempts, bool user_stop) const;

private:
    int max_attempts_ = 0; // <= 0 表示不限次数
    int interval_ms_ = 3000;
    policy_fn fn_;
};

} // namespace detail
} // namespace netfw
