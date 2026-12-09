// netfw/detail/reconnect_policy.cpp - 客户端重连策略实现（内部）
#include "netfw/detail/reconnect_policy.hpp"

#include "netfw/log.hpp"

#include <exception>

namespace netfw {
namespace detail {

void reconnect_policy::configure(int max_attempts, int interval_ms,
                                 policy_fn fn) {
    max_attempts_ = max_attempts;
    interval_ms_ = interval_ms;
    fn_ = std::move(fn);
}

std::pair<bool, int> reconnect_policy::decide(int current_attempts,
                                              bool user_stop) const {
    if (user_stop)
        return {false, -1};

    if (fn_) {
        // 策略函数返回 want=false 表示"不再重连"（例如达到最大次数）；
        // 配置的上限（max_attempts_ > 0 时 current < max）同样要满足。
        bool want = false;
        int wait = 0;
        try {
            auto result = fn_(current_attempts, max_attempts_, interval_ms_);
            want = result.first;
            wait = result.second;
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "reconnect policy threw: " << e.what());
            return {false, -1};
        }
        if (!want)
            return {false, -1};
        if (max_attempts_ > 0 && current_attempts >= max_attempts_)
            return {false, -1}; // 配置的上限优先于策略 fn 的"想重连"
        // 负值按 0（立即重连）处理，避免传给 expires_after。
        if (wait < 0)
            wait = 0;
        return {true, wait};
    }

    if (max_attempts_ <= 0)
        return {true, -1}; // 不限次数
    return {current_attempts < max_attempts_, -1};
}

} // namespace detail
} // namespace netfw
