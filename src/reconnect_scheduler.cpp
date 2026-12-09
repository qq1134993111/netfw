// netfw/detail/reconnect_scheduler.cpp - 客户端重连调度实现（内部）
#include "netfw/detail/reconnect_scheduler.hpp"

#include "netfw/log.hpp"

#include <exception>

namespace netfw {
namespace detail {

void reconnect_scheduler::configure(int max_attempts, int interval_ms,
                                    policy_fn fn) {
    max_attempts_ = max_attempts;
    interval_ms_ = interval_ms;
    fn_ = std::move(fn);
}

reconnect_scheduler::decision reconnect_scheduler::plan(
    int current_attempts, bool user_stop) const {
    decision d;
    if (user_stop)
        return d;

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
            return d;
        }
        if (!want)
            return d;
        if (max_attempts_ > 0 && current_attempts >= max_attempts_)
            return d; // 配置的上限优先于策略 fn 的"想重连"
        d.will_reconnect = true;
        d.wait_ms = wait < 0 ? 0 : wait; // 负值按立即重连处理
        return d;
    }

    if (max_attempts_ <= 0) {
        d.will_reconnect = true; // 不限次数，使用默认间隔
        return d;
    }
    d.will_reconnect = current_attempts < max_attempts_;
    return d;
}

void reconnect_scheduler::arm(net::io_context& io, const decision& d,
                              std::weak_ptr<void> owner) {
    return timer_.arm(
        io, wait_ms(d), [this, owner = std::move(owner)](const error_code& ec) {
            if (ec)
                return; // 已取消 / 客户端已析构
            // 保存 lock 结果：临时 shared_ptr 在 if 条件结束后就析构。
            if (auto keep = owner.lock()) {
                if (on_timeout_)
                    on_timeout_();
            }
        });
}

} // namespace detail
} // namespace netfw
