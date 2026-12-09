// netfw/detail/shrink_policy.hpp - streambuf 收缩策略（内部，纯逻辑）
#pragma once

#include <cstddef>
#include <cstdint>

namespace netfw {
namespace detail {

// 收缩策略：交付过一条至少 Threshold 字节的消息后，若连续 BelowCount
// 条消息都低于该阈值，就认为大包已经过去，可以释放内部缓冲区。
// 默认关闭（Threshold == 0 或 BelowCount <= 0 时永不触发）。
//
// 只负责状态判断，不持有 buffer、不做替换——由 Session 决定何时真正收缩。
class ShrinkPolicy {
public:
    void Configure(std::size_t Threshold, int BelowCount) noexcept {
        threshold_ = Threshold;
        below_count_ = BelowCount;
    }

    std::size_t Threshold() const noexcept { return threshold_; }
    int BelowCount() const noexcept { return below_count_; }

    // 观察一条已交付消息的长度；返回 true 表示"现在可以收缩了"。
    // 返回 true 时内部状态已复位，调用方即使因为 buffer 还有残留而放弃
    // 收缩，也不会在下一轮重复触发。
    bool Observe(std::size_t delivered) noexcept {
        if (threshold_ == 0 || below_count_ <= 0)
            return false;
        if (delivered >= threshold_) {
            saw_big_message_ = true;
            below_streak_ = 0;
            return false;
        }
        if (!saw_big_message_)
            return false;
        if (++below_streak_ < below_count_)
            return false;
        below_streak_ = 0;
        saw_big_message_ = false;
        return true;
    }

private:
    std::size_t threshold_ = 0;
    int below_count_ = 0;
    bool saw_big_message_ = false;
    int below_streak_ = 0;
};

} // namespace detail
} // namespace netfw
