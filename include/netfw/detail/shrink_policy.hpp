// netfw/detail/shrink_policy.hpp - streambuf 收缩策略（内部，纯逻辑）
#pragma once

#include <cstddef>
#include <cstdint>

namespace netfw {
namespace detail {

// 收缩策略：交付过一条至少 threshold 字节的消息后，若连续 below_count
// 条消息都低于该阈值，就认为大包已经过去，可以释放内部缓冲区。
// 默认关闭（threshold == 0 或 below_count <= 0 时永不触发）。
//
// 只负责状态判断，不持有 buffer、不做替换——由 Session 决定何时真正收缩。
class shrink_policy {
public:
    void configure(std::size_t threshold, int below_count) noexcept {
        threshold_ = threshold;
        below_count_ = below_count;
    }

    std::size_t threshold() const noexcept { return threshold_; }
    int below_count() const noexcept { return below_count_; }

    // 观察一条已交付消息的长度；返回 true 表示"现在可以收缩了"。
    // 返回 true 时内部状态已复位，调用方即使因为 buffer 还有残留而放弃
    // 收缩，也不会在下一轮重复触发。
    bool observe(std::size_t delivered) noexcept {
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
