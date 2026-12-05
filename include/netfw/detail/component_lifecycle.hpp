#pragma once

#include "../config.hpp"
#include "../error.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <utility>

namespace netfw
{
namespace detail
{

// ServerCore / ClientCore 共用生命周期控制组件：保存控制锁、条件变量、
// 状态、generation、stop_requested、last_error 以及启动结果等待原语。
// 具体状态枚举由使用方提供，状态流转规则仍由各自的 Core 决定。
template <typename State>
class LifecycleControl
{
public:
    State GetState() const noexcept
    {
        return state_.load(std::memory_order_acquire);
    }

    void SetState(State state) noexcept
    {
        state_.store(state, std::memory_order_release);
    }

    std::uint64_t GetGeneration() const noexcept
    {
        return generation_.load(std::memory_order_acquire);
    }

    std::uint64_t AdvanceGeneration() noexcept
    {
        return generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
    }

    bool IsStopRequested() const noexcept
    {
        return stop_requested_.load(std::memory_order_acquire);
    }

    void SetStopRequested(bool requested) noexcept
    {
        stop_requested_.store(requested, std::memory_order_release);
    }

    std::unique_lock<std::mutex> Lock() const
    {
        return std::unique_lock<std::mutex>(mutex_);
    }

    void NotifyAll() noexcept
    {
        cv_.notify_all();
    }

    std::string GetLastError() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return last_error_;
    }

    // 调用方必须已持有 Lock()。
    void SetLastErrorLocked(std::string message)
    {
        last_error_ = std::move(message);
    }

    void ClearLastErrorLocked()
    {
        last_error_.clear();
    }

    // 调用方必须已持有 Lock()。
    void ResetStartOutcomeLocked(std::uint64_t generation) noexcept
    {
        pending_start_generation_ = generation;
        start_finished_generation_ = 0;
        start_result_ = LifecycleResult::Failed;
        // 唤醒旧 generation 的 waiter：pending 已换代，它们应立即返回
        // Failed，而不是睡满整个超时。
        cv_.notify_all();
    }

    // 调用方必须已持有 Lock()。
    void MarkStartFinishedLocked(std::uint64_t generation, LifecycleResult result) noexcept
    {
        // 只接受当前启动请求的结果。回调里再次 Start 时，旧 generation 的
        // 迟到结果不能覆盖新一轮的 outcome 槽。
        if (generation == pending_start_generation_ &&
            start_finished_generation_ == 0)
        {
            start_finished_generation_ = generation;
            start_result_ = result;
        }
    }

    void MarkStartFinished(std::uint64_t generation, LifecycleResult result)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            MarkStartFinishedLocked(generation, result);
        }
        cv_.notify_all();
    }

    // 调用方必须已持有 Lock()。
    std::uint64_t GetStartFinishedGenerationLocked() const noexcept
    {
        return start_finished_generation_;
    }

    // 调用方必须已持有 Lock()。
    void SetStartOutcomeLocked(std::uint64_t generation, LifecycleResult result) noexcept
    {
        pending_start_generation_ = generation;
        start_finished_generation_ = generation;
        start_result_ = result;
    }

    // 客户端 Start(wait=true)：等待本次启动的显式结果。
    LifecycleResult WaitForStartOutcome(std::uint64_t generation) const
    {
        auto lock = Lock();
        const auto deadline =
            std::chrono::steady_clock::now() +
            std::chrono::milliseconds(NETFW_LIFECYCLE_WAIT_TIMEOUT_MS);
        for (;;)
        {
            if (start_finished_generation_ == generation)
            {
                return start_result_;
            }
            // generation 可能因 Stop 已先行推进，但只要该 generation 的启动
            // outcome 槽仍归它所有，就必须继续等回调返回后写入结果；
            // 不能因为一次 spurious wake 或 Stop 就过早返回 Failed。
            // 新一轮 Start 会重置 pending_start_generation_，那是可以放弃
            // 旧等待的明确信号。
            if (pending_start_generation_ != generation)
            {
                return LifecycleResult::Failed;
            }
            if (cv_.wait_until(lock, deadline) == std::cv_status::timeout)
            {
                return LifecycleResult::Timeout;
            }
        }
    }

    // 服务端 Start(wait=true)：等待进入 Running 或失败回到 Stopped。
    LifecycleResult WaitForStartState(std::uint64_t generation,
                                      State running_state, State stopped_state) const
    {
        auto lock = Lock();
        const auto deadline =
            std::chrono::steady_clock::now() +
            std::chrono::milliseconds(NETFW_LIFECYCLE_WAIT_TIMEOUT_MS);
        for (;;)
        {
            if (generation_.load(std::memory_order_acquire) != generation)
            {
                return LifecycleResult::Failed;
            }
            const State current = state_.load(std::memory_order_acquire);
            if (current == running_state)
            {
                return LifecycleResult::Ok;
            }
            if (current == stopped_state)
            {
                return LifecycleResult::Failed;
            }
            if (cv_.wait_until(lock, deadline) == std::cv_status::timeout)
            {
                return LifecycleResult::Timeout;
            }
        }
    }

    // Stop(wait=true) 的共用等待：状态回到 Stopped，或 generation 被更新。
    LifecycleResult WaitForStop(std::uint64_t generation, State stopped_state) const
    {
        auto lock = Lock();
        const auto deadline =
            std::chrono::steady_clock::now() +
            std::chrono::milliseconds(NETFW_LIFECYCLE_WAIT_TIMEOUT_MS);
        for (;;)
        {
            if (state_.load(std::memory_order_acquire) == stopped_state)
            {
                return LifecycleResult::Ok;
            }
            if (generation_.load(std::memory_order_acquire) != generation)
            {
                return LifecycleResult::Ok;
            }
            if (cv_.wait_until(lock, deadline) == std::cv_status::timeout)
            {
                return LifecycleResult::Timeout;
            }
        }
    }

    // Stop(true) 还需要等待正在执行的终止用户回调返回。回调自己调用
    // Stop 时要避免自等待，因此调用方只在非工作线程进入该等待。
    // 调用方必须已持有 Lock() 时调用 Begin；计数与状态在同一把锁下发布。
    void BeginTerminalCallbackLocked() noexcept
    {
        ++terminal_callbacks_;
    }

    bool HasTerminalCallbacksLocked() const noexcept
    {
        return terminal_callbacks_ != 0;
    }

    void EndTerminalCallback() noexcept
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (terminal_callbacks_ != 0)
            {
                --terminal_callbacks_;
            }
        }
        cv_.notify_all();
    }

    LifecycleResult WaitForTerminalCallbacks() const
    {
        auto lock = Lock();
        const auto deadline =
            std::chrono::steady_clock::now() +
            std::chrono::milliseconds(NETFW_LIFECYCLE_WAIT_TIMEOUT_MS);
        for (;;)
        {
            if (terminal_callbacks_ == 0)
            {
                return LifecycleResult::Ok;
            }
            if (cv_.wait_until(lock, deadline) == std::cv_status::timeout)
            {
                return LifecycleResult::Timeout;
            }
        }
    }

private:
    std::atomic<State> state_{State::Stopped};
    std::atomic<std::uint64_t> generation_{0};
    std::atomic<bool> stop_requested_{false};
    mutable std::mutex mutex_;
    mutable std::condition_variable cv_;
    std::uint64_t start_finished_generation_ = 0;
    std::uint64_t pending_start_generation_ = 0;
    LifecycleResult start_result_ = LifecycleResult::Failed;
    std::size_t terminal_callbacks_ = 0;
    std::string last_error_;
};

} // namespace detail
} // namespace netfw
