#pragma once

#include "asio_compat.hpp"
#include "allocator.hpp"
#include "../log.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <utility>

namespace netfw
{

// 重连退避回调的返回值：是否继续重连，以及本次实际等待的毫秒数。
struct BackoffDecision
{
    bool should_reconnect = true;
    std::uint32_t delay_ms = 0;
};

// retry_number 是即将安排的第几次重连（从 1 开始）；
// max_retries 是 SetReconnect 配置的最大重连次数；
// default_delay_ms 是 SetReconnect 配置的默认等待间隔。
using BackoffFn = std::function<BackoffDecision(int retry_number, int max_retries,
                                                std::uint32_t default_delay_ms)>;

namespace detail
{

// 客户端重连组件：所有状态方法在客户端 strand 上调用。
// max_attempts 表示首次失败后最多发起多少次重试；0 关闭重连。
template <typename Derived>
class ReconnectComponent
{
public:
    void SetReconnect(int max_retries, std::uint32_t default_delay_ms,
                      BackoffFn fn = {})
    {
        // dispatch 到所属 strand 写：ScheduleReconnect 已在 strand 上，
        // 配置读写因此不再需要锁。已在 strand 上时立即执行。
        auto self = static_cast<Derived*>(this)->shared_from_this();
        DispatchToStrand(
            static_cast<Derived*>(this)->Strand(),
            [self, max_retries, default_delay_ms,
             fn = std::move(fn)]() mutable {
                self->max_retries_ = (std::max)(0, max_retries);
                self->default_delay_ms_ = default_delay_ms;
                self->backoff_fn_ = std::move(fn);
            });
    }

    void ResetAttempts() noexcept
    {
        reconnect_attempts_ = 0;
    }

    std::size_t GetReconnectAttempts() const noexcept
    {
        return reconnect_attempts_;
    }

    // 返回 true 表示已安排下一次重连，下一次 BeginReconnectAttempt 在延迟后回调。
    bool ScheduleReconnect()
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (derived.IsStopRequested())
        {
            return false;
        }
        // 本函数只在 strand 上调用，配置的写也只在此 strand 上发生。
        const int max_retries = max_retries_;
        const std::uint32_t default_delay_ms = default_delay_ms_;
        const BackoffFn backoff = backoff_fn_;
        if (max_retries <= 0 ||
            reconnect_attempts_ >= static_cast<std::size_t>(max_retries))
        {
            return false;
        }
        if (!reconnect_timer_)
        {
            reconnect_timer_ = std::make_unique<TimerType>(derived.IoContext());
        }
        ++reconnect_attempts_;
        BackoffDecision decision{true, default_delay_ms};
        if (backoff)
        {
            try
            {
                decision = backoff(static_cast<int>(reconnect_attempts_), max_retries,
                                   default_delay_ms);
            }
            catch (const std::exception& error)
            {
                NETFW_LOG_ERROR(
                    derived.GetLogSink(),
                    std::string("reconnect backoff function threw: ") + error.what());
                return false;
            }
            catch (...)
            {
                NETFW_LOG_ERROR(derived.GetLogSink(),
                                "reconnect backoff function threw unknown exception");
                return false;
            }
        }
        if (!decision.should_reconnect)
        {
            return false;
        }
        const std::uint64_t generation = ++timer_generation_;
        SetTimerExpiry(*reconnect_timer_, decision.delay_ms);
        std::weak_ptr<Derived> weak = derived.weak_from_this();
        reconnect_timer_->async_wait(BindToStrand(
            derived.Strand(),
            MakeAllocHandler([weak, generation](const ErrorCode& ec) {
                auto self = weak.lock();
                if (!self)
                {
                    return;
                }
                if (ec == netfw::asio::error::operation_aborted)
                {
                    return;
                }
                if (ec)
                {
                    NETFW_LOG_WARN(self->GetLogSink(),
                                   "reconnect timer failed: " + ec.message());
                    return;
                }
                if (generation != self->timer_generation_ || self->IsStopRequested())
                {
                    return;
                }
                self->BeginReconnectAttempt();
            })));
        return true;
    }

    // 仅取消当前定时器；重试计数由 ResetAttempts() 在连接成功时清零。
    void CancelReconnect() noexcept
    {
        Derived& derived = *static_cast<Derived*>(this);
        ++timer_generation_;
        if (reconnect_timer_)
        {
            try
            {
                reconnect_timer_->cancel();
            }
            catch (const std::exception& error)
            {
                NETFW_LOG_NOEXCEPT(
                    ::netfw::LogLevel::Info, derived.GetLogSink(),
                    std::string("reconnect timer cancel failed: ") + error.what());
            }
            catch (...)
            {
                NETFW_LOG_NOEXCEPT(::netfw::LogLevel::Info, derived.GetLogSink(),
                                   "reconnect timer cancel failed: unknown exception");
            }
        }
    }

protected:
    ReconnectComponent() = default;
    ~ReconnectComponent() = default;

private:
    int max_retries_ = 0;
    std::uint32_t default_delay_ms_ = 0;
    BackoffFn backoff_fn_;

    // 以下只在 strand 上访问。
    std::size_t reconnect_attempts_ = 0;
    std::uint64_t timer_generation_ = 0;
    std::unique_ptr<TimerType> reconnect_timer_;
};

} // namespace detail
} // namespace netfw
