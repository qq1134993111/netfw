#pragma once

#include "asio_compat.hpp"
#include "allocator.hpp"
#include "../log.hpp"

#include <cstdint>
#include <memory>

namespace netfw
{
namespace detail
{

template <typename Derived>
class TimeoutComponent
{
public:
    // 0 表示关闭接收空闲超时。
    // 运行中设置时立即重新计时：连接已可读则从此刻起算新的空闲窗口，
    // 而不是等下一次读到数据才生效。
    void SetReadTimeout(std::uint32_t timeout_ms)
    {
        timeout_ms_ = timeout_ms;
        if (timeout_ms_ == 0)
        {
            CancelReadTimeout();
            return;
        }
        if (static_cast<Derived*>(this)->IsReadable())
        {
            ResetReadTimeout();
        }
    }

    // 每次读到有效字节时重新计时；旧定时器以 operation_aborted 完成并被忽略。
    void ResetReadTimeout()
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (timeout_ms_ == 0 || !derived.IsReadable())
        {
            return;
        }
        if (!timeout_timer_)
        {
            timeout_timer_ = std::make_unique<TimerType>(derived.IoContext());
        }
        const std::uint64_t generation = ++timeout_generation_;
        timeout_running_ = true;
        SetTimerExpiry(*timeout_timer_, timeout_ms_);
        std::weak_ptr<Derived> weak = derived.weak_from_this();
        timeout_timer_->async_wait(BindToStrand(
            derived.Strand(),
            MakeAllocHandler([weak, generation](const ErrorCode& ec) {
                if (auto self = weak.lock())
                {
                    self->OnReadTimeoutTimer(ec, generation);
                }
            })));
    }

    void CancelReadTimeout() noexcept
    {
        Derived& derived = *static_cast<Derived*>(this);
        ++timeout_generation_;
        timeout_running_ = false;
        if (timeout_timer_)
        {
            try
            {
                timeout_timer_->cancel();
            }
            catch (const std::exception& error)
            {
                NETFW_LOG_NOEXCEPT(
                    ::netfw::LogLevel::Info, derived.GetLogSink(),
                    std::string("read timeout timer cancel failed: ") + error.what());
            }
            catch (...)
            {
                NETFW_LOG_NOEXCEPT(::netfw::LogLevel::Info, derived.GetLogSink(),
                                   "read timeout timer cancel failed: unknown exception");
            }
        }
    }

protected:
    TimeoutComponent() = default;
    ~TimeoutComponent() = default;

private:
    void OnReadTimeoutTimer(const ErrorCode& ec, std::uint64_t generation)
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (ec == netfw::asio::error::operation_aborted)
        {
            return;
        }
        if (ec)
        {
            NETFW_LOG_WARN(derived.GetLogSink(),
                           "read timeout timer failed: " + ec.message());
            return;
        }
        if (generation != timeout_generation_ || !timeout_running_ ||
            timeout_ms_ == 0 || !derived.IsReadable())
        {
            return;
        }
        timeout_running_ = false;
        derived.HandleReadTimeout();
    }

    std::uint32_t timeout_ms_ = 0;
    std::unique_ptr<TimerType> timeout_timer_;
    bool timeout_running_ = false;
    std::uint64_t timeout_generation_ = 0;
};

} // namespace detail
} // namespace netfw
