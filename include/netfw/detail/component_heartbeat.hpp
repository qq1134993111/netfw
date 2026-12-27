#pragma once

#include "asio_compat.hpp"
#include "allocator.hpp"
#include "../error.hpp"
#include "../log.hpp"

#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <string>
#include <utility>

namespace netfw
{
namespace detail
{

template <typename Derived>
class HeartbeatComponent
{
public:
    using HeartbeatContentFn = std::function<std::string()>;

    void SetHeartbeat(std::uint32_t interval_ms, std::string content = {},
                      HeartbeatContentFn fn = {})
    {
        interval_ms_ = interval_ms;
        content_ = std::move(content);
        content_fn_ = std::move(fn);
        if (heartbeat_running_)
        {
            if (interval_ms_ == 0)
            {
                StopHeartbeat();
            }
            else
            {
                ArmTimer();
            }
        }
        else if (interval_ms_ != 0 &&
                 static_cast<Derived*>(this)->IsConnected())
        {
            // 连接已建立后才配置心跳（例如 Session/客户端 setter 投递到
            // strand 后的即时生效）：running 为 false 时也要自启动，
            // 否则只存配置、等下一次重连才发心跳。
            StartHeartbeat();
        }
    }

    void StartHeartbeat()
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (heartbeat_running_ || interval_ms_ == 0 || !derived.IsConnected())
        {
            return;
        }
        heartbeat_running_ = true;
        EnsureTimer();
        ArmTimer();
    }

    void StopHeartbeat() noexcept
    {
        Derived& derived = *static_cast<Derived*>(this);
        ++generation_;
        heartbeat_running_ = false;
        if (heartbeat_timer_)
        {
            try
            {
                heartbeat_timer_->cancel();
            }
            catch (const std::exception& error)
            {
                NETFW_LOG_NOEXCEPT(
                    ::netfw::LogLevel::Info, derived.GetLogSink(),
                    std::string("heartbeat timer cancel failed: ") + error.what());
            }
            catch (...)
            {
                NETFW_LOG_NOEXCEPT(::netfw::LogLevel::Info, derived.GetLogSink(),
                                   "heartbeat timer cancel failed: unknown exception");
            }
        }
    }

protected:
    HeartbeatComponent() = default;
    ~HeartbeatComponent() = default;

private:
    void EnsureTimer()
    {
        if (!heartbeat_timer_)
        {
            heartbeat_timer_ =
                std::make_unique<TimerType>(static_cast<Derived*>(this)->IoContext());
        }
    }

    void ArmTimer()
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (!heartbeat_running_ || interval_ms_ == 0 || !heartbeat_timer_)
        {
            return;
        }
        // 每次武装都生成新 generation，旧的已入 strand 队列的 handler
        // 到期时因 generation 不符而直接返回，避免重复发送与双循环。
        const std::uint64_t generation = ++generation_;
        SetTimerExpiry(*heartbeat_timer_, interval_ms_);
        std::weak_ptr<Derived> weak = derived.weak_from_this();
        heartbeat_timer_->async_wait(BindToStrand(
            derived.Strand(), MakeAllocHandler([weak, generation](const ErrorCode& ec) {
                if (auto self = weak.lock())
                {
                    self->OnHeartbeatTimer(ec, generation);
                }
            })));
    }

    void OnHeartbeatTimer(const ErrorCode& ec, std::uint64_t generation)
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (generation != generation_)
        {
            return;
        }
        if (ec == netfw::asio::error::operation_aborted)
        {
            return;
        }
        if (ec)
        {
            NETFW_LOG_WARN(derived.GetLogSink(),
                           "heartbeat timer failed: " + ec.message());
            heartbeat_running_ = false;
            return;
        }
        if (!heartbeat_running_ || !derived.IsConnected())
        {
            return;
        }

        std::string payload;
        if (content_fn_)
        {
            try
            {
                payload = content_fn_();
            }
            catch (const std::exception& error)
            {
                NETFW_LOG_ERROR(derived.GetLogSink(),
                                std::string("heartbeat generator threw: ") + error.what());
            }
            catch (...)
            {
                NETFW_LOG_ERROR(derived.GetLogSink(),
                                "heartbeat generator threw unknown exception");
            }
        }
        else
        {
            payload = content_;
        }

        if (!payload.empty())
        {
            const int result = derived.Send(std::move(payload));
            if (result != static_cast<int>(SendResult::Ok) &&
                result != static_cast<int>(SendResult::NotConnected))
            {
                NETFW_LOG_WARN(
                    derived.GetLogSink(),
                    std::string("heartbeat payload rejected: ") +
                        ToString(static_cast<SendResult>(result)));
            }
        }
        if (heartbeat_running_ && derived.IsConnected())
        {
            ArmTimer();
        }
    }

    std::uint32_t interval_ms_ = 0;
    std::string content_;
    HeartbeatContentFn content_fn_;
    std::unique_ptr<TimerType> heartbeat_timer_;
    bool heartbeat_running_ = false;
    std::uint64_t generation_ = 0;
};

} // namespace detail
} // namespace netfw
