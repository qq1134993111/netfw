#pragma once

#include "detail/asio_compat.hpp"

#include <cstdint>

namespace netfw
{

// 仅用于主动发送接口；异步回调仍严格使用 Asio 原生 ErrorCode。
enum class SendResult : std::int32_t
{
    Ok = 0,
    NotConnected = -1,
    QueueFull = -2,
    InvalidArg = -3,
    InternalError = -4,
};

enum class LifecycleResult : std::int32_t
{
    Failed = -1,
    Ok = 0,
    InProgress = 1,
    Timeout = 2,
};

enum class LifecycleState
{
    Stopped,
    Starting,
    Running,
    Stopping,
};

enum class TlsVerifyMode
{
    None,
    Peer,
    PeerFailIfNoCert,
};

inline const char* ToString(SendResult code) noexcept
{
    switch (code)
    {
    case SendResult::Ok:
        return "Ok";
    case SendResult::NotConnected:
        return "NotConnected";
    case SendResult::QueueFull:
        return "QueueFull";
    case SendResult::InvalidArg:
        return "InvalidArg";
    case SendResult::InternalError:
        return "InternalError";
    }
    return "Unknown";
}

inline const char* ToString(LifecycleResult result) noexcept
{
    switch (result)
    {
    case LifecycleResult::Failed:
        return "Failed";
    case LifecycleResult::Ok:
        return "Ok";
    case LifecycleResult::InProgress:
        return "InProgress";
    case LifecycleResult::Timeout:
        return "Timeout";
    }
    return "Unknown";
}

inline const char* ToString(LifecycleState state) noexcept
{
    switch (state)
    {
    case LifecycleState::Stopped:
        return "Stopped";
    case LifecycleState::Starting:
        return "Starting";
    case LifecycleState::Running:
        return "Running";
    case LifecycleState::Stopping:
        return "Stopping";
    }
    return "Unknown";
}

} // namespace netfw
