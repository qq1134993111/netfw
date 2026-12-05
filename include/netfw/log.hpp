#pragma once

#include "detail/asio_compat.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace netfw
{

enum class LogLevel
{
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
};

using LoggerCallback = std::function<void(
    LogLevel level, const std::string& msg, const char* filename,
    const char* func, std::uint32_t line)>;

namespace detail
{

struct GlobalLogState
{
    std::mutex mutex;
    std::shared_ptr<const LoggerCallback> callback;
    std::atomic<int> minimum_level{static_cast<int>(LogLevel::Info)};
};

inline GlobalLogState& GetGlobalLogState()
{
    static GlobalLogState state;
    return state;
}

inline std::shared_ptr<const LoggerCallback> GetGlobalLogger()
{
    auto& state = GetGlobalLogState();
    std::lock_guard<std::mutex> lock(state.mutex);
    return state.callback;
}

} // namespace detail

// 设置全局默认日志回调；传入空回调关闭全局日志。
inline void SetLogger(LoggerCallback logger)
{
    auto& state = detail::GetGlobalLogState();
    std::shared_ptr<const LoggerCallback> replacement;
    if (logger)
    {
        replacement = std::make_shared<const LoggerCallback>(std::move(logger));
    }
    std::shared_ptr<const LoggerCallback> old;
    {
        std::lock_guard<std::mutex> lock(state.mutex);
        old = std::move(state.callback);
        state.callback = std::move(replacement);
    }
}

inline void SetLogLevel(LogLevel level)
{
    detail::GetGlobalLogState().minimum_level.store(
        static_cast<int>(level), std::memory_order_relaxed);
}

inline LogLevel GetLogLevel() noexcept
{
    return static_cast<LogLevel>(
        detail::GetGlobalLogState().minimum_level.load(std::memory_order_relaxed));
}

// 实例级日志覆盖：未设置 override 时回退全局回调；
// 一旦设置（包括空回调），该实例不再使用全局回调。
class LogSink
{
public:
    void SetLogger(LoggerCallback logger)
    {
        std::shared_ptr<const LoggerCallback> replacement;
        if (logger)
        {
            replacement = std::make_shared<const LoggerCallback>(std::move(logger));
        }
        std::shared_ptr<const LoggerCallback> old;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            old = std::move(override_callback_);
            override_callback_ = std::move(replacement);
            has_override_ = true;
        }
    }

    void ClearLoggerOverride()
    {
        std::shared_ptr<const LoggerCallback> old;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            old = std::move(override_callback_);
            has_override_ = false;
        }
    }

    bool HasOverride() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return has_override_;
    }

    bool IsEnabled(LogLevel level) const
    {
        if (static_cast<int>(level) <
            static_cast<int>(GetLogLevel()))
        {
            return false;
        }
        std::shared_ptr<const LoggerCallback> callback;
        bool override_set = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            callback = override_callback_;
            override_set = has_override_;
        }
        if (override_set)
        {
            return callback && *callback;
        }
        const auto global = detail::GetGlobalLogger();
        return global && *global;
    }

    void Write(LogLevel level, std::string message, const char* filename,
               const char* func, std::uint32_t line) const
    {
        if (static_cast<int>(level) < static_cast<int>(GetLogLevel()))
        {
            return;
        }
        std::shared_ptr<const LoggerCallback> callback;
        bool override_set = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            callback = override_callback_;
            override_set = has_override_;
        }
        if (!override_set)
        {
            callback = detail::GetGlobalLogger();
        }
        if (!callback || !*callback)
        {
            return;
        }
        try
        {
            (*callback)(level, message, filename, func, line);
        }
        catch (const std::exception& error)
        {
            std::fprintf(stderr,
                         "netfw: logger callback threw at %s:%d: %s\n",
                         __func__, __LINE__, error.what());
        }
        catch (...)
        {
            std::fprintf(stderr,
                         "netfw: logger callback threw unknown exception at %s:%d\n",
                         __func__, __LINE__);
        }
    }

private:
    mutable std::mutex mutex_;
    std::shared_ptr<const LoggerCallback> override_callback_;
    bool has_override_ = false;
};

// 不再标 noexcept：内部取 mutex 可能抛 std::system_error，
// 调用方在 noexcept 函数内使用时应意识到这一例外。
inline bool ShouldLog(LogLevel level, const LogSink* sink = nullptr)
{
    if (static_cast<int>(level) <
        detail::GetGlobalLogState().minimum_level.load(std::memory_order_relaxed))
    {
        return false;
    }
    if (sink != nullptr)
    {
        return sink->IsEnabled(level);
    }
    const auto global = detail::GetGlobalLogger();
    return global && *global;
}

inline void WriteLog(LogLevel level, const LogSink* sink, std::string message,
                     const char* filename, const char* func, std::uint32_t line)
{
    if (sink != nullptr)
    {
        sink->Write(level, std::move(message), filename, func, line);
        return;
    }
    const auto callback = detail::GetGlobalLogger();
    if (!callback || !*callback)
    {
        return;
    }
    try
    {
        (*callback)(level, message, filename, func, line);
    }
    catch (const std::exception& error)
    {
        std::fprintf(stderr,
                     "netfw: global logger callback threw at %s:%d: %s\n",
                     __func__, __LINE__, error.what());
    }
    catch (...)
    {
        std::fprintf(stderr,
                     "netfw: global logger callback threw unknown exception at %s:%d\n",
                     __func__, __LINE__);
    }
}

// 回显配置/外部提供的字符串时剔除控制字符，避免日志注入与终端转义序列。
// 可打印 ASCII 之外的多字节 UTF-8 字节原样保留（只按字节过滤 C0/DEL）。
inline std::string SanitizeForLog(std::string_view text)
{
    std::string out;
    out.reserve(text.size());
    for (const char raw : text)
    {
        const auto ch = static_cast<unsigned char>(raw);
        out.push_back(ch < 0x20 || ch == 0x7f ? '?' : raw);
    }
    return out;
}

#define NETFW_LOG(level, sink, expression)                                                  \
    do                                                                                      \
    {                                                                                       \
        const ::netfw::LogSink* netfw_log_sink_ = (sink);                                    \
        if (::netfw::ShouldLog((level), netfw_log_sink_))                                   \
        {                                                                                   \
            ::netfw::WriteLog((level), netfw_log_sink_, std::string(expression), __FILE__, __func__, \
                              static_cast<std::uint32_t>(__LINE__));                        \
        }                                                                                   \
    } while (false)

// noexcept 上下文专用：ShouldLog 内部取 mutex、std::string(expression) 构造、
// WriteLog 的 sink 访问都可能抛异常。在 noexcept 函数或 catch 块里必须把
// 整条日志路径吞掉，否则异常穿过 noexcept 边界会调用 std::terminate。
#define NETFW_LOG_NOEXCEPT(level, sink, expression)                                  \
    do                                                                              \
    {                                                                               \
        try                                                                         \
        {                                                                           \
            NETFW_LOG((level), (sink), (expression));                               \
        }                                                                           \
        catch (...)                                                                 \
        {                                                                           \
        }                                                                           \
    } while (false)

#define NETFW_LOG_TRACE(sink, expression) NETFW_LOG(::netfw::LogLevel::Trace, sink, expression)
#define NETFW_LOG_DEBUG(sink, expression) NETFW_LOG(::netfw::LogLevel::Debug, sink, expression)
#define NETFW_LOG_INFO(sink, expression) NETFW_LOG(::netfw::LogLevel::Info, sink, expression)
#define NETFW_LOG_WARN(sink, expression) NETFW_LOG(::netfw::LogLevel::Warn, sink, expression)
#define NETFW_LOG_ERROR(sink, expression) NETFW_LOG(::netfw::LogLevel::Error, sink, expression)

} // namespace netfw
