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

#if defined(__cpp_lib_atomic_shared_ptr) && (__cpp_lib_atomic_shared_ptr >= 201711L)
// C++20: the callback holder can be loaded/stored without an explicit mutex.
// C++17 keeps the mutex snapshot path below.
#  define NETFW_HAS_ATOMIC_SHARED_PTR 1
#else
#  define NETFW_HAS_ATOMIC_SHARED_PTR 0
#endif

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
#if NETFW_HAS_ATOMIC_SHARED_PTR
    std::atomic<std::shared_ptr<const LoggerCallback>> callback{};
    std::atomic<int> minimum_level{static_cast<int>(LogLevel::Info)};
#else
    std::mutex mutex;
    std::shared_ptr<const LoggerCallback> callback;
    // Fast path flag. SetLogger is the only writer and mutex still protects
    // callback replacement; readers that see false need not take the lock.
    std::atomic<bool> has_callback{false};
    std::atomic<int> minimum_level{static_cast<int>(LogLevel::Info)};
#endif
};

inline GlobalLogState& GetGlobalLogState()
{
    static GlobalLogState state;
    return state;
}

#if NETFW_HAS_ATOMIC_SHARED_PTR
inline bool GlobalLoggerMayExist() noexcept
{
    // C++20 loads the atomic shared_ptr directly, so no separate fast flag is
    // needed. Kept for the common CaptureLogger shape shared with C++17.
    return true;
}

inline std::shared_ptr<const LoggerCallback> GetGlobalLogger()
{
    return GetGlobalLogState().callback.load(std::memory_order_acquire);
}
#else
inline bool GlobalLoggerMayExist() noexcept
{
    return GetGlobalLogState().has_callback.load(std::memory_order_acquire);
}

inline std::shared_ptr<const LoggerCallback> GetGlobalLogger()
{
    auto& state = GetGlobalLogState();
    if (!state.has_callback.load(std::memory_order_acquire))
    {
        return {};
    }
    std::lock_guard<std::mutex> lock(state.mutex);
    return state.callback;
}
#endif

// A normalized logger callback captured once for one log call. The hot
// logging macro uses this snapshot for both the enable check and invocation;
// it must not call ShouldLog and then WriteLog (which would snapshot twice).
struct LoggerSnapshot
{
    LoggerSnapshot() = default;

    explicit LoggerSnapshot(std::shared_ptr<const LoggerCallback> callback)
        : callback_(std::move(callback))
    {
    }

    explicit operator bool() const noexcept
    {
        return callback_ && *callback_;
    }

    void Invoke(LogLevel level, std::string message, const char* filename,
                const char* func, std::uint32_t line) const
    {
        if (!callback_ || !*callback_)
        {
            return;
        }
        try
        {
            (*callback_)(level, message, filename, func, line);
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
    std::shared_ptr<const LoggerCallback> callback_;
};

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
#if NETFW_HAS_ATOMIC_SHARED_PTR
    auto old = state.callback.exchange(std::move(replacement),
                                       std::memory_order_acq_rel);
    (void)old;
#else
    std::shared_ptr<const LoggerCallback> old;
    {
        std::lock_guard<std::mutex> lock(state.mutex);
        old = std::move(state.callback);
        state.callback = std::move(replacement);
        state.has_callback.store(state.callback != nullptr,
                                 std::memory_order_release);
    }
#endif
}

inline void SetLogLevel(LogLevel level)
{
    // 钳到枚举范围：低于 Trace 的值会启用所有级别，高于 Error 的值
    // 会禁用全部级别；越界转换按最近端处理。
    if (static_cast<int>(level) < static_cast<int>(LogLevel::Trace))
    {
        level = LogLevel::Trace;
    }
    else if (static_cast<int>(level) > static_cast<int>(LogLevel::Error))
    {
        level = LogLevel::Error;
    }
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
#if NETFW_HAS_ATOMIC_SHARED_PTR
    struct LoggerOverride
    {
        std::shared_ptr<const LoggerCallback> callback;
    };
#endif
public:
    void SetLogger(LoggerCallback logger)
    {
        std::shared_ptr<const LoggerCallback> replacement;
        if (logger)
        {
            replacement = std::make_shared<const LoggerCallback>(std::move(logger));
        }
#if NETFW_HAS_ATOMIC_SHARED_PTR
        // A non-null holder means "override set", including an empty callback
        // (which explicitly disables instance logging). nullptr means fallback.
        auto holder = std::make_shared<LoggerOverride>();
        holder->callback = std::move(replacement);
        auto old = override_.exchange(std::move(holder), std::memory_order_acq_rel);
        (void)old;
#else
        std::shared_ptr<const LoggerCallback> old;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            old = std::move(override_callback_);
            override_callback_ = std::move(replacement);
            // 1: override with callback, 2: override with empty callback.
            override_state_.store(override_callback_ ? 1u : 2u,
                                  std::memory_order_release);
        }
#endif
    }

    void ClearLoggerOverride()
    {
#if NETFW_HAS_ATOMIC_SHARED_PTR
        std::shared_ptr<const LoggerOverride> empty;
        auto old = override_.exchange(std::move(empty), std::memory_order_acq_rel);
        (void)old;
#else
        std::shared_ptr<const LoggerCallback> old;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            old = std::move(override_callback_);
            override_state_.store(0u, std::memory_order_release);
        }
#endif
    }

    bool HasOverride() const
    {
#if NETFW_HAS_ATOMIC_SHARED_PTR
        return override_.load(std::memory_order_acquire) != nullptr;
#else
        // 0: no override (fall back to the global logger).
        return override_state_.load(std::memory_order_acquire) != 0u;
#endif
    }

    bool IsEnabled(LogLevel level) const
    {
        if (static_cast<int>(level) <
            static_cast<int>(GetLogLevel()))
        {
            return false;
        }
        return static_cast<bool>(CaptureSnapshot());
    }

    // Internal fast-path snapshot: read the effective logger once.
    // The returned snapshot owns its callback and can be invoked without
    // holding any framework lock (so callbacks may call SetLogger safely).
    detail::LoggerSnapshot CaptureSnapshot() const
    {
#if NETFW_HAS_ATOMIC_SHARED_PTR
        auto holder = override_.load(std::memory_order_acquire);
        if (holder)
        {
            return detail::LoggerSnapshot(holder->callback);
        }
        return detail::LoggerSnapshot(detail::GetGlobalLogger());
#else
        const unsigned char state = override_state_.load(std::memory_order_acquire);
        if (state == 2u)
        {
            // Explicit empty instance logger: do not fall back to global.
            return {};
        }
        if (state == 0u)
        {
            if (!detail::GlobalLoggerMayExist())
            {
                return {};
            }
            return detail::LoggerSnapshot(detail::GetGlobalLogger());
        }

        // 初始读到 1 时必须在 mutex_ 下重新判定：SetLogger/ClearLoggerOverride
        // 与 override_callback_ 的修改都在同一把锁内完成，锁外读到的 state
        // 可能已过期。锁内按确切状态分流，不用 != 0 之类的布尔近似把
        // “有回调（1）”与“显式禁用（2）”混在一起，再靠 callback 是否为空兜底。
        std::shared_ptr<const LoggerCallback> callback;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const unsigned char current =
                override_state_.load(std::memory_order_relaxed);
            if (current == 2u)
            {
                // 锁内已切换为显式禁用：不回退全局。
                return {};
            }
            if (current == 1u)
            {
                callback = override_callback_;
            }
            // current == 0：override 已清除，落到下面的全局回退。
        }
        if (callback)
        {
            return detail::LoggerSnapshot(std::move(callback));
        }
        return detail::LoggerSnapshot(detail::GetGlobalLogger());
#endif
    }

    // Compatibility entry point. The logging macro instead captures one
    // snapshot, checks it and invokes it, so an enabled log takes at most one
    // callback-snapshot lock (and zero lock when no logger can be active).
    void Write(LogLevel level, std::string message, const char* filename,
               const char* func, std::uint32_t line) const
    {
        if (static_cast<int>(level) < static_cast<int>(GetLogLevel()))
        {
            return;
        }
        detail::LoggerSnapshot snapshot = CaptureSnapshot();
        if (snapshot)
        {
            snapshot.Invoke(level, std::move(message), filename, func, line);
        }
    }

private:
#if NETFW_HAS_ATOMIC_SHARED_PTR
    std::atomic<std::shared_ptr<const LoggerOverride>> override_{};
#else
    mutable std::mutex mutex_;
    std::shared_ptr<const LoggerCallback> override_callback_;
    // 0 = fallback to global, 1 = override with callback, 2 = override disabled.
    std::atomic<unsigned char> override_state_{0u};
#endif
};

namespace detail
{

// Single snapshot point for one log call: level filter, instance override and
// global fallback are all resolved here. Never holds a lock while a callback runs.
inline LoggerSnapshot CaptureLogger(LogLevel level, const LogSink* sink)
{
    if (static_cast<int>(level) <
        GetGlobalLogState().minimum_level.load(std::memory_order_relaxed))
    {
        return {};
    }
    if (sink != nullptr)
    {
        return sink->CaptureSnapshot();
    }
    if (!GlobalLoggerMayExist())
    {
        return {};
    }
    return LoggerSnapshot(GetGlobalLogger());
}

} // namespace detail

// 兼容入口：返回当前是否启用了达到该级别的 logger。热路径宏不再先用它做
// bool 判断后再调用 WriteLog，而是直接持有一个 detail::LoggerSnapshot。
inline bool ShouldLog(LogLevel level, const LogSink* sink = nullptr)
{
    return static_cast<bool>(detail::CaptureLogger(level, sink));
}

inline void WriteLog(LogLevel level, const LogSink* sink, std::string message,
                     const char* filename, const char* func, std::uint32_t line)
{
    detail::LoggerSnapshot snapshot = detail::CaptureLogger(level, sink);
    if (snapshot)
    {
        snapshot.Invoke(level, std::move(message), filename, func, line);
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

// The fast logging macro captures the effective logger exactly once. It still
// evaluates the formatting expression only when a callback is available.
#define NETFW_LOG(level, sink, expression)                                                  \
    do                                                                                      \
    {                                                                                       \
        const ::netfw::LogSink* netfw_log_sink_ = (sink);                                    \
        if (auto netfw_log_ = ::netfw::detail::CaptureLogger((level), netfw_log_sink_);     \
            netfw_log_)                                                                     \
        {                                                                                   \
            netfw_log_.Invoke((level), std::string(expression), __FILE__, __func__,         \
                              static_cast<std::uint32_t>(__LINE__));                        \
        }                                                                                   \
    } while (false)

// noexcept 上下文专用：ShouldLog/CaptureLogger 内部取 mutex、std::string(expression)
// 构造、WriteLog 的 sink 访问都可能抛异常。在 noexcept 函数或 catch 块里必须把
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
