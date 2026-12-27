#pragma once

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>

namespace netfw
{
struct SocketOptions
{
    std::optional<int> recv_buf_size;
    std::optional<int> send_buf_size;
    std::optional<bool> no_delay;
    std::optional<bool> keep_alive;
    std::optional<std::uint32_t> keep_alive_idle_sec;
    std::optional<std::uint32_t> keep_alive_interval_sec;
    std::optional<std::uint32_t> keep_alive_count;
    std::optional<bool> reuse_addr;
    std::optional<bool> reuse_port;
};

// CRTP Socket 选项组件：每项配置独立保存、独立应用，一项失败不阻断其他项。
template <typename Derived>
class SocketConfigComponent
{
public:
    Derived& SetSocketRecvBufSize(int bytes)
    {
        if (bytes > 0)
        {
            {
                std::lock_guard<std::mutex> lock(options_mutex_);
                options_.recv_buf_size = bytes;
            }
            static_cast<Derived*>(this)->OnSocketOptionsChanged();
        }
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketSendBufSize(int bytes)
    {
        if (bytes > 0)
        {
            {
                std::lock_guard<std::mutex> lock(options_mutex_);
                options_.send_buf_size = bytes;
            }
            static_cast<Derived*>(this)->OnSocketOptionsChanged();
        }
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketNoDelay(bool enabled)
    {
        {
            std::lock_guard<std::mutex> lock(options_mutex_);
            options_.no_delay = enabled;
        }
        static_cast<Derived*>(this)->OnSocketOptionsChanged();
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketKeepAlive(bool enabled, std::uint32_t idle_sec = 0,
                          std::uint32_t interval_sec = 0, std::uint32_t count = 0)
    {
        {
            std::lock_guard<std::mutex> lock(options_mutex_);
            options_.keep_alive = enabled;
            if (idle_sec > 0)
            {
                options_.keep_alive_idle_sec = idle_sec;
            }
            if (interval_sec > 0)
            {
                options_.keep_alive_interval_sec = interval_sec;
            }
            if (count > 0)
            {
                options_.keep_alive_count = count;
            }
        }
        static_cast<Derived*>(this)->OnSocketOptionsChanged();
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketKeepAliveIdle(std::uint32_t seconds)
    {
        if (seconds > 0)
        {
            {
                std::lock_guard<std::mutex> lock(options_mutex_);
                options_.keep_alive_idle_sec = seconds;
            }
            static_cast<Derived*>(this)->OnSocketOptionsChanged();
        }
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketKeepAliveInterval(std::uint32_t seconds)
    {
        if (seconds > 0)
        {
            {
                std::lock_guard<std::mutex> lock(options_mutex_);
                options_.keep_alive_interval_sec = seconds;
            }
            static_cast<Derived*>(this)->OnSocketOptionsChanged();
        }
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketKeepAliveCount(std::uint32_t count)
    {
        if (count > 0)
        {
            {
                std::lock_guard<std::mutex> lock(options_mutex_);
                options_.keep_alive_count = count;
            }
            static_cast<Derived*>(this)->OnSocketOptionsChanged();
        }
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketReuseAddr(bool enabled)
    {
        {
            std::lock_guard<std::mutex> lock(options_mutex_);
            options_.reuse_addr = enabled;
        }
        static_cast<Derived*>(this)->OnSocketOptionsChanged();
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketReusePort(bool enabled)
    {
        {
            std::lock_guard<std::mutex> lock(options_mutex_);
            options_.reuse_port = enabled;
        }
        static_cast<Derived*>(this)->OnSocketOptionsChanged();
        return static_cast<Derived&>(*this);
    }

    // 公开：供 ServerCore 在创建 Session 后注入服务端级默认快照；
    // 不触发 OnSocketOptionsChanged（Session 尚未接入启动流程）。
    void SetSocketOptionsSnapshot(const SocketOptions& options)
    {
        std::lock_guard<std::mutex> lock(options_mutex_);
        options_ = options;
    }

protected:
    // CRTP hook：大多数派生类不关心即时同步，继承此空实现。
    void OnSocketOptionsChanged()
    {
    }

    SocketOptions SnapshotSocketOptions() const
    {
        std::lock_guard<std::mutex> lock(options_mutex_);
        return options_;
    }

private:
    mutable std::mutex options_mutex_;
    SocketOptions options_;
};

} // namespace netfw
