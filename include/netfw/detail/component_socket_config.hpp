#pragma once

#include <atomic>
#include <cstdint>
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
//
// 配置逐字段存放在各自的 std::atomic<std::optional<...>> 中，不用互斥锁：
// 每个 optional 都是标量，trivially copyable 且恰好一个机器字宽
// （optional<bool> 为 1 字节、optional<int>/optional<uint32_t> 为 4 字节，
// 含判别位后均为 8 字节），load/store 都是无锁的单条原子操作。
// setter 直接 store 对应字段，不做读-改-写，任意线程可调用；
// 快照逐字段 load() 组装，同一时刻读到的各字段各自最新。
// 代价：多字段 setter（如 SetSocketKeepAlive）写多个字段时不是一个
// 原子单元，快照可能看到“新 keep_alive + 旧 idle”的中间态——
// 各字段本身都是真原子，中间态只在写者与读者并发时出现。
// 写完后通过 OnSocketOptionsChanged() 通知派生类（门面转发到 Core，
// Session 默认空实现，待启动流程统一应用）。
template <typename Derived>
class SocketConfigComponent
{
public:
    Derived& SetSocketRecvBufSize(int bytes)
    {
        if (bytes > 0)
        {
            recv_buf_size_.store(bytes, std::memory_order_release);
            static_cast<Derived*>(this)->OnSocketOptionsChanged();
        }
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketSendBufSize(int bytes)
    {
        if (bytes > 0)
        {
            send_buf_size_.store(bytes, std::memory_order_release);
            static_cast<Derived*>(this)->OnSocketOptionsChanged();
        }
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketNoDelay(bool enabled)
    {
        no_delay_.store(enabled, std::memory_order_release);
        static_cast<Derived*>(this)->OnSocketOptionsChanged();
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketKeepAlive(bool enabled, std::uint32_t idle_sec = 0,
                          std::uint32_t interval_sec = 0, std::uint32_t count = 0)
    {
        keep_alive_.store(enabled, std::memory_order_release);
        if (idle_sec > 0)
        {
            keep_alive_idle_sec_.store(idle_sec, std::memory_order_release);
        }
        if (interval_sec > 0)
        {
            keep_alive_interval_sec_.store(interval_sec, std::memory_order_release);
        }
        if (count > 0)
        {
            keep_alive_count_.store(count, std::memory_order_release);
        }
        static_cast<Derived*>(this)->OnSocketOptionsChanged();
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketKeepAliveIdle(std::uint32_t seconds)
    {
        if (seconds > 0)
        {
            keep_alive_idle_sec_.store(seconds, std::memory_order_release);
            static_cast<Derived*>(this)->OnSocketOptionsChanged();
        }
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketKeepAliveInterval(std::uint32_t seconds)
    {
        if (seconds > 0)
        {
            keep_alive_interval_sec_.store(seconds, std::memory_order_release);
            static_cast<Derived*>(this)->OnSocketOptionsChanged();
        }
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketKeepAliveCount(std::uint32_t count)
    {
        if (count > 0)
        {
            keep_alive_count_.store(count, std::memory_order_release);
            static_cast<Derived*>(this)->OnSocketOptionsChanged();
        }
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketReuseAddr(bool enabled)
    {
        reuse_addr_.store(enabled, std::memory_order_release);
        static_cast<Derived*>(this)->OnSocketOptionsChanged();
        return static_cast<Derived&>(*this);
    }

    Derived& SetSocketReusePort(bool enabled)
    {
        reuse_port_.store(enabled, std::memory_order_release);
        static_cast<Derived*>(this)->OnSocketOptionsChanged();
        return static_cast<Derived&>(*this);
    }

    // 公开：供 ServerCore 在创建 Session 后注入服务端级默认快照；
    // 不触发 OnSocketOptionsChanged（Session 尚未接入启动流程）。
    void SetSocketOptionsSnapshot(const SocketOptions& options)
    {
        recv_buf_size_.store(options.recv_buf_size, std::memory_order_release);
        send_buf_size_.store(options.send_buf_size, std::memory_order_release);
        no_delay_.store(options.no_delay, std::memory_order_release);
        keep_alive_.store(options.keep_alive, std::memory_order_release);
        keep_alive_idle_sec_.store(options.keep_alive_idle_sec,
                                   std::memory_order_release);
        keep_alive_interval_sec_.store(options.keep_alive_interval_sec,
                                       std::memory_order_release);
        keep_alive_count_.store(options.keep_alive_count, std::memory_order_release);
        reuse_addr_.store(options.reuse_addr, std::memory_order_release);
        reuse_port_.store(options.reuse_port, std::memory_order_release);
    }

protected:
    // CRTP hook：大多数派生类不关心即时同步，继承此空实现。
    void OnSocketOptionsChanged()
    {
    }

    SocketOptions SnapshotSocketOptions() const
    {
        SocketOptions snapshot;
        snapshot.recv_buf_size = recv_buf_size_.load(std::memory_order_acquire);
        snapshot.send_buf_size = send_buf_size_.load(std::memory_order_acquire);
        snapshot.no_delay = no_delay_.load(std::memory_order_acquire);
        snapshot.keep_alive = keep_alive_.load(std::memory_order_acquire);
        snapshot.keep_alive_idle_sec =
            keep_alive_idle_sec_.load(std::memory_order_acquire);
        snapshot.keep_alive_interval_sec =
            keep_alive_interval_sec_.load(std::memory_order_acquire);
        snapshot.keep_alive_count = keep_alive_count_.load(std::memory_order_acquire);
        snapshot.reuse_addr = reuse_addr_.load(std::memory_order_acquire);
        snapshot.reuse_port = reuse_port_.load(std::memory_order_acquire);
        return snapshot;
    }

private:
    std::atomic<std::optional<int>> recv_buf_size_{};
    std::atomic<std::optional<int>> send_buf_size_{};
    std::atomic<std::optional<bool>> no_delay_{};
    std::atomic<std::optional<bool>> keep_alive_{};
    std::atomic<std::optional<std::uint32_t>> keep_alive_idle_sec_{};
    std::atomic<std::optional<std::uint32_t>> keep_alive_interval_sec_{};
    std::atomic<std::optional<std::uint32_t>> keep_alive_count_{};
    std::atomic<std::optional<bool>> reuse_addr_{};
    std::atomic<std::optional<bool>> reuse_port_{};
};

} // namespace netfw