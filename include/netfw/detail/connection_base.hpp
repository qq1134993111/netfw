#pragma once

#include "asio_compat.hpp"
#include "component_heartbeat.hpp"
#include "component_read.hpp"
#include "component_socket.hpp"
#include "component_socket_config.hpp"
#include "component_timeout.hpp"
#include "component_write.hpp"

#include <atomic>
#include <memory>
#include <utility>

namespace netfw
{
namespace detail
{

// 连接类（Session / 客户端单次连接尝试）的公共基类，负责组合
// 读、写、心跳、超时与 Socket 选项组件，并维护统一的 connected/closing 状态。
template <typename Derived, typename StreamT>
class ConnectionBase : public SocketComponent<StreamT>,
                       public ReadComponent<Derived>,
                       public WriteComponent<Derived>,
                       public HeartbeatComponent<Derived>,
                       public TimeoutComponent<Derived>,
                       public SocketConfigComponent<Derived>
{
public:
    ConnectionBase(IoContextType& io, StrandType strand,
                   std::unique_ptr<StreamT> stream)
        : SocketComponent<StreamT>(std::move(stream)),
          io_(io),
          strand_(std::move(strand))
    {
    }

    ConnectionBase(IoContextType& io, std::unique_ptr<StreamT> stream)
        : ConnectionBase(io, MakeStrand(io), std::move(stream))
    {
    }

    ConnectionBase(const ConnectionBase&) = delete;
    ConnectionBase& operator=(const ConnectionBase&) = delete;

    IoContextType& IoContext() noexcept
    {
        return io_;
    }

    StrandType& Strand() noexcept
    {
        return strand_;
    }

    bool IsConnected() const noexcept
    {
        return connected_.load(std::memory_order_acquire) &&
               !IsClosing();
    }

    bool CanRead() const noexcept
    {
        return IsConnected();
    }

    bool IsReadable() const noexcept
    {
        return IsConnected();
    }

    bool CanWrite() const noexcept
    {
        return IsConnected();
    }

    bool IsClosing() const noexcept
    {
        return close_requested_.load(std::memory_order_acquire) ||
               closing_.load(std::memory_order_acquire);
    }

    bool IsCloseRequested() const noexcept
    {
        return IsClosing();
    }

protected:
    void MarkConnected() noexcept
    {
        connected_.store(true, std::memory_order_release);
    }

    // 公开 Close() 在调度前先登记意图，避免 OnAccept 等回调中
    // 同步发起关闭后又被后面的启动步骤误当作可读/可写连接。
    void PublishCloseRequest() noexcept
    {
        close_requested_.store(true, std::memory_order_release);
        connected_.store(false, std::memory_order_release);
    }

    // 返回 true 表示这是第一次进入关闭流程。
    bool MarkClosingNotified() noexcept
    {
        return !close_notified_.exchange(true, std::memory_order_acq_rel);
    }

    // 必须且仅在 strand 上调用。取消所有异步链并关闭底层 socket；
    // 挂起 handler 仍持有连接 shared_ptr，缓冲与 stream 在回调前保持有效。
    void PrepareForClose(bool reset = false)
    {
        close_requested_.store(true, std::memory_order_release);
        closing_.store(true, std::memory_order_release);
        connected_.store(false, std::memory_order_release);
        static_cast<Derived*>(this)->CancelPendingConnect();
        this->StopRead();
        this->ClearQueuedWritesOnClose();
        this->StopHeartbeat();
        this->CancelReadTimeout();
        if (reset)
        {
            this->CloseWithRst();
        }
        else
        {
            this->ShutdownAndClose();
        }
    }

private:
    IoContextType& io_;
    StrandType strand_;
    std::atomic<bool> connected_{false};
    std::atomic<bool> closing_{false};
    std::atomic<bool> close_requested_{false};
    std::atomic<bool> close_notified_{false};
};

} // namespace detail
} // namespace netfw
