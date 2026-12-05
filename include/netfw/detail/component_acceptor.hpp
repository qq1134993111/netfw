#pragma once

#include "asio_compat.hpp"
#include "component_socket.hpp"
#include "../io_context_pool.hpp"
#include "../log.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <exception>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

namespace netfw
{
namespace detail
{

// 服务端 acceptor 组件：负责 bind/listen、accept 循环、目标 io_context
// 轮询、失败回退和关闭；收到连接后通过 Derived::OnSocketAccepted 交付。
template <typename Derived>
class AcceptorComponent
{
public:
    explicit AcceptorComponent(IoContextPool& pool)
        : pool_(pool),
          accept_io_(pool.GetNextIoContext()),
          accept_strand_(MakeStrand(accept_io_))
    {
    }

    AcceptorComponent(const AcceptorComponent&) = delete;
    AcceptorComponent& operator=(const AcceptorComponent&) = delete;

    StrandType& AcceptStrand() noexcept
    {
        return accept_strand_;
    }

    std::uint16_t GetBoundPort() const noexcept
    {
        return bound_port_.load(std::memory_order_acquire);
    }

    bool IsAccepting() const noexcept
    {
        return accepting_.load(std::memory_order_acquire);
    }

    // 仅在 accept strand 上调用；解析、打开、绑定、监听 acceptor。
    void BindAcceptor(const std::string& host, std::uint16_t port,
                      const SocketOptions& options)
    {
        Derived& derived = *static_cast<Derived*>(this);
        const LogSink* log = derived.GetLogSink();

        netfw::asio::ip::tcp::resolver resolver(accept_io_);
        ErrorCode resolve_ec;
        const auto endpoints =
            ResolveTcp(resolver, host, std::to_string(port), resolve_ec);
        if (resolve_ec)
        {
            throw SystemError(resolve_ec);
        }
#if !NETFW_USE_ASIO_STANDALONE && NETFW_LEGACY_BOOST_ASIO
        if (endpoints == netfw::asio::ip::tcp::resolver::iterator())
        {
            throw std::runtime_error("no endpoint resolved for server bind");
        }
        const auto endpoint = endpoints->endpoint();
#else
        // resolve 成功也可能返回空结果集，必须与 legacy 分支一样拒绝，
        // 否则 begin()->endpoint() 是对 end 迭代器的越界解引用。
        if (endpoints.begin() == endpoints.end())
        {
            throw std::runtime_error("no endpoint resolved for server bind");
        }
        const auto endpoint = endpoints.begin()->endpoint();
#endif

        auto new_acceptor =
            std::make_shared<netfw::asio::ip::tcp::acceptor>(accept_io_);
        new_acceptor->open(endpoint.protocol());
        // 默认开启地址复用；显式 SetSocketReuseAddr(false) 可覆盖。
        ErrorCode option_ec;
        new_acceptor->set_option(
            netfw::asio::socket_base::reuse_address(true), option_ec);
        if (option_ec)
        {
            NETFW_LOG_WARN(log, std::string("acceptor SO_REUSEADDR failed: ") +
                                   option_ec.message());
        }
        SocketComponent<netfw::asio::ip::tcp::socket>::ApplyAcceptorOptions(
            *new_acceptor, options, log);
        new_acceptor->bind(endpoint);
        new_acceptor->listen(128);

        const std::uint16_t local_port = new_acceptor->local_endpoint().port();
        acceptor_ = std::move(new_acceptor);
        bound_port_.store(local_port, std::memory_order_release);
        ++accept_generation_;
        accepting_.store(true, std::memory_order_release);
        retry_delay_ms_ = 0;
    }

    void StartAccepting()
    {
        DoAccept();
    }

    // 仅在 accept strand 上调用。
    void StopAccepting() noexcept
    {
        Derived& derived = *static_cast<Derived*>(this);
        ++accept_generation_;
        ++retry_generation_;
        accepting_.store(false, std::memory_order_release);
        bound_port_.store(0, std::memory_order_release);
        if (retry_timer_)
        {
            try
            {
                retry_timer_->cancel();
            }
            catch (const std::exception& error)
            {
                NETFW_LOG_NOEXCEPT(
                    ::netfw::LogLevel::Info, derived.GetLogSink(),
                    std::string("accept retry timer cancel failed: ") + error.what());
            }
            catch (...)
            {
                NETFW_LOG_NOEXCEPT(::netfw::LogLevel::Info, derived.GetLogSink(),
                                   "accept retry timer cancel failed: unknown exception");
            }
        }
        std::shared_ptr<netfw::asio::ip::tcp::acceptor> acceptor = acceptor_;
        acceptor_.reset();
        if (acceptor)
        {
            ErrorCode ignored;
            acceptor->cancel(ignored);
            ignored.clear();
            acceptor->close(ignored);
        }
    }

private:
    void DoAccept()
    {
        Derived& derived = *static_cast<Derived*>(this);
        try
        {
            if (!accepting_.load(std::memory_order_acquire) || !acceptor_ ||
                !acceptor_->is_open() || !derived.CanAcceptNow())
            {
                return;
            }
            if (!HasCapacityOrRetry())
            {
                return;
            }

            auto acceptor = acceptor_;
            // 在创建 peer socket 时就选定池内目标 io_context，直接让 acceptor
            // 把连接接收进目标上下文的 socket；Boost 1.62 也支持跨 io_service。
            IoContextType* target_io = &pool_.GetNextIoContext();
            auto socket = std::make_shared<netfw::asio::ip::tcp::socket>(*target_io);
            const std::uint64_t accept_generation = accept_generation_;
            auto self = derived.shared_from_this();
            acceptor->async_accept(
                *socket,
                BindToStrand(
                    accept_strand_,
                    MakeAllocHandler([this, self, acceptor, socket,
                                      accept_generation, target_io](
                                         const ErrorCode& ec) {
                        HandleAccept(ec, socket, accept_generation, target_io);
                    })));
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(derived.GetLogSink(),
                            std::string("async_accept initiation failed: ") +
                                error.what());
            ScheduleAcceptRetry();
        }
        catch (...)
        {
            NETFW_LOG_ERROR(derived.GetLogSink(),
                            "async_accept initiation failed with unknown exception");
            ScheduleAcceptRetry();
        }
    }

    // 并发会话准入。容量不足或判定失败时以退避方式等待重试，绝不能让
    // accept 循环直接停摆：否则一旦会话释放、容量恢复，就再也不会有新的
    // async_accept 被发起（原先 DoAccept 的早退不带任何续接）。
    bool HasCapacityOrRetry()
    {
        Derived& derived = *static_cast<Derived*>(this);
        try
        {
            if (derived.CanAdmitSession())
            {
                return true;
            }
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("session capacity check failed: ") +
                               error.what());
        }
        catch (...)
        {
            NETFW_LOG_WARN(derived.GetLogSink(),
                           "session capacity check failed: unknown exception");
        }
        ScheduleAcceptRetry();
        return false;
    }

    static void CloseRejectedSocket(
        const std::shared_ptr<netfw::asio::ip::tcp::socket>& socket,
        const LogSink* log)
    {
        try
        {
            ErrorCode ignored;
            socket->close(ignored);
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_WARN(log,
                           std::string("close rejected socket failed: ") +
                               error.what());
        }
        catch (...)
        {
            NETFW_LOG_WARN(log,
                           "close rejected socket failed: unknown exception");
        }
    }

    // 带退避地续接 accept 循环：避免异常或持续失败时紧密循环打满 CPU，
    // 也避免异常穿透到 WorkerLoop 后 accepting_/Server 状态仍为运行中造成“假活”。
    void ScheduleAcceptRetry()
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (!accepting_.load(std::memory_order_acquire))
        {
            return;
        }
        if (!retry_timer_)
        {
            retry_timer_ = std::make_unique<TimerType>(accept_io_);
        }
        retry_delay_ms_ =
            retry_delay_ms_ == 0 ? 10 : (std::min)(retry_delay_ms_ * 2, 1000u);
        // 先推进 retry generation 并取消旧 wait：排队中的旧 handler 到期时
        // 即失效，不再只依赖 async_wait 替换上一 wait。
        // 注意不能复用 accept_generation_：它用作在途 async_accept 的代次，
        // 在容量退避时递增会把已经 accept 到一半的连接静默丢弃。
        const std::uint64_t generation = ++retry_generation_;
        try
        {
            retry_timer_->cancel();
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("accept retry timer cancel failed: ") + error.what());
        }
        catch (...)
        {
            NETFW_LOG_WARN(derived.GetLogSink(), "accept retry timer cancel failed: unknown exception");
        }
        std::weak_ptr<Derived> weak = derived.weak_from_this();
        SetTimerExpiry(*retry_timer_, retry_delay_ms_);
        retry_timer_->async_wait(BindToStrand(
            accept_strand_,
            MakeAllocHandler([this, weak, generation](const ErrorCode& ec) {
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
                                   "accept retry timer failed: " + ec.message());
                    return;
                }
                if (generation != retry_generation_ ||
                    !self->IsAccepting())
                {
                    return;
                }
                DoAccept();
            })));
    }

    void HandleAccept(const ErrorCode& ec,
                      const std::shared_ptr<netfw::asio::ip::tcp::socket>& socket,
                      std::uint64_t accept_generation, IoContextType* target_io)
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (accept_generation != accept_generation_ ||
            !accepting_.load(std::memory_order_acquire) ||
            !derived.CanAcceptNow())
        {
            return;
        }
        if (ec)
        {
            if (ec == netfw::asio::error::operation_aborted)
            {
                return;
            }
            NETFW_LOG_WARN(derived.GetLogSink(),
                           "accept failed: " + ec.message());
            ScheduleAcceptRetry();
            return;
        }
        if (!socket || !socket->is_open())
        {
            ScheduleAcceptRetry();
            return;
        }
        // 容量已满：直接关闭新 socket（不分配 Session / SSL 资源），并让
        // accept 循环退避重试，等待现有会话释放后再继续接受。
        if (!HasCapacityOrRetry())
        {
            CloseRejectedSocket(socket, derived.GetLogSink());
            return;
        }
        retry_delay_ms_ = 0;
        try
        {
            derived.OnSocketAccepted(socket, target_io);
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(derived.GetLogSink(),
                            std::string("on socket accepted failed: ") +
                                error.what());
            ScheduleAcceptRetry();
            return;
        }
        catch (...)
        {
            NETFW_LOG_ERROR(derived.GetLogSink(),
                            "on socket accepted failed with unknown exception");
            ScheduleAcceptRetry();
            return;
        }
        DoAccept();
    }

    IoContextPool& pool_;
    IoContextType& accept_io_;
    StrandType accept_strand_;
    std::shared_ptr<netfw::asio::ip::tcp::acceptor> acceptor_;
    std::unique_ptr<TimerType> retry_timer_;
    std::atomic<bool> accepting_{false};
    std::atomic<std::uint16_t> bound_port_{0};
    std::uint64_t accept_generation_ = 0;
    std::uint64_t retry_generation_ = 0;
    std::uint32_t retry_delay_ms_ = 0;
};

} // namespace detail
} // namespace netfw
