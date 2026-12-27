#pragma once

#include "detail/asio_compat.hpp"
#include "detail/component_socket_config.hpp"
#include "detail/server_core.hpp"
#include "io_context_pool.hpp"
#include "tcp_session.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace netfw
{

class TcpServer : public SocketConfigComponent<TcpServer>
{
public:
    using Session = TcpSession;
    using SessionPtr = std::shared_ptr<Session>;
    using OnAcceptCallback = std::function<void(const SessionPtr&)>;
    using OnTlsHandshakeCallback = std::function<void(const SessionPtr&, const ErrorCode&)>;
    using OnConnectCallback = std::function<void(const SessionPtr&)>;
    using OnCloseCallback = std::function<void(const SessionPtr&, const ErrorCode&)>;
    using OnDataCallback =
        std::function<std::int32_t(const SessionPtr&, const std::uint8_t*, std::size_t)>;
    using MatchCondition = detail::MatchConditionPtr;

    explicit TcpServer(IoContextPool& pool)
        : core_(std::make_shared<detail::ServerCore<Session>>(pool))
    {
    }

    ~TcpServer()
    {
        if (core_)
        {
            core_->Stop(true);
            if (core_->GetState() != LifecycleState::Stopped)
            {
                core_->HoldUntilStopped();
            }
            core_.reset();
        }
    }

    TcpServer(const TcpServer&) = delete;
    TcpServer& operator=(const TcpServer&) = delete;

    // SocketConfigComponent setter hook：运行中改选项时同步到 Core 的
    // active 快照，后续接受的会话无需重启即可使用新选项；已接受会话
    // 由其 Session 级 setter 单独管理，不受 Server 级变更影响。
    void OnSocketOptionsChanged()
    {
        if (core_)
        {
            core_->SetSocketOptions(this->SnapshotSocketOptions());
        }
    }

    void SetLogger(LoggerCallback logger)
    {
        core_->SetLogger(std::move(logger));
    }

    // 并发会话上限（0 表示不限制），默认 kDefaultMaxSessions。
    // 达到上限时新连接被直接关闭，accept 循环退避重试直到有会话释放。
    void SetMaxSessions(std::size_t limit)
    {
        core_->SetMaxSessions(limit);
    }

    std::size_t GetMaxSessions() const
    {
        return core_->GetMaxSessions();
    }

    void SetOnAccept(OnAcceptCallback callback)
    {
        core_->SetOnAccept(std::move(callback));
    }

    // Plain TCP 不触发 TLS 握手回调；保留 setter 以便泛型代码共用接口。
    void SetOnTlsHandshake(OnTlsHandshakeCallback callback)
    {
        core_->SetOnTlsHandshake(std::move(callback));
    }

    void SetOnConnect(OnConnectCallback callback)
    {
        core_->SetOnConnect(std::move(callback));
    }

    void SetOnClose(OnCloseCallback callback)
    {
        core_->SetOnClose(std::move(callback));
    }

    void SetOnData(OnDataCallback callback)
    {
        core_->SetOnData(std::move(callback));
    }

    // 包模式匹配条件：对所有新接受的会话生效（Start 时快照），
    // OnAccept/OnConnect 中仍可按会话覆盖；参数与返回值语义见
    // detail::BuffersMatchResult 注释。传空条件等价于 ClearMatchCondition。
    template <typename MatchFn>
    void SetMatchCondition(MatchFn&& match_fn)
    {
        core_->SetMatchCondition(std::forward<MatchFn>(match_fn));
    }

    void SetMatchCondition(std::nullptr_t)
    {
        ClearMatchCondition();
    }

    void SetMatchCondition(MatchCondition condition)
    {
        core_->SetMatchCondition(condition);
    }

    void ClearMatchCondition()
    {
        core_->ClearMatchCondition();
    }

    // 便捷包模式：按完整分隔符（如 "\r\n\r\n"）切包，对所有新会话生效；
    // 空字符串回退到流模式。
    void SetDelimiter(std::string delimiter)
    {
        core_->SetDelimiter(std::move(delimiter));
    }

    // 固定长度消息头模式（与 delimiter/match 条件互斥），对所有新会话生效。
    // 具体类型的 parser 填入 header 并返回还需接收的 body 字节数（<0 为协议错误，0 表示无 body）；
    // 完整帧交付的 OnData 仍收整包，回调内可用 netfw::GetCurrentFrameHeader<HeaderT>() 取 HeaderT。
    template <typename HeaderT, typename HeaderParser>
    void SetLengthPrefixed(std::int32_t header_size, HeaderParser&& header_parser)
    {
        core_->SetLengthPrefixed<HeaderT>(header_size, std::forward<HeaderParser>(header_parser));
    }

    void ClearLengthPrefixed()
    {
        core_->ClearLengthPrefixed();
    }

    LifecycleResult Start(const std::string& host, std::uint16_t port, bool wait = true)
    {
        core_->SetSocketOptions(this->SnapshotSocketOptions());
        return core_->Start(host, port, wait);
    }

    LifecycleResult Stop(bool wait = true)
    {
        return core_->Stop(wait);
    }

    LifecycleState GetState() const noexcept
    {
        return core_->GetState();
    }

    bool IsRunning() const noexcept
    {
        return core_->IsRunning();
    }

    std::uint16_t GetPort() const noexcept
    {
        return core_->GetPort();
    }

    std::string GetLastError() const
    {
        return core_->GetLastError();
    }

    SessionPtr GetSession(std::uint64_t id) const
    {
        return core_->FindSession(id);
    }

    SessionPtr FindSession(std::uint64_t id) const
    {
        return core_->FindSession(id);
    }

    SessionPtr FindSession(const std::string& key) const
    {
        return core_->FindSessionByKey(key);
    }

    std::vector<SessionPtr> GetAllSessions() const
    {
        return core_->GetAllSessions();
    }

    // 同步遍历当前所有会话；fn 签名 void(const SessionPtr&)，对每个会话调用一次。
    // 遍历基于调用瞬间的会话快照，回调期间不持内部锁，可在回调内安全调用服务器接口。
    template <typename Fn>
    void ForEachSession(Fn&& fn) const
    {
        core_->ForEachSession(std::forward<Fn>(fn));
    }

    std::size_t GetSessionCount() const
    {
        return core_->GetSessionCount();
    }

    bool KickSession(std::uint64_t id)
    {
        return core_->KickSession(id);
    }

    bool KickSession(std::uint64_t id, const ErrorCode& ec)
    {
        return core_->KickSession(id, ec);
    }

    bool Kick(std::uint64_t id)
    {
        return core_->KickSession(id);
    }

    std::size_t Broadcast(const std::uint8_t* data, std::size_t len)
    {
        return core_->Broadcast(data, len);
    }

    std::size_t Broadcast(const std::string& data)
    {
        return core_->Broadcast(data);
    }

private:
    std::shared_ptr<detail::ServerCore<Session>> core_;
};

} // namespace netfw
