#pragma once

#include "config.hpp"
#include "detail/asio_compat.hpp"
#include "detail/component_socket_config.hpp"
#include "detail/component_tls.hpp"
#include "io_context_pool.hpp"
#include "log.hpp"
#include "tcps_session.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#if NET_HAS_TLS

#include "detail/server_core.hpp"

namespace netfw
{

class TcpsServer : public SocketConfigComponent<TcpsServer>
{
public:
    using Session = TcpsSession;
    using SessionPtr = std::shared_ptr<Session>;
    using OnAcceptCallback = std::function<void(const SessionPtr&)>;
    using OnTlsHandshakeCallback = std::function<void(const SessionPtr&, const ErrorCode&)>;
    using OnConnectCallback = std::function<void(const SessionPtr&)>;
    using OnCloseCallback = std::function<void(const SessionPtr&, const ErrorCode&)>;
    using OnDataCallback =
        std::function<std::int32_t(const SessionPtr&, const std::uint8_t*, std::size_t)>;
    using MatchCondition = detail::BuffersMatchCondition;

    explicit TcpsServer(IoContextPool& pool)
        : core_(std::make_shared<detail::ServerCore<Session>>(pool))
    {
    }

    ~TcpsServer()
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

    TcpsServer(const TcpsServer&) = delete;
    TcpsServer& operator=(const TcpsServer&) = delete;

    void SetLogger(LoggerCallback logger)
    {
        core_->SetLogger(std::move(logger));
    }

    // 并发会话上限（0 表示不限制），默认 kDefaultMaxSessions。
    void SetMaxSessions(std::size_t limit)
    {
        core_->SetMaxSessions(limit);
    }

    std::size_t GetMaxSessions() const
    {
        return core_->GetMaxSessions();
    }

    void LoadCerts(std::string cert_file, std::string key_file)
    {
        std::lock_guard<std::mutex> lock(tls_config_mutex_);
        tls_config_.cert_file = std::move(cert_file);
        tls_config_.key_file = std::move(key_file);
        tls_config_.ca_files.clear();
    }

    void LoadCerts(std::string cert_file, std::string key_file,
                   std::string ca_file)
    {
        std::lock_guard<std::mutex> lock(tls_config_mutex_);
        tls_config_.cert_file = std::move(cert_file);
        tls_config_.key_file = std::move(key_file);
        tls_config_.ca_files.clear();
        if (!ca_file.empty())
        {
            tls_config_.ca_files.push_back(std::move(ca_file));
        }
    }

    void LoadCerts(std::string cert_file, std::string key_file,
                   std::vector<std::string> ca_files)
    {
        std::lock_guard<std::mutex> lock(tls_config_mutex_);
        tls_config_.cert_file = std::move(cert_file);
        tls_config_.key_file = std::move(key_file);
        tls_config_.ca_files = std::move(ca_files);
    }

    void SetVerifyMode(TlsVerifyMode mode)
    {
        std::lock_guard<std::mutex> lock(tls_config_mutex_);
        tls_config_.verify_mode = mode;
    }

    void SetServerName(std::string server_name)
    {
        std::lock_guard<std::mutex> lock(tls_config_mutex_);
        tls_config_.server_name = std::move(server_name);
    }

    void SetAlpnProtocols(std::vector<std::string> protocols)
    {
        std::lock_guard<std::mutex> lock(tls_config_mutex_);
        tls_config_.alpn_protocols = std::move(protocols);
    }

    // TLS 握手超时（毫秒），0 表示不设超时；默认 kDefaultTlsHandshakeTimeoutMs。
    void SetTlsHandshakeTimeout(std::uint32_t timeout_ms)
    {
        std::lock_guard<std::mutex> lock(tls_config_mutex_);
        tls_config_.handshake_timeout_ms = timeout_ms;
    }

    void SetOnAccept(OnAcceptCallback callback)
    {
        core_->SetOnAccept(std::move(callback));
    }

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
    // detail::BuffersMatchCondition 注释。传空条件等价于 ClearMatchCondition。
    void SetMatchCondition(MatchCondition condition)
    {
        core_->SetMatchCondition(std::move(condition));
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
    // 具体类型的 parser 填入 header 并返回还需接收的 body 字节数（<=0 为协议错误）；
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
        {
            std::lock_guard<std::mutex> lock(tls_config_mutex_);
            core_->SetTlsConfig(tls_config_);
        }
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
    mutable std::mutex tls_config_mutex_;
    TlsConfig tls_config_;
};

} // namespace netfw

#endif // NET_HAS_TLS
