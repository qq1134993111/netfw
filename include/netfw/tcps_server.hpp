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
    using MatchCondition = detail::MatchConditionPtr;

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
        core_->UpdateTlsConfig(
            [cert_file = std::move(cert_file), key_file = std::move(key_file)](
                TlsConfig& config) mutable {
                config.cert_file = std::move(cert_file);
                config.key_file = std::move(key_file);
                config.ca_files.clear();
            });
    }

    void LoadCerts(std::string cert_file, std::string key_file,
                   std::string ca_file)
    {
        core_->UpdateTlsConfig(
            [cert_file = std::move(cert_file), key_file = std::move(key_file),
             ca_file = std::move(ca_file)](TlsConfig& config) mutable {
                config.cert_file = std::move(cert_file);
                config.key_file = std::move(key_file);
                config.ca_files.clear();
                if (!ca_file.empty())
                {
                    config.ca_files.push_back(std::move(ca_file));
                }
            });
    }

    void LoadCerts(std::string cert_file, std::string key_file,
                   std::vector<std::string> ca_files)
    {
        core_->UpdateTlsConfig(
            [cert_file = std::move(cert_file), key_file = std::move(key_file),
             ca_files = std::move(ca_files)](TlsConfig& config) mutable {
                config.cert_file = std::move(cert_file);
                config.key_file = std::move(key_file);
                config.ca_files = std::move(ca_files);
            });
    }

    void SetVerifyMode(TlsVerifyMode mode)
    {
        core_->UpdateTlsConfig([mode](TlsConfig& config) {
            config.verify_mode = mode;
        });
    }

    void SetServerName(std::string server_name)
    {
        core_->UpdateTlsConfig(
            [server_name = std::move(server_name)](TlsConfig& config) mutable {
                config.server_name = std::move(server_name);
            });
    }

    void SetAlpnProtocols(std::vector<std::string> protocols)
    {
        core_->UpdateTlsConfig(
            [protocols = std::move(protocols)](TlsConfig& config) mutable {
                config.alpn_protocols = std::move(protocols);
            });
    }

    // TLS 握手超时（毫秒），0 表示不设超时；默认 kDefaultTlsHandshakeTimeoutMs。
    void SetTlsHandshakeTimeout(std::uint32_t timeout_ms)
    {
        core_->UpdateTlsConfig([timeout_ms](TlsConfig& config) {
            config.handshake_timeout_ms = timeout_ms;
        });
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
        // TLS 配置已由各 setter 直接 dispatch 到 Core 的 accept strand，
        // 与 socket 选项一样投递顺序即生效顺序，无需再做一次拷贝同步。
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

#endif // NET_HAS_TLS
