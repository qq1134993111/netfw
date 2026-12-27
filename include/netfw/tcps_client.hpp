#pragma once

#include "config.hpp"
#include "detail/asio_compat.hpp"
#include "detail/component_socket_config.hpp"
#include "detail/component_tls.hpp"
#include "io_context_pool.hpp"
#include "log.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#if NET_HAS_TLS

#include "detail/client_core.hpp"
#include "detail/component_connect.hpp"
#include "detail/connection_base.hpp"

#include <atomic>
#include <exception>

namespace netfw
{
namespace detail
{

class TcpsClientConnection
    : public ConnectionBase<
          TcpsClientConnection,
          netfw::asio::ssl::stream<netfw::asio::ip::tcp::socket>>,
      public TlsComponent<TcpsClientConnection>,
      public ConnectComponent<TcpsClientConnection>,
      public std::enable_shared_from_this<TcpsClientConnection>
{
public:
    using Ptr = std::shared_ptr<TcpsClientConnection>;
    using StreamType = netfw::asio::ssl::stream<netfw::asio::ip::tcp::socket>;
    static constexpr bool kHasTls = true;

    TcpsClientConnection(
        IoContextType& io, StrandType strand, std::shared_ptr<LogSink> log_sink,
        ClientConnectionHooks<TcpsClientConnection> hooks,
        std::uint64_t run_generation, std::string host, std::uint16_t port,
        const ClientConnectionConfig& config,
        std::shared_ptr<TlsContextBundle> tls_bundle)
        : ConnectionBase(io, std::move(strand), MakeStream(io, tls_bundle)),
          ConnectComponent<TcpsClientConnection>(io),
          log_sink_(std::move(log_sink)),
          hooks_(std::move(hooks)),
          run_generation_(run_generation),
          host_(std::move(host)),
          port_(port),
          tls_bundle_(std::move(tls_bundle))
    {
        this->InitializeTlsContext(tls_bundle_);
        this->SetSocketOptionsSnapshot(config.socket_options);
        this->SetMaxSendBytes(config.max_send_bytes);
        this->SetHeartbeat(config.heartbeat_interval_ms, config.heartbeat_content,
                           config.heartbeat_fn);
        this->SetReadTimeout(config.read_timeout_ms);
        this->SetReadChunk(config.read_chunk_bytes);
        this->SetMaxReadBufferBytes(config.max_read_buffer_bytes);
        this->SetMatchCondition(config.match_condition);
        if (config.length_prefixed_codec)
        {
            this->SetLengthPrefixedCodec(config.length_prefixed_codec);
        }
        this->SetShrinkPolicy(config.shrink_threshold, config.shrink_streak);
    }

    ~TcpsClientConnection() = default;

    std::uint64_t RunGeneration() const noexcept
    {
        return run_generation_;
    }

    void StartConnect()
    {
        if (connect_started_ || terminal_notified_.load(std::memory_order_acquire))
        {
            return;
        }
        connect_started_ = true;
        try
        {
            // Socket 选项统一在 OnConnected 之后应用（见 OnConnectionConnected）；
            // reuse_addr/reuse_port 对已建连接无意义，其余选项在连接后应用。
            detail::ConfigureClientTlsStream(this->Stream(), tls_bundle_->config, host_);
            auto self = shared_from_this();
            this->ResolveAsync(host_, port_,
                               [self](const ErrorCode& ec, auto results) {
                                   self->HandleResolved(ec, std::move(results));
                               });
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(GetLogSink(),
                            std::string("TLS client setup failed: ") + error.what());
            FailOnStrand(MakeErrorCode(netfw::asio::error::fault));
        }
        catch (...)
        {
            NETFW_LOG_ERROR(GetLogSink(),
                            "TLS client setup failed: unknown exception");
            FailOnStrand(MakeErrorCode(netfw::asio::error::fault));
        }
    }

    void AbortOnStrand(const ErrorCode& ec, bool force_connect_failure = false)
    {
        if (terminal_notified_.exchange(true, std::memory_order_acq_rel))
        {
            return;
        }
        const bool as_connected =
            transport_connected_.load(std::memory_order_acquire) &&
            !force_connect_failure;
        this->PrepareForClose();
        if (as_connected)
        {
            if (hooks_.on_disconnected)
            {
                hooks_.on_disconnected(shared_from_this(), ec);
            }
        }
        else if (hooks_.on_connect_failed)
        {
            hooks_.on_connect_failed(shared_from_this(), ec);
        }
    }

    // ---- 组件钩子 ----
    const LogSink* GetLogSink() const noexcept
    {
        return log_sink_.get();
    }

    // 仅连接 strand 调用：用 Core 最新快照更新并应用当前 socket 的选项。
    void ApplySocketOptionsOnStrand(const SocketOptions& options)
    {
        this->SetSocketOptionsSnapshot(options);
        this->ApplyOptions(options, GetLogSink());
    }

    void CancelPendingConnect() noexcept
    {
        this->CancelResolve();
    }

    std::int32_t InvokeDataCallback(const std::uint8_t* data, std::size_t len)
    {
        if (this->IsClosing() || !this->IsConnected() ||
            terminal_notified_.load(std::memory_order_acquire))
        {
            return -1;
        }
        if (!hooks_.on_data)
        {
            return -1;
        }
        try
        {
            return hooks_.on_data(shared_from_this(), data, len);
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(GetLogSink(),
                            std::string("OnData callback threw: ") + error.what());
            return -1;
        }
        catch (...)
        {
            NETFW_LOG_ERROR(GetLogSink(), "OnData callback threw unknown exception");
            return -1;
        }
    }

    void HandleReadError(const ErrorCode& ec)
    {
        if (terminal_notified_.load(std::memory_order_acquire) || this->IsClosing())
        {
            return;
        }
        FailOnStrand(ec);
    }

    void HandleWriteError(const ErrorCode& ec)
    {
        if (terminal_notified_.load(std::memory_order_acquire) || this->IsClosing())
        {
            return;
        }
        FailOnStrand(ec);
    }

    void HandleReadTimeout()
    {
        if (terminal_notified_.load(std::memory_order_acquire) || this->IsClosing())
        {
            return;
        }
        NETFW_LOG_WARN(GetLogSink(), "TcpsClient read timeout");
        FailOnStrand(detail::TimedOut());
    }

private:
    static std::unique_ptr<StreamType> MakeStream(
        IoContextType& io, const std::shared_ptr<TlsContextBundle>& bundle)
    {
        if (!bundle)
        {
            throw std::invalid_argument("TLS client requires an SSL context");
        }
#if !NETFW_USE_ASIO_STANDALONE && NETFW_LEGACY_BOOST_ASIO
        // Boost 1.62's ssl::stream only has stream(Arg&, context&) and cannot
        // take an rvalue socket. Passing the io_context constructs the embedded
        // (unopened) socket directly; no separate socket object is needed.
        return std::make_unique<StreamType>(io, bundle->context);
#else
        auto socket = std::make_unique<netfw::asio::ip::tcp::socket>(io);
        return std::make_unique<StreamType>(std::move(*socket), bundle->context);
#endif
    }

    template <typename Endpoints>
    void HandleResolved(const ErrorCode& ec, Endpoints endpoints)
    {
        if (terminal_notified_.load(std::memory_order_acquire))
        {
            return;
        }
        if (ec)
        {
            FailOnStrand(ec);
            return;
        }
        auto self = shared_from_this();
        try
        {
            this->ConnectAsync(std::move(endpoints),
                               [self](const ErrorCode& connect_ec, const auto&) {
                                   self->HandleTcpConnected(connect_ec);
                               });
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(GetLogSink(),
                            std::string("TLS connect initiation failed: ") +
                                error.what());
            FailOnStrand(MakeErrorCode(netfw::asio::error::fault));
        }
        catch (...)
        {
            NETFW_LOG_ERROR(GetLogSink(),
                            "TLS connect initiation failed: unknown exception");
            FailOnStrand(MakeErrorCode(netfw::asio::error::fault));
        }
    }

    void HandleTcpConnected(const ErrorCode& ec)
    {
        if (terminal_notified_.load(std::memory_order_acquire))
        {
            return;
        }
        if (ec)
        {
            FailOnStrand(ec);
            return;
        }
        auto self = shared_from_this();
        this->AsyncHandshake(false, [self](const ErrorCode& handshake_ec) {
            self->HandleTlsHandshake(handshake_ec);
        });
    }

    void HandleTlsHandshake(const ErrorCode& ec)
    {
        if (terminal_notified_.load(std::memory_order_acquire))
        {
            return;
        }
        if (ec)
        {
            FailOnStrand(ec);
            return;
        }
        this->MarkConnected();
        transport_connected_.store(true, std::memory_order_release);
        if (!hooks_.on_connected)
        {
            terminal_notified_.store(true, std::memory_order_release);
            this->PrepareForClose();
            return;
        }
        const bool accepted = hooks_.on_connected(shared_from_this());
        if (!accepted || !this->IsConnected())
        {
            return;
        }
        this->ResetReadTimeout();
        this->StartHeartbeat();
        this->StartRead();
    }

    void FailOnStrand(const ErrorCode& ec)
    {
        if (terminal_notified_.exchange(true, std::memory_order_acq_rel))
        {
            return;
        }
        const bool as_connected =
            transport_connected_.load(std::memory_order_acquire);
        this->PrepareForClose();
        if (as_connected)
        {
            if (hooks_.on_disconnected)
            {
                hooks_.on_disconnected(shared_from_this(), ec);
            }
        }
        else if (hooks_.on_connect_failed)
        {
            hooks_.on_connect_failed(shared_from_this(), ec);
        }
    }

    std::shared_ptr<LogSink> log_sink_;
    ClientConnectionHooks<TcpsClientConnection> hooks_;
    std::uint64_t run_generation_;
    std::string host_;
    std::uint16_t port_;
    std::shared_ptr<TlsContextBundle> tls_bundle_;
    bool connect_started_ = false;
    std::atomic<bool> transport_connected_{false};
    std::atomic<bool> terminal_notified_{false};
};

} // namespace detail

class TcpsClient : public SocketConfigComponent<TcpsClient>
{
public:
    using Core = detail::ClientCore<detail::TcpsClientConnection>;
    using MatchCondition = detail::MatchConditionPtr;
    using BackoffDecision = netfw::BackoffDecision;
    using BackoffFn = Core::BackoffFn;
    using HeartbeatContentFn = detail::HeartbeatContentFn;
    using OnConnectedCallback = Core::OnConnectedCallback;
    using OnConnectFailedCallback = Core::OnConnectFailedCallback;
    using OnDisconnectedCallback = Core::OnDisconnectedCallback;
    using OnDataCallback = Core::OnDataCallback;

    explicit TcpsClient(IoContextPool& pool)
        : core_(std::make_shared<Core>(pool))
    {
    }

    ~TcpsClient()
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

    TcpsClient(const TcpsClient&) = delete;
    TcpsClient& operator=(const TcpsClient&) = delete;

    // SocketConfigComponent setter hook: 将最新配置同步到 ClientCore。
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

    void SetOnConnected(OnConnectedCallback callback)
    {
        core_->SetOnConnected(std::move(callback));
    }

    void SetOnConnectFailed(OnConnectFailedCallback callback)
    {
        core_->SetOnConnectFailed(std::move(callback));
    }

    void SetOnDisconnected(OnDisconnectedCallback callback)
    {
        core_->SetOnDisconnected(std::move(callback));
    }

    void SetOnData(OnDataCallback callback)
    {
        core_->SetOnData(std::move(callback));
    }

    void SetReconnect(int max_retries, std::uint32_t default_delay_ms,
                      BackoffFn fn = {})
    {
        core_->SetReconnect(max_retries, default_delay_ms, std::move(fn));
    }

    void SetHeartbeat(std::uint32_t interval_ms, std::string content = {},
                      HeartbeatContentFn fn = {})
    {
        core_->SetHeartbeat(interval_ms, std::move(content), std::move(fn));
    }

    void SetReadTimeout(std::uint32_t timeout_ms)
    {
        core_->SetReadTimeout(timeout_ms);
    }

    void SetReadChunk(std::size_t bytes)
    {
        core_->SetReadChunk(bytes);
    }

    void SetMaxSendBytes(std::size_t bytes)
    {
        core_->SetMaxSendBytes(bytes);
    }

    // 读缓冲上限（字节），0 表示不限制；默认 4 MiB。
    void SetMaxReadBufferBytes(std::size_t bytes)
    {
        core_->SetMaxReadBufferBytes(bytes);
    }

    // 设置包模式匹配条件；参数与返回值语义见 detail::BuffersMatchResult 注释。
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

    void SetDelimiter(std::string delimiter)
    {
        core_->SetDelimiter(std::move(delimiter));
    }

    // 固定长度消息头模式（与 delimiter/match 条件互斥）。具体类型的 parser 收到
    // 完整 header 并填充 HeaderT、返回还需接收的 body 字节数（<0 按协议错误，0 表示无 body）；
    // 整帧收齐后 OnData 仍收到整包 frame/len；回调内可用
    // netfw::GetCurrentFrameHeader<HeaderT>() 取到同一份已解析 HeaderT。
    template <typename HeaderT, typename HeaderParser>
    void SetLengthPrefixed(std::int32_t header_size, HeaderParser&& header_parser)
    {
        core_->SetLengthPrefixed<HeaderT>(header_size, std::forward<HeaderParser>(header_parser));
    }

    void ClearLengthPrefixed()
    {
        core_->ClearLengthPrefixed();
    }

    void SetShrinkPolicy(std::size_t threshold_bytes, std::size_t streak_count)
    {
        core_->SetShrinkPolicy(threshold_bytes, streak_count);
    }

    // wait=true 只等待首次连接尝试的结果，不等待整个重连过程。
    // 首次失败但仍有重试额度时返回 Failed；随后后台继续按 SetReconnect 重试，
    // TLS 握手/校验失败同样进入该路径，后续结果由连接回调通知。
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

    bool IsConnected() const
    {
        return core_->IsConnected();
    }

    bool IsRunning() const noexcept
    {
        return core_->IsRunning();
    }

    std::string GetLastError() const
    {
        return core_->GetLastError();
    }

    std::string GetNegotiatedProtocol() const
    {
        return core_->GetNegotiatedProtocol();
    }

    int Send(const std::uint8_t* data, std::size_t len)
    {
        return core_->Send(data, len);
    }

    int Send(std::string data)
    {
        return core_->Send(std::move(data));
    }

    std::size_t GetPendingSendBytes() const
    {
        return core_->GetPendingSendBytes();
    }

private:
    std::shared_ptr<Core> core_;
};

} // namespace netfw

#endif // NET_HAS_TLS
