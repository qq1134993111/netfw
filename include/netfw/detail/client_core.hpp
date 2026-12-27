#pragma once

#include "asio_compat.hpp"
#include "allocator.hpp"
#include "component_heartbeat.hpp"
#include "component_lifecycle.hpp"
#include "component_read.hpp"
#include "component_reconnect.hpp"
#include "component_socket_config.hpp"
#include "component_tls.hpp"
#include "component_write.hpp"
#include "../error.hpp"
#include "../io_context_pool.hpp"
#include "../log.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace netfw
{
namespace detail
{

using HeartbeatContentFn = std::function<std::string()>;

struct ClientConnectionConfig
{
    SocketOptions socket_options;
    std::size_t max_send_bytes = kDefaultMaxSendBytes;
    std::uint32_t heartbeat_interval_ms = 0;
    std::string heartbeat_content;
    HeartbeatContentFn heartbeat_fn;
    std::uint32_t read_timeout_ms = 0;
    std::size_t read_chunk_bytes = kDefaultReadChunkBytes;
    std::size_t max_read_buffer_bytes = kDefaultMaxReadBufferBytes;
    MatchConditionPtr match_condition;
    LengthPrefixedCodecPtr length_prefixed_codec;
    std::size_t shrink_threshold = 0;
    std::size_t shrink_streak = 0;
};

template <typename Connection>
struct ClientConnectionHooks
{
    using ConnectionPtr = std::shared_ptr<Connection>;
    // 返回 false 表示核心拒绝接手此连接（停止竞态），连接不得开始读循环。
    std::function<bool(const ConnectionPtr&)> on_connected;
    std::function<void(const ConnectionPtr&, const ErrorCode&)> on_connect_failed;
    std::function<void(const ConnectionPtr&, const ErrorCode&)> on_disconnected;
    std::function<std::int32_t(const ConnectionPtr&, const std::uint8_t*,
                               std::size_t)> on_data;
};

// 客户端一次 Start..Stop 运行代次的生命周期控制核心。
// 每个连接尝试是独立的 Connection 对象；旧尝试的取消回调即使稍后到达，
// 其 terminal_notified 已置位，不会污染新尝试的状态。
template <typename Connection>
class ClientCore : public ReconnectComponent<ClientCore<Connection>>,
                   public std::enable_shared_from_this<ClientCore<Connection>>
{
public:
    using ConnectionPtr = std::shared_ptr<Connection>;
    using OnConnectedCallback = std::function<void()>;
    using OnConnectFailedCallback = std::function<void(const ErrorCode&, bool)>;
    using OnDisconnectedCallback = std::function<void(const ErrorCode&, bool)>;
    using OnDataCallback =
        std::function<std::int32_t(const std::uint8_t* data, std::size_t len)>;
    using BackoffDecision = netfw::BackoffDecision;
    using BackoffFn = netfw::BackoffFn;

    explicit ClientCore(IoContextPool& pool)
        : pool_(pool),
          io_(pool.GetNextIoContext()),
          strand_(MakeStrand(io_)),
          log_sink_(std::make_shared<LogSink>())
    {
        config_.tls_config.verify_mode = TlsVerifyMode::Peer;
    }

    ~ClientCore()
    {
        if (pool_.IsRunning() && !pool_.IsCurrentThreadWorker() &&
            lifecycle_.GetState() != Phase::Stopped)
        {
            Stop(true);
        }
    }

    ClientCore(const ClientCore&) = delete;
    ClientCore& operator=(const ClientCore&) = delete;

    // ClientCore / ReconnectComponent 所需接口
    IoContextType& IoContext() noexcept
    {
        return io_;
    }

    StrandType& Strand() noexcept
    {
        return strand_;
    }

    const LogSink* GetLogSink() const noexcept
    {
        return log_sink_.get();
    }

    bool IsStopRequested() const noexcept
    {
        return lifecycle_.IsStopRequested();
    }

    void SetLogger(LoggerCallback logger)
    {
        log_sink_->SetLogger(std::move(logger));
    }

    void SetOnConnected(OnConnectedCallback callback)
    {
        DispatchConfigToCoreStrand(
            [callback = std::move(callback)](ClientCore& self) mutable {
                self.callbacks_.on_connected = std::move(callback);
            });
    }

    void SetOnConnectFailed(OnConnectFailedCallback callback)
    {
        DispatchConfigToCoreStrand(
            [callback = std::move(callback)](ClientCore& self) mutable {
                self.callbacks_.on_connect_failed = std::move(callback);
            });
    }

    void SetOnDisconnected(OnDisconnectedCallback callback)
    {
        DispatchConfigToCoreStrand(
            [callback = std::move(callback)](ClientCore& self) mutable {
                self.callbacks_.on_disconnected = std::move(callback);
            });
    }

    void SetOnData(OnDataCallback callback)
    {
        DispatchConfigToCoreStrand(
            [callback = std::move(callback)](ClientCore& self) mutable {
                self.callbacks_.on_data = std::move(callback);
            });
    }

    void SetSocketOptions(const SocketOptions& options)
    {
        DispatchConfigToCoreStrand([options](ClientCore& self) {
            self.config_.socket_options = options;
        });
        // 连接已建好后，setter 同步更新的 staged 配置必须立即应用到当前连接，
        // 否则只有后续重连尝试才会生效。投递到连接 strand 串行执行。
        // 仅在连接存在时投递；连接建立中的 OnConnected 前会另有一次应用
        // （见 OnConnectionConnected），重复应用只重设相同选项。
        if (const auto current = GetCurrentConnection())
        {
            PostToStrand(current->Strand(), [current, options] {
                current->ApplySocketOptionsOnStrand(options);
            });
        }
    }

    // 客户端配置 setter 的双写语义（与 Session 级 dispatch 投递对应）：
    // 先把配置 dispatch 到 core strand 写 staged config_（任意线程可调用，
    // 下次建连/重连时一次性套用），再把同一份配置投递到当前连接的 strand
    // 即时生效；没有当前连接时只剩 staged 效果。SetSocketOptions 已有同款
    // 即时投递；SetMaxSendBytes 走连接的原子 setter，无需投递；TLS 配置
    // 在 BeginStart 时才构建 SSL_CTX，当前连接无法热更新，仍为纯 staged。
    void SetHeartbeat(std::uint32_t interval_ms, std::string content,
                      HeartbeatContentFn fn = {})
    {
        DispatchConfigToCoreStrand(
            [interval_ms, content, fn](ClientCore& self) {
                self.config_.heartbeat_interval_ms = interval_ms;
                self.config_.heartbeat_content = content;
                self.config_.heartbeat_fn = fn;
            });
        PostToCurrentConnection(
            [interval_ms, content = std::move(content), fn = std::move(fn)](
                Connection& connection) mutable {
                connection.SetHeartbeat(interval_ms, std::move(content),
                                        std::move(fn));
            });
    }

    void SetReadTimeout(std::uint32_t timeout_ms)
    {
        DispatchConfigToCoreStrand([timeout_ms](ClientCore& self) {
            self.config_.read_timeout_ms = timeout_ms;
        });
        PostToCurrentConnection(
            [timeout_ms](Connection& connection) {
                connection.SetReadTimeout(timeout_ms);
            });
    }

    void SetReadChunk(std::size_t bytes)
    {
        if (bytes == 0)
        {
            return;
        }
        DispatchConfigToCoreStrand([bytes](ClientCore& self) {
            self.config_.read_chunk_bytes = bytes;
        });
        PostToCurrentConnection([bytes](Connection& connection) {
            connection.SetReadChunk(bytes);
        });
    }

    void SetMaxSendBytes(std::size_t bytes)
    {
        DispatchConfigToCoreStrand([bytes](ClientCore& self) {
            self.config_.max_send_bytes = bytes;
        });
        // WriteComponent 的预占字节数是原子量，任意线程直接更新即可，
        // 无需投递到 strand。
        if (const auto current = GetCurrentConnection())
        {
            current->SetMaxSendBytes(bytes);
        }
    }

    void SetMaxReadBufferBytes(std::size_t bytes)
    {
        DispatchConfigToCoreStrand([bytes](ClientCore& self) {
            self.config_.max_read_buffer_bytes = bytes;
        });
        PostToCurrentConnection([bytes](Connection& connection) {
            connection.SetMaxReadBufferBytes(bytes);
        });
    }

    template <typename MatchFn>
    void SetMatchCondition(MatchFn&& match_fn)
    {
        SetMatchCondition(MakeMatchCondition(std::forward<MatchFn>(match_fn)));
    }

    void SetMatchCondition(std::nullptr_t)
    {
        ClearMatchCondition();
    }

    void SetMatchCondition(MatchConditionPtr condition)
    {
        DispatchConfigToCoreStrand([condition](ClientCore& self) {
            self.config_.match_condition = condition;
            self.config_.length_prefixed_codec.reset();
        });
        PostToCurrentConnection([condition](Connection& connection) {
            connection.SetMatchCondition(condition);
        });
    }

    void ClearMatchCondition()
    {
        DispatchConfigToCoreStrand([](ClientCore& self) {
            self.config_.match_condition = nullptr;
            self.config_.length_prefixed_codec.reset();
        });
        PostToCurrentConnection(
            [](Connection& connection) { connection.ClearMatchCondition(); });
    }

    // 固定长度头模式（与 delimiter/match 互斥）。传入非法 header_size
    // 等价于 ClearLengthPrefixed，回退流模式；真正的解析/长度校验在连接收到完整
    // header 后由 parser 执行，返回 <0 按协议错误关闭连接，返回 0 表示无 body。
    template <typename HeaderT, typename HeaderParser>
    void SetLengthPrefixed(std::int32_t header_size, HeaderParser&& header_parser)
    {
        if (header_size <= 0)
        {
            ClearLengthPrefixed();
            return;
        }
        auto codec = detail::MakeLengthPrefixedCodec<HeaderT>(
            static_cast<std::size_t>(header_size), std::forward<HeaderParser>(header_parser));
        DispatchConfigToCoreStrand([codec](ClientCore& self) {
            self.config_.match_condition = nullptr;
            self.config_.length_prefixed_codec = codec;
        });
        PostToCurrentConnection([codec](Connection& connection) {
            connection.SetLengthPrefixedCodec(codec);
        });
    }

    void ClearLengthPrefixed()
    {
        DispatchConfigToCoreStrand([](ClientCore& self) {
            self.config_.match_condition = nullptr;
            self.config_.length_prefixed_codec.reset();
        });
        PostToCurrentConnection(
            [](Connection& connection) { connection.ClearLengthPrefixed(); });
    }

    void SetDelimiter(std::string delimiter)
    {
        if (delimiter.empty())
        {
            ClearMatchCondition();
            return;
        }
        SetMatchCondition(MakeDelimiterMatchCondition(std::move(delimiter)));
    }

    void SetShrinkPolicy(std::size_t threshold, std::size_t streak)
    {
        DispatchConfigToCoreStrand([threshold, streak](ClientCore& self) {
            self.config_.shrink_threshold = threshold;
            self.config_.shrink_streak = streak;
        });
        PostToCurrentConnection([threshold, streak](Connection& connection) {
            connection.SetShrinkPolicy(threshold, streak);
        });
    }

    void SetTlsConfig(const TlsConfig& config)
    {
        DispatchConfigToCoreStrand([config](ClientCore& self) {
            self.config_.tls_config = config;
        });
    }

    // 在 core strand 上对 TLS 配置做一次读改写，避免门面层 Get -> 改 -> Set
    // 拆成两次投递时被其它线程的修改覆盖。fn 签名 void(TlsConfig&)。
    template <typename Fn>
    void UpdateTlsConfig(Fn&& fn)
    {
        DispatchConfigToCoreStrand(
            [fn = std::forward<Fn>(fn)](ClientCore& self) mutable {
                fn(self.config_.tls_config);
            });
    }

    LifecycleResult Start(const std::string& host, std::uint16_t port, bool wait)
    {
        const bool in_worker = pool_.IsCurrentThreadWorker();
        std::uint64_t generation = 0;
        bool post_begin = false;
        {
            auto lock = lifecycle_.Lock();
            const Phase current = lifecycle_.GetState();
            if (current == Phase::Connected || current == Phase::WaitingReconnect)
            {
                return LifecycleResult::Ok;
            }
            if (current == Phase::Starting)
            {
                if (in_worker || !wait)
                {
                    return LifecycleResult::InProgress;
                }
                generation = lifecycle_.GetGeneration();
            }
            else if (current == Phase::Stopping)
            {
                return LifecycleResult::Failed;
            }
            else
            {
                if (!pool_.IsRunning())
                {
                    NETFW_LOG_ERROR(log_sink_.get(),
                                    "TcpClient::Start requires a running IoContextPool");
                    return LifecycleResult::Failed;
                }
                generation = lifecycle_.AdvanceGeneration();
                lifecycle_.SetStopRequested(false);
                lifecycle_.ResetStartOutcomeLocked(generation);
                lifecycle_.ClearLastErrorLocked();
                lifecycle_.SetState(Phase::Starting);
                post_begin = true;
            }
        }

        if (post_begin)
        {
            auto self = this->shared_from_this();
            PostToStrand(strand_, [self, generation, host, port] {
                self->BeginStart(generation, host, port);
            });
        }

        if (in_worker)
        {
            return LifecycleResult::InProgress;
        }
        if (!wait)
        {
            return LifecycleResult::Ok;
        }

        // 这里只等待本次 generation 的首次启动结果；Start 不等待重连循环。
        // 若 OnConnectionConnectFailed 已安排重试，稍后会先记录 Failed。
        return lifecycle_.WaitForStartOutcome(generation);
    }

    LifecycleResult Stop(bool wait)
    {
        const bool in_worker = pool_.IsCurrentThreadWorker();
        std::uint64_t generation = 0;
        bool post_begin = false;
        bool wait_terminal = false;
        {
            auto lock = lifecycle_.Lock();
            const Phase current = lifecycle_.GetState();
            if (current == Phase::Stopped)
            {
                if (!lifecycle_.HasTerminalCallbacksLocked())
                {
                    return LifecycleResult::Ok;
                }
                wait_terminal = true;
            }
            else if (!pool_.IsRunning())
            {
                NETFW_LOG_ERROR(log_sink_.get(),
                                "TcpClient::Stop requires a running IoContextPool");
                return LifecycleResult::Failed;
            }
            else if (current == Phase::Stopping)
            {
                generation = lifecycle_.GetGeneration();
            }
            else
            {
                generation = lifecycle_.AdvanceGeneration();
                lifecycle_.SetStopRequested(true);
                lifecycle_.SetState(Phase::Stopping);
                post_begin = true;
            }
        }

        if (wait_terminal)
        {
            if (in_worker || !wait)
            {
                return LifecycleResult::Ok;
            }
            return lifecycle_.WaitForTerminalCallbacks();
        }

        if (post_begin)
        {
            auto self = this->shared_from_this();
            PostToStrand(strand_,
                         [self, generation] { self->BeginStop(generation); });
        }

        if (in_worker || !wait)
        {
            return LifecycleResult::InProgress;
        }

        return lifecycle_.WaitForStop(generation, Phase::Stopped);
    }

    // 在工作线程中析构门面时 Stop(true) 立即返回；让 Core 存活到停止完成。
    void HoldUntilStopped()
    {
        if (lifecycle_.GetState() == Phase::Stopped)
        {
            return;
        }

        auto self = this->shared_from_this();
        PostToStrand(strand_, [self] { self->ContinueHoldingUntilStopped(); });
    }

    LifecycleState GetState() const noexcept
    {
        switch (lifecycle_.GetState())
        {
        case Phase::Stopped:
            return LifecycleState::Stopped;
        case Phase::Starting:
            return LifecycleState::Starting;
        case Phase::Connected:
        case Phase::WaitingReconnect:
            return LifecycleState::Running;
        case Phase::Stopping:
            return LifecycleState::Stopping;
        }
        return LifecycleState::Stopped;
    }

    bool IsRunning() const noexcept
    {
        const Phase phase = lifecycle_.GetState();
        return phase == Phase::Connected || phase == Phase::WaitingReconnect;
    }

    bool IsConnected() const
    {
        const auto connection = GetCurrentConnection();
        return connection && connection->IsConnected() &&
               !lifecycle_.IsStopRequested();
    }

    std::string GetLastError() const
    {
        return lifecycle_.GetLastError();
    }

    int Send(const std::uint8_t* data, std::size_t len)
    {
        if (data == nullptr || len == 0)
        {
            return static_cast<int>(SendResult::InvalidArg);
        }
        if (lifecycle_.IsStopRequested())
        {
            return static_cast<int>(SendResult::NotConnected);
        }
        const auto connection = GetCurrentConnection();
        if (!connection)
        {
            return static_cast<int>(SendResult::NotConnected);
        }
        return connection->Send(data, len);
    }

    int Send(std::string data)
    {
        if (data.empty())
        {
            return static_cast<int>(SendResult::InvalidArg);
        }
        if (lifecycle_.IsStopRequested())
        {
            return static_cast<int>(SendResult::NotConnected);
        }
        const auto connection = GetCurrentConnection();
        if (!connection)
        {
            return static_cast<int>(SendResult::NotConnected);
        }
        return connection->Send(std::move(data));
    }

    std::string GetNegotiatedProtocol() const
    {
        if constexpr (Connection::kHasTls)
        {
            const auto connection = GetCurrentConnection();
            return connection ? connection->GetNegotiatedProtocol() : std::string();
        }
        else
        {
            return {};
        }
    }

    std::size_t GetPendingSendBytes() const
    {
        const auto connection = GetCurrentConnection();
        return connection ? connection->GetPendingSendBytes() : 0;
    }

    // ---- ClientConnectionHooks 的通知处理 ----
    bool OnConnectionConnected(const ConnectionPtr& connection)
    {
        {
            std::lock_guard<std::mutex> lock(current_mutex_);
            if (current_.get() != connection.get())
            {
                connection->AbortOnStrand(
                    MakeErrorCode(netfw::asio::error::operation_aborted), true);
                return false;
            }
        }
        bool reject = false;
        {
            auto lock = lifecycle_.Lock();
            if (lifecycle_.IsStopRequested() ||
                lifecycle_.GetState() == Phase::Stopping ||
                lifecycle_.GetState() == Phase::Stopped)
            {
                reject = true;
            }
            else
            {
                lifecycle_.SetState(Phase::Connected);
            }
        }
        if (reject)
        {
            // 必须在释放控制锁后调用，因为 Abort 会同步重入
            // OnConnectionConnectFailed，而后者也会获取控制锁。
            connection->AbortOnStrand(
                MakeErrorCode(netfw::asio::error::operation_aborted), true);
            return false;
        }
        this->ResetAttempts();
        const OnConnectedCallback& callback = active_callbacks_.on_connected;
        if (callback)
        {
            try
            {
                callback();
            }
            catch (const std::exception& error)
            {
                NETFW_LOG_ERROR(log_sink_.get(),
                                std::string("OnConnected callback threw: ") + error.what());
                // 回调抛异常会强制关闭连接：Start(wait=true) 必须拿到 Failed，
                // 而不是 Ok 或等满超时。AbortOnStrand 的断开路径不写 outcome。
                MarkStartFinished(connection->RunGeneration(),
                                  LifecycleResult::Failed);
                connection->AbortOnStrand(MakeErrorCode(netfw::asio::error::fault));
                return true;
            }
            catch (...)
            {
                NETFW_LOG_ERROR(log_sink_.get(),
                                "OnConnected callback threw unknown exception");
                // 回调抛异常会强制关闭连接：Start(wait=true) 必须拿到 Failed，
                // 而不是 Ok 或等满超时。AbortOnStrand 的断开路径不写 outcome。
                MarkStartFinished(connection->RunGeneration(),
                                  LifecycleResult::Failed);
                connection->AbortOnStrand(MakeErrorCode(netfw::asio::error::fault));
                return true;
            }
        }
        // OnConnected 内可以通过 TcpClient/TcpsClient 的 Socket 选项 setter
        // 更新 staged 配置；这里在启动读循环前把最新快照应用到当前连接，
        // 同时更新 reconnect 使用的 active 配置。
        // 本函数运行在 core strand 上，与 staged 配置的写同一串行上下文。
        const SocketOptions latest_socket_options = config_.socket_options;
        active_connection_config_.socket_options = latest_socket_options;
        connection->ApplySocketOptionsOnStrand(latest_socket_options);
        MarkStartFinished(connection->RunGeneration(), LifecycleResult::Ok);
        return true;
    }

    void OnConnectionConnectFailed(const ConnectionPtr& connection,
                                   const ErrorCode& ec)
    {
        const std::uint64_t generation =
            connection ? connection->RunGeneration()
                       : lifecycle_.GetGeneration();
        if (connection)
        {
            std::lock_guard<std::mutex> lock(current_mutex_);
            if (current_.get() != connection.get())
            {
                return;
            }
        }
        if (lifecycle_.IsStopRequested() ||
            lifecycle_.GetState() == Phase::Stopping)
        {
            ClearCurrent(connection);
            const ErrorCode effective =
                (ec == netfw::asio::error::operation_aborted)
                    ? ec
                    : MakeErrorCode(netfw::asio::error::operation_aborted);
            InvokeConnectFailed(effective, false);
            MaybeCompleteStop();
            return;
        }

        ClearCurrent(connection);
        const bool will_reconnect = this->ScheduleReconnect();
        bool stopping_now = false;
        bool terminal_callback = false;
        {
            auto lock = lifecycle_.Lock();
            if (lifecycle_.IsStopRequested() ||
                lifecycle_.GetState() == Phase::Stopping)
            {
                stopping_now = true;
            }
            else if (will_reconnect)
            {
                lifecycle_.SetState(Phase::WaitingReconnect);
            }
            else
            {
                lifecycle_.SetLastErrorLocked(ec.message());
                lifecycle_.SetState(Phase::Stopped);
                lifecycle_.BeginTerminalCallbackLocked();
                terminal_callback = true;
            }
        }
        if (stopping_now)
        {
            this->CancelReconnect();
            InvokeConnectFailed(
                MakeErrorCode(netfw::asio::error::operation_aborted), false);
            MaybeCompleteStop();
            return;
        }
        InvokeConnectFailed(ec, will_reconnect);
        // 首次尝试失败但已安排重连时，状态仍是 WaitingReconnect（GetState 为
        // Running）。这里仍结束 Start(wait=true) 的等待并让其返回 Failed；
        // 后续重试由 reconnect timer 在后台继续，不会阻塞 Start 调用线程。
        // 若本轮等待已结束，后续尝试的 MarkStartFinished 不会覆盖首次结果。
        MarkStartFinished(generation, LifecycleResult::Failed);
        if (terminal_callback)
        {
            lifecycle_.EndTerminalCallback();
        }
    }

    void OnConnectionDisconnected(const ConnectionPtr& connection,
                                  const ErrorCode& ec)
    {
        if (connection)
        {
            std::lock_guard<std::mutex> lock(current_mutex_);
            if (current_.get() != connection.get())
            {
                return;
            }
        }
        ClearCurrent(connection);
        const bool stopping =
            lifecycle_.IsStopRequested() ||
            lifecycle_.GetState() == Phase::Stopping;
        if (stopping)
        {
            InvokeDisconnected(
                MakeErrorCode(netfw::asio::error::operation_aborted), false);
            MaybeCompleteStop();
            return;
        }

        const bool will_reconnect = this->ScheduleReconnect();
        bool stopping_now = false;
        bool terminal_callback = false;
        {
            auto lock = lifecycle_.Lock();
            if (lifecycle_.IsStopRequested() ||
                lifecycle_.GetState() == Phase::Stopping)
            {
                stopping_now = true;
            }
            else if (will_reconnect)
            {
                lifecycle_.SetState(Phase::WaitingReconnect);
            }
            else
            {
                lifecycle_.SetLastErrorLocked(ec.message());
                lifecycle_.SetState(Phase::Stopped);
                lifecycle_.BeginTerminalCallbackLocked();
                terminal_callback = true;
            }
        }
        if (stopping_now)
        {
            this->CancelReconnect();
            InvokeDisconnected(
                MakeErrorCode(netfw::asio::error::operation_aborted), false);
            MaybeCompleteStop();
            return;
        }
        InvokeDisconnected(ec, will_reconnect);
        if (terminal_callback)
        {
            lifecycle_.EndTerminalCallback();
        }
    }

    std::int32_t OnConnectionData(const ConnectionPtr& connection,
                                  const std::uint8_t* data, std::size_t len)
    {
        (void)connection;
        const OnDataCallback& callback = active_callbacks_.on_data;
        if (!callback)
        {
            return DeliveredLengthToConsumed(len);
        }
        try
        {
            return callback(data, len);
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(log_sink_.get(),
                            std::string("OnData callback threw: ") + error.what());
            return -1;
        }
        catch (...)
        {
            NETFW_LOG_ERROR(log_sink_.get(), "OnData callback threw unknown exception");
            return -1;
        }
    }

private:
    friend class ReconnectComponent<ClientCore<Connection>>;

    enum class Phase
    {
        Stopped,
        Starting,
        Connected,
        WaitingReconnect,
        Stopping,
    };

    ConnectionPtr GetCurrentConnection() const
    {
        std::lock_guard<std::mutex> lock(current_mutex_);
        return current_;
    }

    // 配置 setter 的统一写入口：已在 core strand 上时立即执行，否则入队。
    // staged 配置（config_ 与 callbacks_）的写只在此 strand 上发生，
    // BeginStart 等 strand 上的读不再需要锁。捕获 shared_ptr 保证 Core
    // 在任务执行前不被销毁。
    template <typename Fn>
    void DispatchConfigToCoreStrand(Fn&& fn)
    {
        auto self = this->shared_from_this();
        DispatchToStrand(strand_,
                         [self, fn = std::forward<Fn>(fn)]() mutable {
                             fn(*self);
                         });
    }

    // 配置 setter 的即时生效入口：把同一份配置投递到当前连接的 strand，
    // 任意线程可调用；没有当前连接时不做任何事（staged 配置已保存）。
    // fn 只在连接 strand 上运行，连接的非原子状态因此不跨线程访问。
    template <typename Fn>
    void PostToCurrentConnection(Fn&& fn)
    {
        if (const auto current = GetCurrentConnection())
        {
            PostToStrand(current->Strand(),
                         [current, fn = std::forward<Fn>(fn)]() mutable {
                             fn(*current);
                         });
        }
    }

    void ClearCurrent(const ConnectionPtr& connection)
    {
        std::lock_guard<std::mutex> lock(current_mutex_);
        if (!connection || current_.get() == connection.get())
        {
            current_.reset();
        }
    }

    // 仅在 core strand 上调用：staged 配置的写也只在此 strand 上发生。
    ClientConnectionConfig BuildConnectionConfig() const
    {
        ClientConnectionConfig snapshot;
        snapshot.socket_options = config_.socket_options;
        snapshot.max_send_bytes = config_.max_send_bytes;
        snapshot.heartbeat_interval_ms = config_.heartbeat_interval_ms;
        snapshot.heartbeat_content = config_.heartbeat_content;
        snapshot.heartbeat_fn = config_.heartbeat_fn;
        snapshot.read_timeout_ms = config_.read_timeout_ms;
        snapshot.read_chunk_bytes = config_.read_chunk_bytes;
        snapshot.max_read_buffer_bytes = config_.max_read_buffer_bytes;
        snapshot.match_condition = config_.match_condition;
        snapshot.length_prefixed_codec = config_.length_prefixed_codec;
        snapshot.shrink_threshold = config_.shrink_threshold;
        snapshot.shrink_streak = config_.shrink_streak;
        return snapshot;
    }

    void InvokeConnectFailed(const ErrorCode& ec, bool will_reconnect)
    {
        const OnConnectFailedCallback& callback = active_callbacks_.on_connect_failed;
        if (!callback)
        {
            return;
        }
        try
        {
            callback(ec, will_reconnect);
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(
                log_sink_.get(),
                std::string("OnConnectFailed callback threw: ") + error.what());
        }
        catch (...)
        {
            NETFW_LOG_ERROR(log_sink_.get(),
                            "OnConnectFailed callback threw unknown exception");
        }
    }

    void InvokeDisconnected(const ErrorCode& ec, bool will_reconnect)
    {
        const OnDisconnectedCallback& callback = active_callbacks_.on_disconnected;
        if (!callback)
        {
            return;
        }
        try
        {
            callback(ec, will_reconnect);
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(
                log_sink_.get(),
                std::string("OnDisconnected callback threw: ") + error.what());
        }
        catch (...)
        {
            NETFW_LOG_ERROR(log_sink_.get(),
                            "OnDisconnected callback threw unknown exception");
        }
    }

    void MarkStartFinished(std::uint64_t generation, LifecycleResult result)
    {
        lifecycle_.MarkStartFinished(generation, result);
    }

    void ContinueHoldingUntilStopped()
    {
        if (lifecycle_.GetState() == Phase::Stopped)
        {
            retire_timer_.reset();
            return;
        }

        if (!retire_timer_)
        {
            retire_timer_ = std::make_unique<TimerType>(io_);
        }
        SetTimerExpiry(*retire_timer_, 5);
        auto self = this->shared_from_this();
        retire_timer_->async_wait(BindToStrand(
            strand_, MakeAllocHandler([self](const ErrorCode& ec) {
                if (ec == netfw::asio::error::operation_aborted)
                {
                    return;
                }
                self->ContinueHoldingUntilStopped();
            })));
    }

    void FailStart(std::uint64_t generation, const std::string& message)
    {
        {
            auto lock = lifecycle_.Lock();
            if (generation == lifecycle_.GetGeneration() &&
                lifecycle_.GetState() == Phase::Starting)
            {
                lifecycle_.SetLastErrorLocked(message);
                lifecycle_.SetState(Phase::Stopped);
                lifecycle_.SetStartOutcomeLocked(generation, LifecycleResult::Failed);
            }
        }
        NETFW_LOG_ERROR(log_sink_.get(), "client start failed: " + message);
        lifecycle_.NotifyAll();
    }

    void BeginStart(std::uint64_t generation, std::string host, std::uint16_t port)
    {
        if (generation != lifecycle_.GetGeneration() ||
            lifecycle_.GetState() != Phase::Starting ||
            lifecycle_.IsStopRequested())
        {
            return;
        }
        host_ = std::move(host);
        port_ = port;
        this->ResetAttempts();
        // 只释放 core 持有的引用：旧连接通过 InitializeTlsContext 保存自己的
        // shared_ptr 副本，bundle(含 SSL_CTX) 与 ALPN 回调参数在旧连接存活期间有效。
        tls_bundle_.reset();
        // 本函数运行在 core strand 上，staged 配置的写也只在此 strand 上发生。
        active_callbacks_ = callbacks_;
        active_connection_config_ = BuildConnectionConfig();
        TlsConfig tls_config = config_.tls_config;
        if constexpr (Connection::kHasTls)
        {
            try
            {
                tls_bundle_ = BuildTlsContext(tls_config, false);
            }
            catch (const std::invalid_argument& error)
            {
                NETFW_LOG_ERROR(log_sink_.get(),
                                std::string("BuildTlsContext failed: ") + error.what());
                FailStart(generation, error.what());
                return;
            }
            catch (const netfw::SystemError& error)
            {
                NETFW_LOG_ERROR(log_sink_.get(),
                                std::string("BuildTlsContext failed: ") + error.what());
                FailStart(generation, error.what());
                return;
            }
            catch (const std::runtime_error& error)
            {
                NETFW_LOG_ERROR(log_sink_.get(),
                                std::string("BuildTlsContext failed: ") + error.what());
                FailStart(generation, error.what());
                return;
            }
            catch (const std::exception& error)
            {
                NETFW_LOG_ERROR(log_sink_.get(),
                                std::string("BuildTlsContext failed: ") + error.what());
                FailStart(generation, error.what());
                return;
            }
        }
        StartAttempt(generation);
    }

    void StartAttempt(std::uint64_t generation)
    {
        if (generation != lifecycle_.GetGeneration() ||
            lifecycle_.GetState() != Phase::Starting ||
            lifecycle_.IsStopRequested())
        {
            return;
        }
        ConnectionPtr connection;
        try
        {
            auto hooks = MakeConnectionHooks();
            // 本函数运行在 core strand 上，active 配置只在此 strand 上写。
            const ClientConnectionConfig connection_config =
                active_connection_config_;
            connection = std::make_shared<Connection>(
                io_, strand_, log_sink_, std::move(hooks), generation, host_,
                port_, connection_config, tls_bundle_);
        }
        catch (const std::exception& error)
        {
            OnConnectionConnectFailed(
                nullptr, MakeErrorCode(netfw::asio::error::fault));
            NETFW_LOG_ERROR(log_sink_.get(),
                            std::string("create connection failed: ") + error.what());
            return;
        }
        catch (...)
        {
            OnConnectionConnectFailed(
                nullptr, MakeErrorCode(netfw::asio::error::fault));
            NETFW_LOG_ERROR(log_sink_.get(),
                            "create connection failed with unknown exception");
            return;
        }
        {
            std::lock_guard<std::mutex> lock(current_mutex_);
            current_ = connection;
        }
        connection->StartConnect();
    }

    void BeginReconnectAttempt()
    {
        {
            auto lock = lifecycle_.Lock();
            if (lifecycle_.IsStopRequested() ||
                lifecycle_.GetState() != Phase::WaitingReconnect)
            {
                return;
            }
            lifecycle_.SetState(Phase::Starting);
        }
        StartAttempt(lifecycle_.GetGeneration());
    }

    ClientConnectionHooks<Connection> MakeConnectionHooks()
    {
        const std::weak_ptr<ClientCore> weak = this->weak_from_this();
        ClientConnectionHooks<Connection> hooks;
        hooks.on_connected = [weak](const ConnectionPtr& connection) -> bool {
            if (auto self = weak.lock())
            {
                return self->OnConnectionConnected(connection);
            }
            return false;
        };
        hooks.on_connect_failed = [weak](const ConnectionPtr& connection,
                                         const ErrorCode& ec) {
            if (auto self = weak.lock())
            {
                self->OnConnectionConnectFailed(connection, ec);
            }
        };
        hooks.on_disconnected = [weak](const ConnectionPtr& connection,
                                       const ErrorCode& ec) {
            if (auto self = weak.lock())
            {
                self->OnConnectionDisconnected(connection, ec);
            }
        };
        hooks.on_data = [weak](const ConnectionPtr& connection,
                               const std::uint8_t* data, std::size_t len)
            -> std::int32_t {
            if (auto self = weak.lock())
            {
                return self->OnConnectionData(connection, data, len);
            }
            return -1;
        };
        return hooks;
    }

    void BeginStop(std::uint64_t generation)
    {
        if (generation != lifecycle_.GetGeneration() ||
            lifecycle_.GetState() != Phase::Stopping)
        {
            return;
        }
        this->CancelReconnect();
        ConnectionPtr connection;
        {
            std::lock_guard<std::mutex> lock(current_mutex_);
            connection = current_;
        }
        if (connection)
        {
            connection->AbortOnStrand(
                MakeErrorCode(netfw::asio::error::operation_aborted));
            return;
        }
        MaybeCompleteStop();
    }

    void MaybeCompleteStop()
    {
        bool completed = false;
        {
            auto lock = lifecycle_.Lock();
            if (lifecycle_.GetState() == Phase::Stopping)
            {
                lifecycle_.SetState(Phase::Stopped);
                const std::uint64_t current_generation =
                    lifecycle_.GetGeneration();
                // 只有尚未记录本轮 start outcome 时才由 Stop 补写失败；
                // 已成功完成（即使随后立刻 Stop 推进了 generation）的结果
                // 必须保留给仍在等待的 Start(wait=true) 调用者。
                if (lifecycle_.GetStartFinishedGenerationLocked() == 0)
                {
                    lifecycle_.SetStartOutcomeLocked(current_generation,
                                                    LifecycleResult::Failed);
                }
                completed = true;
            }
        }
        if (completed)
        {
            lifecycle_.NotifyAll();
        }
    }

    IoContextPool& pool_;
    IoContextType& io_;
    StrandType strand_;
    std::shared_ptr<LogSink> log_sink_;

    struct ConfigState
    {
        SocketOptions socket_options;
        std::size_t max_send_bytes = kDefaultMaxSendBytes;
        std::uint32_t heartbeat_interval_ms = 0;
        std::string heartbeat_content;
        HeartbeatContentFn heartbeat_fn;
        std::uint32_t read_timeout_ms = 0;
        std::size_t read_chunk_bytes = kDefaultReadChunkBytes;
        std::size_t max_read_buffer_bytes = kDefaultMaxReadBufferBytes;
        MatchConditionPtr match_condition;
        LengthPrefixedCodecPtr length_prefixed_codec;
        std::size_t shrink_threshold = 0;
        std::size_t shrink_streak = 0;
        TlsConfig tls_config;
    } config_;
    struct RuntimeCallbacks
    {
        OnConnectedCallback on_connected;
        OnConnectFailedCallback on_connect_failed;
        OnDisconnectedCallback on_disconnected;
        OnDataCallback on_data;
    };
    RuntimeCallbacks callbacks_;
    // Start 时从受锁配置快照一次；运行期热路径无锁只读。
    RuntimeCallbacks active_callbacks_;
    ClientConnectionConfig active_connection_config_;

    LifecycleControl<Phase> lifecycle_;
    std::unique_ptr<TimerType> retire_timer_;

    mutable std::mutex current_mutex_;
    ConnectionPtr current_;

    // 以下仅由 strand 访问。
    std::string host_;
    std::uint16_t port_ = 0;
    std::shared_ptr<TlsContextBundle> tls_bundle_;
};

} // namespace detail
} // namespace netfw
