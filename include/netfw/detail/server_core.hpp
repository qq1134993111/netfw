#pragma once

#include "asio_compat.hpp"
#include "component_acceptor.hpp"
#include "component_read.hpp"
#include "component_socket.hpp"
#include "component_lifecycle.hpp"
#include "component_session_manager.hpp"
#include "component_tls.hpp"
#include "allocator.hpp"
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

// 服务端默认并发会话上限：未认证远程对端可无限建连时，限制会话/SSL 资源
// 与 fd 占用。0 表示不限制，可通过 SetMaxSessions 调整。
inline constexpr std::size_t kDefaultMaxSessions = 1024;

// 服务端门面共享的生命周期、Accept、会话表与回调分发实现。
// TcpServer 与 TcpsServer 使用不同的 Session 类型实例化本模板。
template <typename Session>
class ServerCore : public AcceptorComponent<ServerCore<Session>>,
                   public std::enable_shared_from_this<ServerCore<Session>>
{
public:
    using SessionPtr = std::shared_ptr<Session>;
    using OnAcceptCallback = std::function<void(const SessionPtr&)>;
    using OnTlsHandshakeCallback = std::function<void(const SessionPtr&, const ErrorCode&)>;
    using OnConnectCallback = std::function<void(const SessionPtr&)>;
    using OnCloseCallback = std::function<void(const SessionPtr&, const ErrorCode&)>;
    using OnDataCallback =
        std::function<std::int32_t(const SessionPtr&, const std::uint8_t*, std::size_t)>;

    explicit ServerCore(IoContextPool& pool)
        : AcceptorComponent<ServerCore<Session>>(pool),
          pool_(pool),
          log_sink_(std::make_shared<LogSink>())
    {
        // 服务端默认强制 mTLS：对端必须出示证书且通过 CA 校验。
        // 与 ClientCore 构造时把默认设为 Peer 对称；需要单向 TLS 时
        // 显式 SetVerifyMode(TlsVerifyMode::None) 即可。
        tls_config_.verify_mode = TlsVerifyMode::PeerFailIfNoCert;
    }

    ~ServerCore()
    {
        if (lifecycle_.GetState() != LifecycleState::Stopped &&
            pool_.IsRunning() && !pool_.IsCurrentThreadWorker())
        {
            Stop(true);
        }
    }

    ServerCore(const ServerCore&) = delete;
    ServerCore& operator=(const ServerCore&) = delete;

    void SetLogger(LoggerCallback logger)
    {
        log_sink_->SetLogger(std::move(logger));
    }

    void SetOnAccept(OnAcceptCallback callback)
    {
        DispatchConfigToAcceptStrand(
            [callback = std::move(callback)](ServerCore& self) mutable {
                self.callbacks_.on_accept = std::move(callback);
            });
    }

    void SetOnTlsHandshake(OnTlsHandshakeCallback callback)
    {
        DispatchConfigToAcceptStrand(
            [callback = std::move(callback)](ServerCore& self) mutable {
                self.callbacks_.on_tls_handshake = std::move(callback);
            });
    }

    void SetOnConnect(OnConnectCallback callback)
    {
        DispatchConfigToAcceptStrand(
            [callback = std::move(callback)](ServerCore& self) mutable {
                self.callbacks_.on_connect = std::move(callback);
            });
    }

    void SetOnClose(OnCloseCallback callback)
    {
        DispatchConfigToAcceptStrand(
            [callback = std::move(callback)](ServerCore& self) mutable {
                self.callbacks_.on_close = std::move(callback);
            });
    }

    void SetOnData(OnDataCallback callback)
    {
        DispatchConfigToAcceptStrand(
            [callback = std::move(callback)](ServerCore& self) mutable {
                self.callbacks_.on_data = std::move(callback);
            });
    }

    void SetSocketOptions(const SocketOptions& options)
    {
        // dispatch 到 accept strand 写 staged 与 active 快照：运行期更新后
        // 后续接受的会话无需重启即可使用最新 Server 级 Socket 选项。
        // 已接受的会话由其 Session 级 setter 单独管理，不受 Server 级变更影响。
        DispatchConfigToAcceptStrand([options](ServerCore& self) {
            self.socket_options_ = options;
            self.active_socket_options_ = options;
        });
    }

    // 并发会话上限；0 表示不限制，默认 kDefaultMaxSessions。
    // setter 可在运行期调用，准入判定用原子读取，无需与 Start 快照同步。
    void SetMaxSessions(std::size_t limit) noexcept
    {
        max_sessions_.store(limit, std::memory_order_release);
    }

    std::size_t GetMaxSessions() const noexcept
    {
        return max_sessions_.load(std::memory_order_acquire);
    }

    void SetTlsConfig(const TlsConfig& config)
    {
        DispatchConfigToAcceptStrand([config](ServerCore& self) {
            self.tls_config_ = config;
        });
    }

    // 在 accept strand 上对 TLS 配置做一次读改写，避免门面层拆成多次投递
    // 时被其它线程的修改覆盖。fn 签名 void(TlsConfig&)。
    template <typename Fn>
    void UpdateTlsConfig(Fn&& fn)
    {
        DispatchConfigToAcceptStrand(
            [fn = std::forward<Fn>(fn)](ServerCore& self) mutable {
                fn(self.tls_config_);
            });
    }

    // 服务端级包模式配置（staged）：Start 时快照，新接受的会话在 OnAccept
    // 之前套用；OnAccept/OnConnect 中仍可按会话覆盖。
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
        DispatchConfigToAcceptStrand([condition](ServerCore& self) {
            self.match_condition_ = condition;
            self.length_prefixed_codec_.reset();
        });
    }

    void ClearMatchCondition()
    {
        DispatchConfigToAcceptStrand([](ServerCore& self) {
            self.match_condition_ = nullptr;
            self.length_prefixed_codec_.reset();
        });
    }

    // 固定长度头模式的服务端级默认配置（staged）：Start 时快照，新接受的
    // 会话在 OnAccept 之前套用；OnAccept/OnConnect 中仍可按会话覆盖。
    template <typename HeaderT, typename HeaderParser>
    void SetLengthPrefixed(std::int32_t header_size, HeaderParser&& header_parser)
    {
        if (header_size <= 0)
        {
            ClearLengthPrefixed();
            return;
        }
        auto codec = MakeLengthPrefixedCodec<HeaderT>(
            static_cast<std::size_t>(header_size), std::forward<HeaderParser>(header_parser));
        DispatchConfigToAcceptStrand([codec](ServerCore& self) {
            self.match_condition_ = nullptr;
            self.length_prefixed_codec_ = codec;
        });
    }

    void ClearLengthPrefixed()
    {
        DispatchConfigToAcceptStrand([](ServerCore& self) {
            self.match_condition_ = nullptr;
            self.length_prefixed_codec_.reset();
        });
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

    LifecycleResult Start(const std::string& host, std::uint16_t port, bool wait)
    {
        const bool in_worker = pool_.IsCurrentThreadWorker();
        std::uint64_t generation = 0;
        bool post_begin = false;
        {
            auto lock = lifecycle_.Lock();
            const LifecycleState current = lifecycle_.GetState();
            if (current == LifecycleState::Running)
            {
                return LifecycleResult::Ok;
            }
            if (current == LifecycleState::Starting)
            {
                if (in_worker || !wait)
                {
                    return LifecycleResult::InProgress;
                }
                generation = lifecycle_.GetGeneration();
            }
            else if (current == LifecycleState::Stopping)
            {
                return LifecycleResult::Failed;
            }
            else
            {
                if (!pool_.IsRunning())
                {
                    NETFW_LOG_ERROR(log_sink_.get(),
                                    "TcpServer::Start requires a running IoContextPool");
                    return LifecycleResult::Failed;
                }
                generation = lifecycle_.AdvanceGeneration();
                lifecycle_.SetStopRequested(false);
                lifecycle_.ClearLastErrorLocked();
                lifecycle_.SetState(LifecycleState::Starting);
                post_begin = true;
            }
        }

        if (post_begin)
        {
            auto self = this->shared_from_this();
            PostToStrand(this->AcceptStrand(), [self, generation, host, port] {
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

        return lifecycle_.WaitForStartState(generation, LifecycleState::Running,
                                            LifecycleState::Stopped);
    }

    LifecycleResult Stop(bool wait)
    {
        const bool in_worker = pool_.IsCurrentThreadWorker();
        std::uint64_t generation = 0;
        bool post_begin = false;
        {
            auto lock = lifecycle_.Lock();
            const LifecycleState current = lifecycle_.GetState();
            if (current == LifecycleState::Stopped)
            {
                return LifecycleResult::Ok;
            }
            if (!pool_.IsRunning())
            {
                NETFW_LOG_ERROR(log_sink_.get(),
                                "TcpServer::Stop requires a running IoContextPool");
                return LifecycleResult::Failed;
            }
            if (current == LifecycleState::Stopping)
            {
                generation = lifecycle_.GetGeneration();
            }
            else
            {
                generation = lifecycle_.AdvanceGeneration();
                lifecycle_.SetStopRequested(true);
                lifecycle_.SetState(LifecycleState::Stopping);
                post_begin = true;
            }
        }

        if (post_begin)
        {
            auto self = this->shared_from_this();
            PostToStrand(this->AcceptStrand(),
                         [self, generation] { self->BeginStop(generation); });
        }

        if (in_worker || !wait)
        {
            return LifecycleResult::InProgress;
        }

        return lifecycle_.WaitForStop(generation, LifecycleState::Stopped);
    }

    LifecycleState GetState() const noexcept
    {
        return lifecycle_.GetState();
    }

    bool IsRunning() const noexcept
    {
        return GetState() == LifecycleState::Running;
    }

    const LogSink* GetLogSink() const noexcept
    {
        return log_sink_.get();
    }

    bool CanAcceptNow() const noexcept
    {
        return lifecycle_.GetState() == LifecycleState::Running &&
               !lifecycle_.IsStopRequested();
    }

    // 并发会话准入（供 AcceptorComponent 在发起/完成 accept 时调用）。
    // 已注册会话与尚未完成启动任务的会话共同占额，避免 accept 循环在
    // OnSocketAccepted -> FinishAcceptedSession 的窗口内超发。
    // 与 CanAcceptNow 分开：后者是生命周期判定，还被 OnConnected /
    // FinishAcceptedSession 用于决定已接受会话的去留，不能因容量满而误杀。
    bool CanAdmitSession() const
    {
        const std::size_t limit = max_sessions_.load(std::memory_order_acquire);
        if (limit == 0)
        {
            return true;
        }
        // 与 FinishAcceptedSession 的 AddSession + 计数交接共用一把锁：否则
        // AddSession 已把会话计入 count、in_flight 却尚未递减的窗口里，
        // 同一会话会被算两次，导致本该准入的连接被误拒且 accept 退避。
        std::lock_guard<std::mutex> lock(admission_mutex_);
        const std::size_t in_flight =
            pending_session_starts_.load(std::memory_order_acquire);
        return in_flight < limit &&
               session_manager_.GetSessionCount() < limit - in_flight;
    }

    std::uint16_t GetPort() const noexcept
    {
        return this->GetBoundPort();
    }

    std::string GetLastError() const
    {
        return lifecycle_.GetLastError();
    }

    // 在工作线程中析构门面时 Stop(true) 不能同步等待；用 accept strand 上的
    // 轻量 timer 保持 Core 存活，直到停止流程真正完成。
    void HoldUntilStopped()
    {
        if (lifecycle_.GetState() == LifecycleState::Stopped)
        {
            return;
        }

        auto self = this->shared_from_this();
        PostToStrand(this->AcceptStrand(),
                     [self] { self->ContinueHoldingUntilStopped(); });
    }

    SessionPtr FindSession(std::uint64_t id) const
    {
        return session_manager_.FindSession(id);
    }

    SessionPtr FindSessionByKey(const std::string& key) const
    {
        return session_manager_.FindSessionByKey(key);
    }

    std::vector<SessionPtr> GetAllSessions() const
    {
        return session_manager_.GetAllSessions();
    }

    // 同步遍历当前所有会话；fn 签名 void(const SessionPtr&)，对每个会话调用一次。
    template <typename Fn>
    void ForEachSession(Fn&& fn) const
    {
        session_manager_.ForEachSession(std::forward<Fn>(fn));
    }

    std::size_t GetSessionCount() const
    {
        return session_manager_.GetSessionCount();
    }

    bool KickSession(std::uint64_t id)
    {
        return session_manager_.KickSession(id);
    }

    bool KickSession(std::uint64_t id, const ErrorCode& ec)
    {
        return session_manager_.KickSession(id, ec);
    }

    std::size_t Broadcast(const std::uint8_t* data, std::size_t len)
    {
        return session_manager_.Broadcast(data, len);
    }

    std::size_t Broadcast(const std::string& data)
    {
        return session_manager_.Broadcast(data);
    }

    // ---- Session::Hooks 的具体通知处理 ----
    void OnConnected(const SessionPtr& session)
    {
        if (!CanAcceptNow())
        {
            session->Close(MakeErrorCode(netfw::asio::error::operation_aborted));
            return;
        }
        const OnConnectCallback& callback = active_callbacks_.on_connect;
        if (!callback)
        {
            return;
        }
        try
        {
            callback(session);
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(log_sink_.get(),
                            std::string("OnConnect callback threw: ") + error.what());
            session->Close(MakeErrorCode(netfw::asio::error::fault));
        }
        catch (...)
        {
            NETFW_LOG_ERROR(log_sink_.get(), "OnConnect callback threw unknown exception");
            session->Close(MakeErrorCode(netfw::asio::error::fault));
        }
    }

    void OnTlsHandshake(const SessionPtr& session, const ErrorCode& ec)
    {
        const OnTlsHandshakeCallback& callback = active_callbacks_.on_tls_handshake;
        if (!callback)
        {
            return;
        }
        try
        {
            callback(session, ec);
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(log_sink_.get(),
                            std::string("OnTlsHandshake callback threw: ") + error.what());
            session->Close(MakeErrorCode(netfw::asio::error::fault));
        }
        catch (...)
        {
            NETFW_LOG_ERROR(log_sink_.get(),
                            "OnTlsHandshake callback threw unknown exception");
            session->Close(MakeErrorCode(netfw::asio::error::fault));
        }
    }

    std::int32_t OnData(const SessionPtr& session, const std::uint8_t* data,
                        std::size_t len)
    {
        const OnDataCallback& callback = active_callbacks_.on_data;
        if (!callback)
        {
            return DeliveredLengthToConsumed(len);
        }
        try
        {
            return callback(session, data, len);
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

    void OnClosed(const SessionPtr& session, const ErrorCode& ec)
    {
        session_manager_.RemoveSession(session);

        if (!session->InvokeOnCloseOverride(ec))
        {
            const OnCloseCallback& callback = active_callbacks_.on_close;
            if (callback)
            {
                try
                {
                    callback(session, ec);
                }
                catch (const std::exception& error)
                {
                    NETFW_LOG_ERROR(
                        log_sink_.get(),
                        std::string("OnClose callback threw: ") + error.what());
                }
                catch (...)
                {
                    NETFW_LOG_ERROR(log_sink_.get(),
                                    "OnClose callback threw unknown exception");
                }
            }
        }
        // 必须在用户 OnClose 返回之后再允许 Stop(wait=true) 完成。
        MaybeCompleteStop();
    }

    bool OnKeyChanged(std::uint64_t id, const std::string& old_key,
                      const std::string& new_key)
    {
        const auto result = session_manager_.UpdateSessionKey(id, old_key, new_key);
        return result == SessionManager<Session>::KeyUpdateResult::Updated;
    }

private:
    friend class AcceptorComponent<ServerCore>;

    void ContinueHoldingUntilStopped()
    {
        if (lifecycle_.GetState() == LifecycleState::Stopped)
        {
            retire_timer_.reset();
            return;
        }

        if (!retire_timer_)
        {
            retire_timer_ = std::make_unique<TimerType>(pool_.GetNextIoContext());
        }
        SetTimerExpiry(*retire_timer_, 5);
        auto self = this->shared_from_this();
        retire_timer_->async_wait(BindToStrand(
            this->AcceptStrand(), MakeAllocHandler([self](const ErrorCode& ec) {
                if (ec == netfw::asio::error::operation_aborted)
                {
                    return;
                }
                self->ContinueHoldingUntilStopped();
            })));
    }

    typename Session::Hooks MakeSessionHooks()
    {
        const std::weak_ptr<ServerCore> weak = this->weak_from_this();
        typename Session::Hooks hooks;
        hooks.on_connected = [weak](const SessionPtr& session) {
            if (auto self = weak.lock())
            {
                self->OnConnected(session);
            }
        };
        hooks.on_tls_handshake = [weak](const SessionPtr& session,
                                        const ErrorCode& ec) {
            if (auto self = weak.lock())
            {
                self->OnTlsHandshake(session, ec);
            }
        };
        hooks.on_data = [weak](const SessionPtr& session, const std::uint8_t* data,
                               std::size_t len) -> std::int32_t {
            if (auto self = weak.lock())
            {
                return self->OnData(session, data, len);
            }
            return -1;
        };
        hooks.on_closed = [weak](const SessionPtr& session, const ErrorCode& ec) {
            if (auto self = weak.lock())
            {
                self->OnClosed(session, ec);
            }
        };
        hooks.on_key_changed = [weak](std::uint64_t id, const std::string& old_key,
                                      const std::string& new_key) -> bool {
            if (auto self = weak.lock())
            {
                return self->OnKeyChanged(id, old_key, new_key);
            }
            return false;
        };
        return hooks;
    }

    // 配置 setter 的统一写入口：已在 accept strand 上时立即执行，否则入队。
    // staged 配置（socket_options_/tls_config_/callbacks_/match_condition_
    // 与 length_prefixed_codec_）的写只在此 strand 上发生，BeginStart 等
    // strand 上的读不再需要锁。捕获 shared_ptr 保证 Core 在任务执行前不被销毁。
    template <typename Fn>
    void DispatchConfigToAcceptStrand(Fn&& fn)
    {
        auto self = this->shared_from_this();
        DispatchToStrand(this->AcceptStrand(),
                         [self, fn = std::forward<Fn>(fn)]() mutable { fn(*self); });
    }

    void BeginStart(std::uint64_t generation, std::string host, std::uint16_t port)
    {
        if (generation != lifecycle_.GetGeneration() ||
            lifecycle_.GetState() != LifecycleState::Starting)
        {
            return;
        }
        // 本函数运行在 accept strand 上，staged 配置的写也只在此 strand 上发生。
        const SocketOptions socket_options = socket_options_;
        const TlsConfig tls_config = tls_config_;
        active_socket_options_ = socket_options_;
        active_callbacks_ = callbacks_;
        active_match_condition_ = match_condition_;
        active_length_prefixed_codec_ = length_prefixed_codec_;

        std::shared_ptr<TlsContextBundle> tls_bundle;
        try
        {
            if constexpr (Session::kHasTls)
            {
                tls_bundle = BuildTlsContext(tls_config, true);
            }
            else
            {
                (void)tls_config;
            }

            this->BindAcceptor(host, port, socket_options);
        }
        catch (const std::invalid_argument& error)
        {
            NETFW_LOG_ERROR(log_sink_.get(),
                            std::string("server start setup failed: ") + error.what());
            FailStart(generation, error.what());
            return;
        }
        catch (const netfw::SystemError& error)
        {
            NETFW_LOG_ERROR(log_sink_.get(),
                            std::string("server start setup failed: ") + error.what());
            FailStart(generation, error.what());
            return;
        }
        catch (const std::runtime_error& error)
        {
            NETFW_LOG_ERROR(log_sink_.get(),
                            std::string("server start setup failed: ") + error.what());
            FailStart(generation, error.what());
            return;
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(log_sink_.get(),
                            std::string("server start setup failed: ") + error.what());
            FailStart(generation, error.what());
            return;
        }

        bool aborted = false;
        {
            auto lock = lifecycle_.Lock();
            if (generation != lifecycle_.GetGeneration() ||
                lifecycle_.GetState() != LifecycleState::Starting)
            {
                aborted = true;
            }
            else
            {
                tls_bundle_ = tls_bundle;
                lifecycle_.SetState(LifecycleState::Running);
            }
        }
        if (aborted)
        {
            this->StopAccepting();
            return;
        }
        NETFW_LOG_INFO(log_sink_.get(),
                        "server listening on " + SanitizeForLog(host) + ":" +
                            std::to_string(this->GetBoundPort()));
        lifecycle_.NotifyAll();
        this->StartAccepting();
    }

    void FailStart(std::uint64_t generation, const std::string& message)
    {
        bool stop_accepting = false;
        {
            auto lock = lifecycle_.Lock();
            if (generation == lifecycle_.GetGeneration() &&
                lifecycle_.GetState() == LifecycleState::Starting)
            {
                lifecycle_.SetLastErrorLocked(message);
                lifecycle_.SetStopRequested(false);
                lifecycle_.SetState(LifecycleState::Stopped);
                stop_accepting = true;
            }
        }
        if (stop_accepting)
        {
            this->StopAccepting();
        }
        NETFW_LOG_ERROR(log_sink_.get(), "server start failed: " + message);
        lifecycle_.NotifyAll();
    }

    void BeginStop(std::uint64_t generation)
    {
        if (generation != lifecycle_.GetGeneration() ||
            lifecycle_.GetState() != LifecycleState::Stopping)
        {
            return;
        }
        this->StopAccepting();

        std::vector<SessionPtr> snapshot = session_manager_.GetAllSessions();
        for (const auto& session : snapshot)
        {
            session->Close(MakeErrorCode(netfw::asio::error::operation_aborted));
        }
        MaybeCompleteStop();
    }

    void MaybeCompleteStop()
    {
        bool completed = false;
        {
            auto lock = lifecycle_.Lock();
            if (lifecycle_.GetState() == LifecycleState::Stopping &&
                !this->IsAccepting() &&
                pending_session_starts_.load(std::memory_order_acquire) == 0)
            {
                if (session_manager_.IsEmpty())
                {
                    lifecycle_.SetState(LifecycleState::Stopped);
                    completed = true;
                }
            }
        }
        if (completed)
        {
            NETFW_LOG_INFO(log_sink_.get(), "server stopped");
            lifecycle_.NotifyAll();
        }
    }

    // AcceptorComponent 交付已接受的 socket 后在此创建并启动 Session。
    void OnSocketAccepted(const std::shared_ptr<netfw::asio::ip::tcp::socket>& socket,
                          IoContextType* target_io)
    {
        // accept 循环与此处同在 accept strand，但仍复查一次容量：避免其它
        // 调用路径或运行期调小上限后继续分配 Session / TLS 资源。
        if (!CanAdmitSession())
        {
            NETFW_LOG_WARN(log_sink_.get(),
                           "server session limit reached, rejecting accepted socket");
            try
            {
                ErrorCode ignored;
                socket->close(ignored);
            }
            catch (...)
            {
                NETFW_LOG_WARN(log_sink_.get(),
                               "close rejected socket failed");
            }
            return;
        }
        auto owned_socket =
            std::make_unique<netfw::asio::ip::tcp::socket>(std::move(*socket));

        SessionPtr session;
        try
        {
            const std::uint64_t id = session_manager_.AllocateSessionId();
            auto hooks = MakeSessionHooks();
            if constexpr (Session::kHasTls)
            {
                session = std::make_shared<Session>(
                    *target_io, std::move(owned_socket), id, std::move(hooks),
                    tls_bundle_);
            }
            else
            {
                session = std::make_shared<Session>(
                    *target_io, std::move(owned_socket), id, std::move(hooks));
            }
            session->SetLogSink(log_sink_);
            // 注入 Server 级默认 Socket 选项快照，让后续 StartOnStrand /
            // HandleHandshake 在 OnConnect 之后统一应用一次，不再在 accept
            // 成功后立即应用。
            session->SetSocketOptionsSnapshot(active_socket_options_);
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(log_sink_.get(),
                            std::string("create session failed: ") + error.what());
            return;
        }

        // OnAccept 必须和 session 的读写/关闭一样在 session strand 上执行。
        // 在启动任务完成前用 pending_session_starts_ 参与 Stop 的完成判定，
        // 避免 Stop 先观察到 Stopped 后仍有未发布的 session 启动。
        pending_session_starts_.fetch_add(1, std::memory_order_acq_rel);
        auto self = this->shared_from_this();
        try
        {
            PostToStrand(session->Strand(),
                         [self, session] { self->FinishAcceptedSession(session); });
        }
        catch (const std::exception& error)
        {
            pending_session_starts_.fetch_sub(1, std::memory_order_acq_rel);
            NETFW_LOG_ERROR(log_sink_.get(),
                            std::string("schedule accepted session failed: ") +
                                error.what());
            MaybeCompleteStop();
        }
        catch (...)
        {
            pending_session_starts_.fetch_sub(1, std::memory_order_acq_rel);
            NETFW_LOG_ERROR(log_sink_.get(),
                            "schedule accepted session failed: unknown exception");
            MaybeCompleteStop();
        }
    }

    // 仅在 session strand 上执行。
    void FinishAcceptedSession(const SessionPtr& session)
    {
        {
            // 与 CanAdmitSession 保持原子交接：会话一旦进入 session_manager_
            // 就必须同时退出 in_flight 计数，不允许出现双重占额的窗口。
            std::lock_guard<std::mutex> lock(admission_mutex_);
            session_manager_.AddSession(session);
            pending_session_starts_.fetch_sub(1, std::memory_order_acq_rel);
        }
        if (!CanAcceptNow())
        {
            session->Close(MakeErrorCode(netfw::asio::error::operation_aborted));
            MaybeCompleteStop();
            return;
        }

        // 套用服务端级读模式配置（在 OnAccept 之前，便于回调内按会话覆盖）。
        if (active_length_prefixed_codec_)
        {
            session->SetLengthPrefixedCodec(active_length_prefixed_codec_);
        }
        else
        {
            session->SetMatchCondition(active_match_condition_);
        }

        const OnAcceptCallback& on_accept = active_callbacks_.on_accept;
        if (on_accept)
        {
            try
            {
                on_accept(session);
            }
            catch (const std::exception& error)
            {
                NETFW_LOG_ERROR(
                    log_sink_.get(),
                    std::string("OnAccept callback threw: ") + error.what());
                session->Close(MakeErrorCode(netfw::asio::error::fault));
            }
            catch (...)
            {
                NETFW_LOG_ERROR(log_sink_.get(),
                                "OnAccept callback threw unknown exception");
                session->Close(MakeErrorCode(netfw::asio::error::fault));
            }
        }

        if (!session->IsClosing() && CanAcceptNow())
        {
            try
            {
                session->StartSession();
            }
            catch (const std::exception& error)
            {
                NETFW_LOG_ERROR(log_sink_.get(),
                                "session start failed: id=" +
                                    std::to_string(session->GetId()) + ": " +
                                    error.what());
                session->Close(MakeErrorCode(netfw::asio::error::fault));
            }
            catch (...)
            {
                NETFW_LOG_ERROR(log_sink_.get(),
                                "session start failed: id=" +
                                    std::to_string(session->GetId()) +
                                    ": unknown exception");
                session->Close(MakeErrorCode(netfw::asio::error::fault));
            }
        }
        MaybeCompleteStop();
    }

    IoContextPool& pool_;
    std::shared_ptr<LogSink> log_sink_;

    SocketOptions socket_options_;
    TlsConfig tls_config_;
    struct RuntimeCallbacks
    {
        OnAcceptCallback on_accept;
        OnTlsHandshakeCallback on_tls_handshake;
        OnConnectCallback on_connect;
        OnCloseCallback on_close;
        OnDataCallback on_data;
    };
    RuntimeCallbacks callbacks_;
    // 每次成功启动时从受锁保护的配置复制一次；运行期热路径只读。
    RuntimeCallbacks active_callbacks_;
    SocketOptions active_socket_options_;
    MatchConditionPtr match_condition_;
    MatchConditionPtr active_match_condition_;
    LengthPrefixedCodecPtr length_prefixed_codec_;
    LengthPrefixedCodecPtr active_length_prefixed_codec_;

    LifecycleControl<LifecycleState> lifecycle_;
    mutable std::mutex admission_mutex_;
    std::atomic<std::size_t> pending_session_starts_{0};
    std::atomic<std::size_t> max_sessions_{kDefaultMaxSessions};
    std::unique_ptr<TimerType> retire_timer_;
    std::shared_ptr<TlsContextBundle> tls_bundle_;

    SessionManager<Session> session_manager_;
};

} // namespace detail
} // namespace netfw
