// netfw/client.cpp - 客户端实现（设计文档 4）
#include "netfw/client.hpp"

#include "netfw/detail/connect_flow.hpp"
#include "netfw/detail/session_bootstrap.hpp"
#include "netfw/detail/heartbeat.hpp"
#include "netfw/detail/send_queue.hpp"
#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"

#include <utility>
#include <vector>

namespace netfw {

// ---------------------------------------------------------------------------
// Client 公共 API
// ---------------------------------------------------------------------------

Client::Client(IoContextPool& pool)
    : pool_(pool),
      connector_(std::make_shared<detail::ConnectFlow>()),
      send_queue_(std::make_shared<detail::SendQueue>()),
      heartbeat_(std::make_shared<detail::Heartbeat>()) {
    reconnect_.SetOnTimeout([this] { ConnectFlowStart(); });
}

std::shared_ptr<Client> Client::Create(IoContextPool& pool) {
    // 构造函数私有，std::make_shared 无法访问；同 Server::Create()。
    return std::shared_ptr<Client>(new Client(pool));
}

Client::~Client() {
    running_.store(false);
    netfw::IoContext* io = io_.load();
    if (!io)
        return; // 从未 Start()：没有需要归位到 io 线程的资源

    // 与 Server 相同：析构可能发生在任意线程，不在这里直接销毁 asio 对象，
    // 而是把它们 move 进任务、post 回客户端自己的 io_context。任务不捕获
    // this，迟到的 handler 拿到的 weak_ptr 都已失效。
    auto connector = connector_;
    auto hb = heartbeat_;
#if defined(NETFW_BOOST_ASIO_162)
    // 1.62 的 handler 必须可拷贝，ReconnectScheduler 是 move-only，放到
    // shared_ptr 里捕获；现代 Asio 直接 move 捕获即可。
    auto reconnect =
        std::make_shared<detail::ReconnectScheduler>(std::move(reconnect_));
#else
    auto reconnect = std::move(reconnect_);
#endif
    auto sess = std::atomic_exchange_explicit(&session_, session_ptr{},
                                              std::memory_order_acq_rel);
    Post(*io, [connector = std::move(connector),
                    hb = std::move(hb),
                    reconnect = std::move(reconnect),
                    sess]() mutable {
        if (connector)
            connector->Cancel();
        if (hb)
            hb->Stop();
#if defined(NETFW_BOOST_ASIO_162)
        reconnect->Cancel();
#else
        reconnect.Cancel();
#endif
        if (sess)
            sess->Close();
    });
}

void Client::SetOnConnected(std::function<void()> callback) {
    on_connected_ = std::move(callback);
}

void Client::SetOnConnectFailed(
    std::function<void(const error_code&, bool will_reconnect)> callback) {
    on_connect_failed_ = std::move(callback);
}

void Client::SetOnDisconnected(
    std::function<void(const error_code&, bool will_reconnect)> callback) {
    on_disconnected_ = std::move(callback);
}

void Client::SetOnData(client_data_callback callback) {
    on_data_ = std::move(callback);
}

void Client::SetMatcher(matcher_fn matcher) {
    matcher_ = std::move(matcher);
}

void Client::ClearCallbacks() {
    // 纯赋值、不加锁：约束同 setter——只能在停止后、没有回调执行时调用。
    on_connected_ = {};
    on_connect_failed_ = {};
    on_disconnected_ = {};
    on_data_ = {};
    matcher_ = {};
    reconnect_.ClearPolicyFn();
    hb_fn_ = {};
}

void Client::SetEndpoint(std::string host, std::uint16_t port) {
    host_ = std::move(host);
    port_ = port;
}

void Client::SetReconnect(int max_attempts, int interval_ms,
                           reconnect_policy_fn fn) {
    reconnect_.Configure(max_attempts, interval_ms, std::move(fn));
}

void Client::SetHeartbeat(int interval_ms, std::string content,
                           heartbeat_content_fn fn) {
    hb_interval_ms_ = interval_ms;
    hb_content_ = std::move(content);
    hb_fn_ = std::move(fn);
    heartbeat_->SetInterval(interval_ms);
}

void Client::SetRecvTimeout(int millis) {
    recv_timeout_ms_ = millis;
}

void Client::SetConnectTimeout(int millis) {
    connect_timeout_ms_ = millis;
}

void Client::SetShrinkPolicy(std::size_t Threshold, int BelowCount) {
    shrink_threshold_ = Threshold;
    shrink_below_count_ = BelowCount;
}

void Client::SetSocketOptions(SocketOptions opts) {
    sock_opts_ = std::move(opts);
}

void Client::SetTlsConfig(TlsConfig config) {
    tls_cfg_ = std::move(config);
}

void Client::SetUserData(void* data) {
    user_data_ = data;
}

void Client::Start() {
    // Create() 保证对象一定由 shared_ptr 持有。
    // 连接目标必须已经通过 SetEndpoint() 设置；与其它配置一样，
    // 这两个字段由 io 线程无锁读取，因此只能在 Start() 之前写。
    if (host_.empty() || port_ == 0) {
        NETFW_LOG(LogLevel::Error,
            "client start: endpoint not set (call SetEndpoint() first)");
        return;
    }
    // 原子 exchange 保证并发 Start() 只有一个生效。
    if (started_.exchange(true))
        return;
    user_stop_ = false;
    attempts_ = 0;
    ever_connected_ = false;
    connecting_ = false;
    running_.store(true);
    netfw::IoContext& io = pool_.Next();
    io_.store(&io);
    NETFW_LOG(LogLevel::Info, "client starting, connecting to "
        << host_ << ":" << port_);
    auto weak = weak_from_this();
    Dispatch(io, [weak] {
        if (auto self = weak.lock())
            self->ConnectFlowStart();
    });
}

void Client::Stop() {
    // exchange 保证并发 Stop() 只有一个生效。
    if (!started_.exchange(false))
        return;
    user_stop_ = true;
    running_.store(false);
    if (netfw::IoContext* io = io_.load()) {
        auto weak = weak_from_this();
        Dispatch(*io, [weak] {
            if (auto self = weak.lock())
                self->DoUserStop();
        });
    }
}

bool Client::IsConnected() const {
    session_ptr sess = std::atomic_load_explicit(&session_,
                                                std::memory_order_acquire);
    return sess && sess->IsOpen();
}

bool Client::Send(std::string data) {
    if (data.empty())
        return false;
    // 直接写入跨连接复用的发送队列：只有队列锁，不需要再取 session 的
    // 共享引用（SendQueue 的生命周期与 Client 相同）。
    if (send_queue_->Enqueue(std::move(data)))
        return true;
    NETFW_LOG(LogLevel::Debug, "client Send dropped (no active session)");
    return false;
}

bool Client::Send(const void* data, std::size_t len) {
    if (!data || len == 0)
        return false;
    if (send_queue_->Enqueue(data, len))
        return true;
    NETFW_LOG(LogLevel::Debug, "client Send dropped (no active session)");
    return false;
}

session_ptr Client::Session() const {
    return std::atomic_load_explicit(&session_, std::memory_order_acquire);
}

// ---------------------------------------------------------------------------
// 连接流程（运行在选定的 io_context 线程上）
// ---------------------------------------------------------------------------

void Client::ConnectFlowStart() {
    // 一次连接尝试交给 ConnectFlow：resolve/open/connect/超时都在组件内，
    // 成功时把已连接的 socket 交回这里创建 Session。
    auto weak = weak_from_this();
    connector_->Begin(
        *io_.load(), host_, port_, connect_timeout_ms_, sock_opts_,
        [weak](net::ip::tcp::socket&& socket) {
            if (auto self = weak.lock())
                self->OnSocketReady(std::move(socket));
        },
        [weak](const error_code& ec) {
            if (auto self = weak.lock())
                self->HandleError(ec);
        });
}

void Client::OnSocketReady(net::ip::tcp::socket&& socket) {
    // 会话创建/配置/TLS 握手都交给 SessionBootstrap；Client 只保留
    // 发布、状态机与回调接线。
    detail::ClientSessionConfig config;
    config.opts = sock_opts_;
    config.tls = tls_cfg_;
    config.UserData = user_data_;
    config.matcher = matcher_;
    config.recv_timeout_ms = recv_timeout_ms_;
    config.shrink_threshold = shrink_threshold_;
    config.shrink_below_count = shrink_below_count_;

    auto weak = weak_from_this();
    session_ptr sess = detail::MakeClientSession(
        *io_.load(), config, send_queue_,
        [weak](const std::uint8_t* p, std::size_t n) -> std::int32_t {
            auto self = weak.lock();
            if (!self)
                return 0;
            // 约束见 client.hpp::SetOnData：on_data 在 Start() 之前设置
            // 一次，之后只读。这里直接调用，不加锁、不拷贝 std::function。
            if (!self->on_data_)
                return 0;
            try {
                return self->on_data_(p, n);
            } catch (const std::exception& e) {
                NETFW_LOG(LogLevel::Error, "client on_data threw: " << e.what());
                return -1;
            } catch (...) {
                NETFW_LOG(LogLevel::Error, "client on_data threw ");
                return -1;
            }
        },
        [weak](const error_code& ec) {
            if (auto self = weak.lock())
                self->SessionClosedOnIo(ec);
        });

    // 发布给用户线程：之后的 stop / 会话关闭都通过这个快照识别。
    std::atomic_store_explicit(&session_, sess, std::memory_order_release);
    connecting_ = true;

    detail::StartClientSession(
        sess, std::move(socket),
        [weak, sess](const session_ptr&) {
            if (auto self = weak.lock())
                self->OnSessionReady(sess);
        },
        [weak, sess](const error_code& ec) {
            if (auto self = weak.lock())
                self->OnSessionFailed(sess, ec);
        });
}

void Client::OnSessionReady(const session_ptr& sess) {
    if (!StillCurrent(sess))
        return;
    connecting_ = false;
    OnConnectedSuccess(sess);
}

void Client::OnSessionFailed(const session_ptr& sess, const error_code& ec) {
    if (!StillCurrent(sess))
        return;
    connecting_ = false;
    if (sess->IsTls() && ec != net::error::operation_not_supported) {
        NETFW_LOG(LogLevel::Warn,
            "client TLS handshake failed: " << ec.message());
    }
    HandleError(ec);
}

bool Client::StillCurrent(const session_ptr& sess) {
    session_ptr cur =
        std::atomic_load_explicit(&session_, std::memory_order_acquire);
    if (cur != sess)
        return false;
    return !user_stop_.load();
}

void Client::OnConnectedSuccess(const session_ptr& sess) {
    ever_connected_ = true;
    attempts_ = 0;
    NETFW_LOG(LogLevel::Info, "client connected to " << host_ << ":" << port_);
    std::function<void()> cb = on_connected_;
    if (cb) {
        try {
            cb();
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_connected threw: " << e.what());
        }
    }
    sess->Start();
    StartHb();
}

void Client::HandleError(const error_code& ec) {
    connecting_ = false;
    if (connector_)
        connector_->Cancel(); // 连接尝试可能还在 resolve/connect
    session_ptr sess = std::atomic_exchange_explicit(&session_, session_ptr{},
                                                     std::memory_order_acq_rel);
    // "抑制会话关闭回调"的决策与标志写入在本 io 线程内连续完成，
    // sess->Close() 由紧接着读回的标志门控。HandleError / DoUserStop /
    // SessionClosedOnIo 都在同一个 io 线程串行执行，用户线程不碰
    // suppress_session_close_，所以不需要用一个临界区包住这一步。
    bool CloseSession = false;
    if (sess && sess->State() != SessionState::Closed) {
        suppress_session_close_ = true;
        CloseSession = true;
    }
    // sess 已被独占摘除，close() 在 io 线程内同步调用。
    if (CloseSession)
        sess->Close();
    FinishAttempt(ec);
}

void Client::SessionClosedOnIo(const error_code& ec) {
    // 在会话的 io 线程上被调用。会话就是用客户端的 io_context 创建的
    //（DoConnect），所以这里已经在正确的线程上，直接处理；定时器与
    // 连接状态都在本线程。调用栈上持有会话强引用（CloseInternal 的
    // 所有入口都如此），这里清空 session_ 不会提前销毁会话。
    // suppress_session_close 的写（HandleError / DoUserStop）和读都发生在
    // 会话的 io 线程上，串行执行。session 走原子快照清空。
    if (suppress_session_close_) {
        suppress_session_close_ = false;
        return;
    }
    std::atomic_store_explicit(&session_, session_ptr{},
                               std::memory_order_release);
    FinishAttempt(ec);
}

void Client::FinishAttempt(const error_code& ec) {
    StopHb();
    ++attempts_;
    const auto Plan = reconnect_.Plan(attempts_.load(), user_stop_.load());

    const bool was_connected = ever_connected_.exchange(false);
    connecting_ = false;
    const auto cb = was_connected ? on_disconnected_ : on_connect_failed_;
    if (cb) {
        try {
            cb(ec, Plan.will_reconnect);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "connection callback threw: " << e.what());
        }
    }
    if (!Plan.will_reconnect)
        return;

    NETFW_LOG(LogLevel::Info, "client will reconnect in "
        << reconnect_.WaitMs(Plan) << " ms");
    reconnect_.Arm(*io_.load(), Plan, weak_from_this());
}

void Client::DoUserStop() {
    if (connector_)
        connector_->Cancel();
    reconnect_.Cancel();
    StopHb();

    session_ptr sess = std::atomic_exchange_explicit(&session_, session_ptr{},
                                                     std::memory_order_acq_rel);
    const bool was_connected = ever_connected_.exchange(false);
    const bool was_connecting = connecting_.exchange(false);
    // 与 HandleError() 相同的 io 线程独占论证：决策与置抑制标志连续完成，
    // 用户线程不碰 suppress_session_close_，close() 安全。
    bool CloseSession = false;
    if (sess && sess->State() != SessionState::Closed) {
        suppress_session_close_ = true;
        CloseSession = true;
    }
    if (CloseSession)
        sess->Close();

    // 设计文档 4.1：Stop() 触发 on_disconnected(operation_aborted, false)；
    // 连接进行中时 stop 表现为连接失败。
    std::function<void(const error_code&, bool)> cb;
    if (was_connected)
        cb = on_disconnected_;
    else if (was_connecting)
        cb = on_connect_failed_;
    if (cb) {
        try {
            cb(net::error::operation_aborted, false);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_disconnected threw: " << e.what());
        }
    }
    NETFW_LOG(LogLevel::Info, "client stopped");
}

// ---- 心跳（客户端级，设计文档 4.4）----

void Client::StartHb() {
    if (heartbeat_->Interval() <= 0)
        return;
    // on_tick 里的裸 this 由组件的 weak owner 检查保证：只有 Client 仍存活
    // 时才会回调。
    heartbeat_->SetOnTick([this] { HbTick(); });
    heartbeat_->Start(*io_.load(), weak_from_this());
}

void Client::HbTick() {
    session_ptr sess = std::atomic_load_explicit(&session_,
                                                std::memory_order_acquire);
    if (!sess || !sess->IsOpen())
        return;
    std::string content = hb_content_;
    const heartbeat_content_fn fn = hb_fn_;
    if (fn) {
        try {
            content = fn(sess->UserData());
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "heartbeat fn threw: " << e.what());
            content.clear();
        }
    }
    if (!content.empty())
        // content 是每次心跳的局部副本；move 进队列。
        sess->Send(std::move(content));
}

void Client::StopHb() {
    heartbeat_->Stop();
}

} // namespace netfw
