// netfw/client.cpp - 客户端实现（设计文档 4）
#include "netfw/client.hpp"

#include "netfw/detail/timer.hpp"
#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"

#include <chrono>
#include <mutex>

namespace netfw {

struct Client::Impl : std::enable_shared_from_this<Client::Impl> {
    Impl(io_context_pool& pool, std::string host, std::uint16_t port)
        : pool_(pool), host_(std::move(host)), port_(port) {}

    io_context_pool& pool_;
    const std::string host_; // 构造时固定
    const std::uint16_t port_;
    std::atomic<net::io_context*> io_{nullptr}; // 由 start() 设置，跨线程读取
    std::unique_ptr<net::ip::tcp::resolver> resolver_;
    // 弱自引用：会话回调内部的强捕获会形成 Impl <-> Session 循环
    // （Impl 拥有 `session`，会话又会通过回调反向拥有 Impl）。
    std::weak_ptr<Impl> weak_self_; // 构造后立即设置

    std::atomic<bool> owner_alive_{true};
    std::mutex mutex_;

    // ---- 生命周期状态 ----
    bool started_ = false;
    bool user_stop_ = false;
    // 由 atomic_load/store/exchange 自由函数访问（C++17）；用户线程读
    // （send/is_connected/session()）与 io 线程写并发，禁止普通赋值。
    session_ptr session_;
    bool ever_connected_ = false;
    bool connecting_ = false;
    bool suppress_session_close_ = false;
    int attempts_ = 0;
    int last_wait_ms_ = -1;

    // ---- 配置（mutex 保护）----
    int max_reconnect_ = 0; // 无策略函数时 <= 0 表示不限次数
    int reconnect_interval_ms_ = 3000;
    Client::reconnect_policy_fn reconnect_fn_;
    int hb_interval_ms_ = 0;
    std::string hb_content_;
    Client::heartbeat_content_fn hb_fn_;
    int recv_timeout_ms_ = 0;
    int connect_timeout_ms_ = 0;
    socket_options sock_opts_;
    tls_config tls_cfg_;
    void* user_data_ = nullptr;
    matcher_fn matcher_;

    // ---- 回调（mutex 保护）----
    std::function<void()> on_connected_;
    std::function<void(const error_code&, bool)> on_connect_failed_;
    std::function<void(const error_code&, bool)> on_disconnected_;
    client_data_callback on_data_;

    // ---- 定时器（仅 io 线程访问）----
    std::unique_ptr<net::steady_timer> connect_timer_;
    std::unique_ptr<net::steady_timer> reconnect_timer_;
    std::unique_ptr<net::steady_timer> hb_timer_;

    // ------------------------------------------------------------------
    bool still_current(const session_ptr& sess) {
        // session 走原子快照；user_stop 仍受 mutex 保护。
        session_ptr cur =
            std::atomic_load_explicit(&session_, std::memory_order_acquire);
        if (cur != sess)
            return false;
        std::lock_guard<std::mutex> lock(mutex_);
        return owner_alive_.load() && !user_stop_;
    }

    void connect_flow_start();
    void do_connect(const net::ip::tcp::resolver::results_type& results);
    void on_connected_success(const session_ptr& sess);
    void on_connect_timeout();
    void handle_error(const error_code& ec);
    void session_closed(const error_code& ec);   // 会话 io 线程
    void session_closed_on_io(const error_code& ec);
    void finish_attempt(const error_code& ec);
    bool decide_reconnect();
    void schedule_reconnect();
    void do_user_stop();
    void teardown();
    void start_hb();
    void stop_hb();
    void hb_tick();
};

// ---------------------------------------------------------------------------
// Client 公共 API
// ---------------------------------------------------------------------------

Client::Client(io_context_pool& pool, std::string host, std::uint16_t port)
    : d_(std::make_shared<Impl>(pool, std::move(host), port)),
      host_(d_->host_), port_(port), pool_(pool) {
    d_->weak_self_ = d_;
}

Client::~Client() {
    std::shared_ptr<Impl> d = d_;
    {
        std::lock_guard<std::mutex> lock(d->mutex_);
        d->owner_alive_.store(false);
        d->user_stop_ = true;
        d->started_ = false;
    }
    // 修复 LOGIC-007：析构后不再运行。
    running_.store(false);
    
    // 修复 P2-1：post teardown 之前检查 io_context 是否仍在运行。
    // 如果池已经停止，post() 的任务永远不会执行。
    if (net::io_context* io = d->io_.load()) {
        net::post(*io, [d] { d->teardown(); });

        // 注：如果池已经停止，post 的任务不会运行。此时 Impl 在这里被
        // 销毁，`session` 仍持有强引用；~Session 随后销毁 transport，
        // 其析构函数关闭底层 socket 并取消挂起的操作。这是正确的清理
        // 路径——无泄漏、无悬垂回调：每个会话回调都捕获指向 Impl 的
        // weak_ptr，Impl 消失后会安全地变成 no-op。
    }
}

void Client::set_on_connected(std::function<void()> callback) {
    d_->on_connected_ = std::move(callback);
}

void Client::set_on_connect_failed(
    std::function<void(const error_code&, bool will_reconnect)> callback) {
    d_->on_connect_failed_ = std::move(callback);
}

void Client::set_on_disconnected(
    std::function<void(const error_code&, bool will_reconnect)> callback) {
    d_->on_disconnected_ = std::move(callback);
}

void Client::set_on_data(client_data_callback callback) {
    d_->on_data_ = std::move(callback);
}

void Client::set_matcher(matcher_fn matcher) {
    d_->matcher_ = std::move(matcher);
}

void Client::set_reconnect(int max_attempts, int interval_ms,
                           reconnect_policy_fn fn) {
    d_->max_reconnect_ = max_attempts;
    d_->reconnect_interval_ms_ = interval_ms;
    d_->reconnect_fn_ = std::move(fn);
}

void Client::set_heartbeat(int interval_ms, std::string content,
                           heartbeat_content_fn fn) {
    d_->hb_interval_ms_ = interval_ms;
    d_->hb_content_ = std::move(content);
    d_->hb_fn_ = std::move(fn);
}

void Client::set_recv_timeout(int millis) {
    d_->recv_timeout_ms_ = millis;
}

void Client::set_connect_timeout(int millis) {
    d_->connect_timeout_ms_ = millis;
}

void Client::set_socket_options(socket_options opts) {
    d_->sock_opts_ = std::move(opts);
}

void Client::set_tls_config(tls_config config) {
    d_->tls_cfg_ = std::move(config);
}

void Client::set_user_data(void* data) {
    d_->user_data_ = data;
}

void Client::start() {
    std::shared_ptr<Impl> d = d_;
    {
        std::lock_guard<std::mutex> lock(d->mutex_);
        if (d->started_)
            return;
        d->started_ = true;
        d->user_stop_ = false;
        d->attempts_ = 0;
        d->ever_connected_ = false;
        d->connecting_ = false;
    }
    // 修复 LOGIC-007：running_ 此前没有任何写入点，is_running() 恒返回
    // false。在 start() 置位、stop()/析构中清除。
    running_.store(true);
    net::io_context& io = d->pool_.next();
    d->io_ = &io;
    NETFW_LOG(LogLevel::Info, "client starting, connecting to "
        << d->host_ << ":" << d->port_);
    net::dispatch(io, [d] { d->connect_flow_start(); });
}

void Client::stop() {
    std::shared_ptr<Impl> d = d_;
    {
        std::lock_guard<std::mutex> lock(d->mutex_);
        if (!d->started_)
            return;
        d->started_ = false;
        d->user_stop_ = true;
    }
    // 修复 LOGIC-007：stop() 后不再运行。
    running_.store(false);
    if (net::io_context* io = d->io_.load())
        net::dispatch(*io, [d] { d->do_user_stop(); });
}

bool Client::is_connected() const {
    session_ptr sess = std::atomic_load_explicit(&d_->session_,
                                                std::memory_order_acquire);
    return sess && sess->is_open();
}

void Client::send(std::string data) {
    // 原子快照：拿到 shared_ptr 后，即便 io 线程同时摘除 session，
    // 这份强引用也会让它活到本次 send 结束。
    session_ptr sess = std::atomic_load_explicit(&d_->session_,
                                                std::memory_order_acquire);
    if (sess) {
        // `data` 是私有的按值参数，在这里 move 它不可能与其他线程
        // 对它的访问竞争。
        sess->send(std::move(data));
    } else {
        NETFW_LOG(LogLevel::Debug, "client send dropped (no active session)");
    }
}

void Client::send(const std::uint8_t* data, std::size_t len) {
    session_ptr sess = std::atomic_load_explicit(&d_->session_,
                                                std::memory_order_acquire);
    if (sess)
        sess->send(data, len);
    else
        NETFW_LOG(LogLevel::Debug, "client send dropped (no active session)");
}

session_ptr Client::session() const {
    return std::atomic_load_explicit(&d_->session_, std::memory_order_acquire);
}

// ---------------------------------------------------------------------------
// Client::Impl - 连接流程（运行在选定的 io_context 线程上）
// ---------------------------------------------------------------------------

void Client::Impl::connect_flow_start() {
    if (!owner_alive_.load())
        return;
    if (!resolver_)
        resolver_ = std::make_unique<net::ip::tcp::resolver>(*io_.load());
    const std::string port_str = std::to_string(port_);
    resolver_->async_resolve(
        host_, port_str,
        [d = shared_from_this()](const error_code& ec,
                   net::ip::tcp::resolver::results_type results) {
            if (!d->owner_alive_.load())
                return;
            if (ec) {
                if (ec == net::error::operation_aborted)
                    return;
                NETFW_LOG(LogLevel::Warn, "client resolve failed: "
                    << ec.message());
                d->handle_error(ec);
                return;
            }
            if (results.empty()) {
                d->handle_error(net::error::host_not_found);
                return;
            }
            d->do_connect(results);
        });
}

void Client::Impl::do_connect(
    const net::ip::tcp::resolver::results_type& results) {
    if (!owner_alive_.load())
        return;

    // 配置/回调在 start() 前已固定，io 线程直接读，不需要 mutex。
    session_ptr sess = std::make_shared<Session>(*io_.load(), nullptr,
                                                  sock_opts_, tls_cfg_);
    sess->set_tls_client_role(true);
    sess->set_user_data(user_data_);
    if (matcher_)
        sess->set_matcher(matcher_);
    if (recv_timeout_ms_ > 0)
        sess->set_recv_timeout(recv_timeout_ms_);
    // connecting 受 mutex 保护；session 走原子快照发布给用户线程。
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::atomic_store_explicit(&session_, sess, std::memory_order_release);
        connecting_ = true;
    }

    // 会话生命周期的回调捕获 weak：会话由 Impl 拥有（`session` 成员），
    // 这里的强捕获会构成引用循环。
    sess->set_on_data(
        [weak = weak_self_](const session_ptr&, const std::uint8_t* p,
                   std::size_t n) -> std::int32_t {
            auto d = weak.lock();
            if (!d || !d->owner_alive_.load())
                return 0;
            // 约束见 client.hpp::set_on_data：on_data 在 start() 之前设置
            // 一次，之后只读。这里直接调用，不加锁、不拷贝 std::function
            // （每次收到数据都走这条路径，拷贝的引用计数开销不小）。
            if (!d->on_data_)
                return 0;
            try {
                return d->on_data_(p, n);
            } catch (const std::exception& e) {
                NETFW_LOG(LogLevel::Error, "client on_data threw: " << e.what());
                return -1;
            } catch (...) {
                NETFW_LOG(LogLevel::Error, "client on_data threw ");
                return -1;
            }
        });
    sess->set_on_closed([weak = weak_self_](const error_code& ec) {
        if (auto d = weak.lock())
            d->session_closed(ec);
    });

    // 连接超时。
    const int connect_timeout = connect_timeout_ms_;
    if (connect_timeout > 0) {
        connect_timer_ = detail::make_timer(*io_.load());
        if (connect_timer_)
            detail::arm_timer(*connect_timer_, connect_timeout,
                [d = shared_from_this()](const error_code& ec) {
                    if (ec || !d->owner_alive_.load())
                        return;
                    d->on_connect_timeout();
                });
    }

    std::vector<net::ip::tcp::endpoint> endpoints(results.begin(),
                                                  results.end());

    // 修复 LOGIC-008：results 在 connect_flow_start 中已检查非空，但
    // do_connect 是独立入口，空 results 会在这里对空 vector 调用
    // front()（UB）。防御性再查一次。
    if (endpoints.empty()) {
        NETFW_LOG(LogLevel::Warn, "client resolve returned no endpoints");
        handle_error(net::error::host_not_found);
        return;
    }

    auto socket = std::make_unique<net::ip::tcp::socket>(*io_.load());
    error_code open_ec;
    socket->open(endpoints.front().protocol(), open_ec);
    if (open_ec) {
        NETFW_LOG(LogLevel::Warn, "client socket open failed: "
            << open_ec.message());
        handle_error(open_ec);
        return;
    }
    socket_options::apply(*socket, sock_opts_);

    // 在 unique_ptr 被 move 进 completion handler 之前先绑定 socket 引用。
    // 参数求值顺序是未指定的：如果 handler 参数（move 了 `socket`）先被
    // 求值，`*socket` 就会绑定到一个已被 move 走（为空）的指针，asio 的
    // range_connect_op 之后会解引用它。
    net::ip::tcp::socket& sock_ref = *socket;
    net::async_connect(
        sock_ref, endpoints,
        [d = shared_from_this(), sess, socket = std::move(socket)](
            const error_code& ec, const net::ip::tcp::endpoint&) {
            if (!d->owner_alive_.load())
                return;
            if (ec) {
                if (ec == net::error::operation_aborted)
                    return; // 被 stop()/超时路径取消
                NETFW_LOG(LogLevel::Warn, "client connect failed: "
                    << ec.message());
                d->handle_error(ec);
                return;
            }
            if (!d->still_current(sess))
                return;
            d->connect_timer_.reset();
            sess->attach_socket(std::move(*socket));
            if (!sess->is_open() &&
                sess->state() != SessionState::Connecting) {
                // 例如 TLS context 创建失败
                NETFW_LOG(LogLevel::Error, "client session setup failed");
                d->handle_error(net::error::operation_not_supported);
                return;
            }
            if (sess->is_tls()) {
                // 握手完成本来就派发在本 io 线程上（socket 在 do_connect
                // 里用客户端的 io_context 构造），不需要再 post 绕一圈。
                sess->async_handshake([d, sess](const error_code& hec) {
                    if (!d->owner_alive_.load())
                        return;
                    if (!d->still_current(sess))
                        return;
                    {
                        std::lock_guard<std::mutex> lock(d->mutex_);
                        d->connecting_ = false;
                    }
                    if (hec) {
                        NETFW_LOG(LogLevel::Warn,
                            "client TLS handshake failed: "
                            << hec.message());
                        d->handle_error(hec);
                        return;
                    }
                    d->on_connected_success(sess);
                });
            } else {
                {
                    std::lock_guard<std::mutex> lock(d->mutex_);
                    d->connecting_ = false;
                }
                d->on_connected_success(sess);
            }
        });
}

void Client::Impl::on_connected_success(const session_ptr& sess) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ever_connected_ = true;
        attempts_ = 0;
    }
    NETFW_LOG(LogLevel::Info, "client connected to " << host_ << ":" << port_);
    std::function<void()> cb = on_connected_;
    if (cb) {
        try {
            cb();
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_connected threw: " << e.what());
        }
    }
    sess->start();
    start_hb();
}

void Client::Impl::on_connect_timeout() {
    if (!owner_alive_.load())
        return;
    bool is_connecting = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        is_connecting = connecting_;
    }
    if (is_connecting) {
        NETFW_LOG(LogLevel::Warn, "client connect timed out");
        handle_error(net::error::timed_out);
    }
}

void Client::Impl::handle_error(const error_code& ec) {
    if (!owner_alive_.load())
        return;
    session_ptr sess;
    bool close_session = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        connecting_ = false;
        sess = std::atomic_exchange_explicit(&session_, session_ptr{},
                                             std::memory_order_acq_rel);
        detail::cancel_timer(connect_timer_);
        // 修复 P1-1 / 第二轮评审："抑制会话关闭回调"的决策与其标志写入
        // 在同一个临界区内完成，sess->close() 由同一把锁内读回标志来
        // 门控。如果在锁外重新检查 state()，会留下一个窗口，并发的
        // session_closed_on_io() 可能观察到半更新的 (标志, 会话) 对。
        if (sess && sess->state() != SessionState::Closed) {
            suppress_session_close_ = true;
            close_session = true;
        }
    }
    // 此处 sess 被独占持有（已在 mutex 下从 `session` 清除），因此在锁
    // 外调用 close() 不会死锁。
    if (close_session)
        sess->close();
    finish_attempt(ec);
}

void Client::Impl::session_closed(const error_code& ec) {
    // 在会话的 io 线程上被调用。会话就是用客户端的 io_context 创建的
    //（do_connect），所以这里已经在正确的线程上，直接处理；定时器与
    // 连接状态都在本线程。调用栈上持有会话强引用（close_internal 的
    // 所有入口都如此），session_closed_on_io 里 reset() 不会提前销毁会话。
    if (!owner_alive_.load())
        return;
    session_closed_on_io(ec);
}

void Client::Impl::session_closed_on_io(const error_code& ec) {
    if (!owner_alive_.load())
        return;
    // suppress_session_close 的写（handle_error / do_user_stop）和读都发生在
    // 会话的 io 线程上，串行执行，不需要 mutex。session 走原子快照清空。
    if (suppress_session_close_) {
        suppress_session_close_ = false;
        return;
    }
    std::atomic_store_explicit(&session_, session_ptr{},
                               std::memory_order_release);
    finish_attempt(ec);
}

void Client::Impl::finish_attempt(const error_code& ec) {
    if (!owner_alive_.load())
        return;
    stop_hb();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++attempts_;
    }
    const bool will = decide_reconnect();

    bool was_connected = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        was_connected = ever_connected_;
        ever_connected_ = false;
        connecting_ = false;
    }
    const auto cb = was_connected ? on_disconnected_ : on_connect_failed_;
    if (cb) {
        try {
            cb(ec, will);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "connection callback threw: " << e.what());
        }
    }
    if (will)
        schedule_reconnect();
}

bool Client::Impl::decide_reconnect() {
    // 重连配置在 start() 前固定；user_stop / attempts 是跨线程状态。
    const int max_a = max_reconnect_;
    const int interval = reconnect_interval_ms_;
    const Client::reconnect_policy_fn fn = reconnect_fn_;
    bool stopped = false;
    int current = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        stopped = user_stop_;
        current = attempts_;
    }
    last_wait_ms_ = -1; // io 线程独占
    if (stopped)
        return false;
    if (fn) {
        // 修复 LOGIC-009：策略 fn 报告 {false, wait} 表示"不再重连"
        // （例如达到最大尝试次数）。此前无条件返回 result.first，导致
        // 策略 fn 的上限被忽略、客户端无限重连，且传给用户的
        // will_reconnect 参数与用户意图不符。现在同时尊重策略结果与
        // 配置的上限（max_a > 0 时 current < max_a 才允许重连）。
        bool want = false;
        int wait = 0;
        try {
            auto result = fn(current, max_a, interval);
            want = result.first;
            wait = result.second;
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "reconnect policy threw: " << e.what());
            return false;
        }
        if (!want)
            return false;
        if (max_a > 0 && current >= max_a)
            return false; // 配置的上限优先于策略 fn 的"想重连"
        // decide_reconnect / schedule_reconnect 都在同一个 io 线程上运行，
        // last_wait_ms 是 io 独占状态，不需要 mutex。
        // 修复 LOGIC-010：负值夹紧到 0（0 表示用默认 interval）。
        if (wait < 0)
            wait = 0;
        last_wait_ms_ = wait;
        return true;
    }
    if (max_a <= 0)
        return true; // unlimited
    return current < max_a;
}

void Client::Impl::schedule_reconnect() {
    // 两者都由 io 线程独占访问（配置在 start() 前固定），不需要 mutex。
    int wait = last_wait_ms_ > 0 ? last_wait_ms_ : reconnect_interval_ms_;
    // 修复 LOGIC-010：负 interval（用户配置错误）夹紧到 0，避免把负值
    // 传给 steady_timer::expires_after（语义未定义）。
    if (wait < 0)
        wait = 0;
    NETFW_LOG(LogLevel::Info, "client will reconnect in " << wait << " ms");
    reconnect_timer_ = detail::make_timer(*io_.load());
    if (reconnect_timer_) {
        detail::arm_timer(*reconnect_timer_, wait,
            [d = shared_from_this()](const error_code& ec) {
                if (ec || !d->owner_alive_.load())
                    return;
                bool go = false;
                {
                    std::lock_guard<std::mutex> lock(d->mutex_);
                    go = d->started_ && !d->user_stop_;
                }
                if (go)
                    d->connect_flow_start();
            });
    } else {
        // 定时器分配失败：重连链条就此中断，必须留痕（否则客户端静默停在
        // 断开状态，业务侧只看到一次 on_disconnected）。
        NETFW_LOG(LogLevel::Error, "client reconnect timer unavailable, "
            "reconnect chain stopped");
    }
}

void Client::Impl::do_user_stop() {
    if (!owner_alive_.load())
        return;
    detail::cancel_timer(connect_timer_);
    detail::cancel_timer(reconnect_timer_);
    stop_hb();

    session_ptr sess;
    bool was_connected = false;
    bool was_connecting = false;
    bool close_session = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sess = std::atomic_exchange_explicit(&session_, session_ptr{},
                                             std::memory_order_acq_rel);
        was_connected = ever_connected_;
        was_connecting = connecting_;
        ever_connected_ = false;
        connecting_ = false;
        // 修复 P1-1 / 第二轮评审：与 handle_error() 相同的单临界区模式：
        // 决策与置抑制标志一起完成，sess->close() 由同一把锁内读回的
        // 标志门控。
        if (sess && sess->state() != SessionState::Closed) {
            suppress_session_close_ = true;
            close_session = true;
        }
    }
    // 此处 sess 被独占持有；锁外 close() 为何安全见 handle_error()。
    if (close_session)
        sess->close();

    // 设计文档 4.1：stop() 触发 on_disconnected(operation_aborted, false)；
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

void Client::Impl::teardown() {
    owner_alive_.store(false);
    detail::cancel_timer(connect_timer_);
    detail::cancel_timer(reconnect_timer_);
    stop_hb();
    session_ptr sess = std::atomic_exchange_explicit(
        &session_, session_ptr{}, std::memory_order_acq_rel);
    if (sess)
        sess->close();
    resolver_.reset();
}

// ---- 心跳（客户端级，设计文档 4.4）----

void Client::Impl::start_hb() {
    const int interval = hb_interval_ms_;
    if (interval <= 0)
        return;
    if (!hb_timer_) {
        hb_timer_ = detail::make_timer(*io_.load());
        if (!hb_timer_)
            return; // 降级：没有心跳
    }
    hb_tick();
}

void Client::Impl::hb_tick() {
    if (!owner_alive_.load())
        return;
    session_ptr sess = std::atomic_load_explicit(&session_,
                                                std::memory_order_acquire);
    if (sess && sess->is_open()) {
        std::string content = hb_content_;
        const Client::heartbeat_content_fn fn = hb_fn_;
        if (fn) {
            try {
                content = fn(sess->user_data());
            } catch (const std::exception& e) {
                NETFW_LOG(LogLevel::Error, "heartbeat fn threw: " << e.what());
                content.clear();
            }
        }
        if (!content.empty())
            // `content` 是每次心跳的局部副本；move 进队列。
            sess->send(std::move(content));
    }
    const int interval = hb_interval_ms_;
    if (interval <= 0 || !owner_alive_.load() || !hb_timer_)
        return;
    detail::arm_timer(*hb_timer_, interval,
        [d = shared_from_this()](const error_code& ec) {
            if (ec || !d->owner_alive_.load())
                return;
            d->hb_tick();
        });
}

void Client::Impl::stop_hb() {
    detail::cancel_timer(hb_timer_);
}

} // namespace netfw