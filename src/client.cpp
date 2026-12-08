// netfw/client.cpp - 客户端实现（设计文档 4）
#include "netfw/client.hpp"

#include "netfw/detail/timer.hpp"
#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"

#include <utility>
#include <vector>

namespace netfw {

// ---------------------------------------------------------------------------
// Client 公共 API
// ---------------------------------------------------------------------------

Client::Client(io_context_pool& pool) : pool_(pool) {}

std::shared_ptr<Client> Client::create(io_context_pool& pool) {
    // 构造函数私有，std::make_shared 无法访问；同 Server::create()。
    return std::shared_ptr<Client>(new Client(pool));
}

Client::~Client() {
    running_.store(false);
    net::io_context* io = io_.load();
    if (!io)
        return; // 从未 start()：没有需要归位到 io 线程的资源

    // 与 Server 相同：析构可能发生在任意线程，不在这里直接销毁 asio 对象，
    // 而是把它们 move 进任务、post 回客户端自己的 io_context。任务不捕获
    // this，迟到的 handler 拿到的 weak_ptr 都已失效。
    auto resolver = std::move(resolver_);
    auto connect_timer = std::move(connect_timer_);
    auto reconnect_timer = std::move(reconnect_timer_);
    auto hb_timer = std::move(hb_timer_);
    auto sess = std::atomic_exchange_explicit(&session_, session_ptr{},
                                              std::memory_order_acq_rel);
    net::post(*io, [resolver = std::move(resolver),
                    connect_timer = std::move(connect_timer),
                    reconnect_timer = std::move(reconnect_timer),
                    hb_timer = std::move(hb_timer),
                    sess]() mutable {
        detail::cancel_timer(connect_timer);
        detail::cancel_timer(reconnect_timer);
        detail::cancel_timer(hb_timer);
        if (sess)
            sess->close();
        resolver.reset();
    });
}

void Client::set_on_connected(std::function<void()> callback) {
    on_connected_ = std::move(callback);
}

void Client::set_on_connect_failed(
    std::function<void(const error_code&, bool will_reconnect)> callback) {
    on_connect_failed_ = std::move(callback);
}

void Client::set_on_disconnected(
    std::function<void(const error_code&, bool will_reconnect)> callback) {
    on_disconnected_ = std::move(callback);
}

void Client::set_on_data(client_data_callback callback) {
    on_data_ = std::move(callback);
}

void Client::set_matcher(matcher_fn matcher) {
    matcher_ = std::move(matcher);
}

void Client::clear_callbacks() {
    // 纯赋值、不加锁：约束同 setter——只能在停止后、没有回调执行时调用。
    on_connected_ = {};
    on_connect_failed_ = {};
    on_disconnected_ = {};
    on_data_ = {};
    matcher_ = {};
    reconnect_fn_ = {};
    hb_fn_ = {};
}

void Client::set_endpoint(std::string host, std::uint16_t port) {
    host_ = std::move(host);
    port_ = port;
}

void Client::set_reconnect(int max_attempts, int interval_ms,
                           reconnect_policy_fn fn) {
    max_reconnect_ = max_attempts;
    reconnect_interval_ms_ = interval_ms;
    reconnect_fn_ = std::move(fn);
}

void Client::set_heartbeat(int interval_ms, std::string content,
                           heartbeat_content_fn fn) {
    hb_interval_ms_ = interval_ms;
    hb_content_ = std::move(content);
    hb_fn_ = std::move(fn);
}

void Client::set_recv_timeout(int millis) {
    recv_timeout_ms_ = millis;
}

void Client::set_connect_timeout(int millis) {
    connect_timeout_ms_ = millis;
}

void Client::set_shrink_policy(std::size_t threshold, int below_count) {
    shrink_threshold_ = threshold;
    shrink_below_count_ = below_count;
}

void Client::set_socket_options(socket_options opts) {
    sock_opts_ = std::move(opts);
}

void Client::set_tls_config(tls_config config) {
    tls_cfg_ = std::move(config);
}

void Client::set_user_data(void* data) {
    user_data_ = data;
}

void Client::start() {
    // create() 保证对象一定由 shared_ptr 持有。
    // 连接目标必须已经通过 set_endpoint() 设置；与其它配置一样，
    // 这两个字段由 io 线程无锁读取，因此只能在 start() 之前写。
    if (host_.empty() || port_ == 0) {
        NETFW_LOG(LogLevel::Error,
            "client start: endpoint not set (call set_endpoint() first)");
        return;
    }
    // exchange 保证并发 start() 只有一个生效；原先由 mutex 保证的
    // "检查 + 复位"原子性现在由一次原子交换完成。
    if (started_.exchange(true))
        return;
    user_stop_ = false;
    attempts_ = 0;
    ever_connected_ = false;
    connecting_ = false;
    // 修复 LOGIC-007：running_ 在 start() 置位、stop()/析构中清除。
    running_.store(true);
    net::io_context& io = pool_.next();
    io_.store(&io);
    NETFW_LOG(LogLevel::Info, "client starting, connecting to "
        << host_ << ":" << port_);
    auto weak = weak_from_this();
    net::dispatch(io, [weak] {
        if (auto self = weak.lock())
            self->connect_flow_start();
    });
}

void Client::stop() {
    // exchange 保证并发 stop() 只有一个生效。
    if (!started_.exchange(false))
        return;
    user_stop_ = true;
    // 修复 LOGIC-007：stop() 后不再运行。
    running_.store(false);
    if (net::io_context* io = io_.load()) {
        auto weak = weak_from_this();
        net::dispatch(*io, [weak] {
            if (auto self = weak.lock())
                self->do_user_stop();
        });
    }
}

bool Client::is_connected() const {
    session_ptr sess = std::atomic_load_explicit(&session_,
                                                std::memory_order_acquire);
    return sess && sess->is_open();
}

void Client::send(std::string data) {
    // 原子快照：拿到 shared_ptr 后，即便 io 线程同时摘除 session，
    // 这份强引用也会让它活到本次 send 结束。
    session_ptr sess = std::atomic_load_explicit(&session_,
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
    session_ptr sess = std::atomic_load_explicit(&session_,
                                                std::memory_order_acquire);
    if (sess)
        sess->send(data, len);
    else
        NETFW_LOG(LogLevel::Debug, "client send dropped (no active session)");
}

session_ptr Client::session() const {
    return std::atomic_load_explicit(&session_, std::memory_order_acquire);
}

// ---------------------------------------------------------------------------
// 连接流程（运行在选定的 io_context 线程上）
// ---------------------------------------------------------------------------

void Client::connect_flow_start() {
    if (!resolver_)
        resolver_ = std::make_unique<net::ip::tcp::resolver>(*io_.load());
    const std::string port_str = std::to_string(port_);
    auto weak = weak_from_this();
    resolver_->async_resolve(
        host_, port_str,
        [weak](const error_code& ec,
               net::ip::tcp::resolver::results_type results) {
            auto self = weak.lock();
            if (!self)
                return;
            if (ec) {
                if (ec == net::error::operation_aborted)
                    return;
                NETFW_LOG(LogLevel::Warn, "client resolve failed: "
                    << ec.message());
                self->handle_error(ec);
                return;
            }
            if (results.empty()) {
                self->handle_error(net::error::host_not_found);
                return;
            }
            self->do_connect(results);
        });
}

void Client::do_connect(
    const net::ip::tcp::resolver::results_type& results) {
    // 配置/回调在 start() 前已固定，io 线程直接读，不需要 mutex。
    session_ptr sess = std::make_shared<Session>(*io_.load(), nullptr,
                                                  sock_opts_, tls_cfg_);
    sess->set_tls_client_role(true);
    sess->set_user_data(user_data_);
    if (matcher_)
        sess->set_matcher(matcher_);
    if (recv_timeout_ms_ > 0)
        sess->set_recv_timeout(recv_timeout_ms_);
    // streambuf 收缩策略：默认 0/0 = 关闭；这里无条件下发（0 也代表关闭）。
    sess->set_shrink_policy(shrink_threshold_, shrink_below_count_);
    // connecting 是 atomic；session 走原子快照发布给用户线程。
    std::atomic_store_explicit(&session_, sess, std::memory_order_release);
    connecting_ = true;

    // 会话生命周期的回调只持弱引用：会话由 Client 的 `session_` 强持有，
    // 这里强捕获会构成引用循环。
    sess->set_on_data(
        [weak = weak_from_this()](const session_ptr&, const std::uint8_t* p,
                   std::size_t n) -> std::int32_t {
            auto self = weak.lock();
            if (!self)
                return 0;
            // 约束见 client.hpp::set_on_data：on_data 在 start() 之前设置
            // 一次，之后只读。这里直接调用，不加锁、不拷贝 std::function
            // （每次收到数据都走这条路径，拷贝的引用计数开销不小）。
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
        });
    sess->set_on_closed([weak = weak_from_this()](const error_code& ec) {
        if (auto self = weak.lock())
            self->session_closed_on_io(ec);
    });

    // 连接超时。
    const int connect_timeout = connect_timeout_ms_;
    if (connect_timeout > 0) {
        connect_timer_ = detail::make_timer(*io_.load());
        if (connect_timer_) {
            auto weak = weak_from_this();
            detail::arm_timer(*connect_timer_, connect_timeout,
                [weak](const error_code& ec) {
                    if (ec)
                        return;
                    auto self = weak.lock();
                    if (!self)
                        return;
                    self->on_connect_timeout();
                });
        }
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
    auto weak = weak_from_this();
    net::async_connect(
        sock_ref, endpoints,
        [weak, sess, socket = std::move(socket)](
            const error_code& ec, const net::ip::tcp::endpoint&) {
            auto self = weak.lock();
            if (!self)
                return;
            if (ec) {
                if (ec == net::error::operation_aborted)
                    return; // 被 stop()/超时路径取消
                NETFW_LOG(LogLevel::Warn, "client connect failed: "
                    << ec.message());
                self->handle_error(ec);
                return;
            }
            if (!self->still_current(sess))
                return;
            self->connect_timer_.reset();
            sess->attach_socket(std::move(*socket));
            if (!sess->is_open() &&
                sess->state() != SessionState::Connecting) {
                // 例如 TLS context 创建失败
                NETFW_LOG(LogLevel::Error, "client session setup failed");
                self->handle_error(net::error::operation_not_supported);
                return;
            }
            if (sess->is_tls()) {
                // 握手完成本来就派发在本 io 线程上（socket 在 do_connect
                // 里用客户端的 io_context 构造），不需要再 post 绕一圈。
                sess->async_handshake([weak, sess](const error_code& hec) {
                    auto s = weak.lock();
                    if (!s)
                        return;
                    if (!s->still_current(sess))
                        return;
                    s->connecting_ = false;
                    if (hec) {
                        NETFW_LOG(LogLevel::Warn,
                            "client TLS handshake failed: "
                            << hec.message());
                        s->handle_error(hec);
                        return;
                    }
                    s->on_connected_success(sess);
                });
            } else {
                self->connecting_ = false;
                self->on_connected_success(sess);
            }
        });
}

bool Client::still_current(const session_ptr& sess) {
    session_ptr cur =
        std::atomic_load_explicit(&session_, std::memory_order_acquire);
    if (cur != sess)
        return false;
    return !user_stop_.load();
}

void Client::on_connected_success(const session_ptr& sess) {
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
    sess->start();
    start_hb();
}

void Client::on_connect_timeout() {
    if (connecting_.load()) {
        NETFW_LOG(LogLevel::Warn, "client connect timed out");
        handle_error(net::error::timed_out);
    }
}

void Client::handle_error(const error_code& ec) {
    connecting_ = false;
    session_ptr sess = std::atomic_exchange_explicit(&session_, session_ptr{},
                                                     std::memory_order_acq_rel);
    detail::cancel_timer(connect_timer_);
    // "抑制会话关闭回调"的决策与标志写入在本 io 线程内连续完成，
    // sess->close() 由紧接着读回的标志门控。handle_error / do_user_stop /
    // session_closed_on_io 都在同一个 io 线程串行执行，用户线程不碰
    // suppress_session_close_，所以不需要用一个临界区包住这一步。
    bool close_session = false;
    if (sess && sess->state() != SessionState::Closed) {
        suppress_session_close_ = true;
        close_session = true;
    }
    // sess 已被独占摘除，close() 在 io 线程内同步调用。
    if (close_session)
        sess->close();
    finish_attempt(ec);
}

void Client::session_closed_on_io(const error_code& ec) {
    // 在会话的 io 线程上被调用。会话就是用客户端的 io_context 创建的
    //（do_connect），所以这里已经在正确的线程上，直接处理；定时器与
    // 连接状态都在本线程。调用栈上持有会话强引用（close_internal 的
    // 所有入口都如此），这里清空 session_ 不会提前销毁会话。
    // suppress_session_close 的写（handle_error / do_user_stop）和读都发生在
    // 会话的 io 线程上，串行执行。session 走原子快照清空。
    if (suppress_session_close_) {
        suppress_session_close_ = false;
        return;
    }
    std::atomic_store_explicit(&session_, session_ptr{},
                               std::memory_order_release);
    finish_attempt(ec);
}

void Client::finish_attempt(const error_code& ec) {
    stop_hb();
    ++attempts_;
    const bool will = decide_reconnect();

    const bool was_connected = ever_connected_.exchange(false);
    connecting_ = false;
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

bool Client::decide_reconnect() {
    // 重连配置在 start() 前固定；user_stop / attempts 是 atomic 快照。
    const int max_a = max_reconnect_;
    const int interval = reconnect_interval_ms_;
    const reconnect_policy_fn fn = reconnect_fn_;
    const bool stopped = user_stop_.load();
    const int current = attempts_.load();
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

void Client::schedule_reconnect() {
    // 两者都由 io 线程独占访问（配置在 start() 前固定），不需要 mutex。
    int wait = last_wait_ms_ > 0 ? last_wait_ms_ : reconnect_interval_ms_;
    // 修复 LOGIC-010：负 interval（用户配置错误）夹紧到 0，避免把负值
    // 传给 steady_timer::expires_after（语义未定义）。
    if (wait < 0)
        wait = 0;
    NETFW_LOG(LogLevel::Info, "client will reconnect in " << wait << " ms");
    reconnect_timer_ = detail::make_timer(*io_.load());
    if (reconnect_timer_) {
        auto weak = weak_from_this();
        detail::arm_timer(*reconnect_timer_, wait,
            [weak](const error_code& ec) {
                if (ec)
                    return;
                auto self = weak.lock();
                if (!self)
                    return;
                const bool go = self->started_.load() && !self->user_stop_.load();
                if (go)
                    self->connect_flow_start();
            });
    } else {
        // 定时器分配失败：重连链条就此中断，必须留痕（否则客户端静默停在
        // 断开状态，业务侧只看到一次 on_disconnected）。
        NETFW_LOG(LogLevel::Error, "client reconnect timer unavailable, "
            "reconnect chain stopped");
    }
}

void Client::do_user_stop() {
    detail::cancel_timer(connect_timer_);
    detail::cancel_timer(reconnect_timer_);
    stop_hb();

    session_ptr sess = std::atomic_exchange_explicit(&session_, session_ptr{},
                                                     std::memory_order_acq_rel);
    const bool was_connected = ever_connected_.exchange(false);
    const bool was_connecting = connecting_.exchange(false);
    // 与 handle_error() 相同的 io 线程独占论证：决策与置抑制标志连续完成，
    // 用户线程不碰 suppress_session_close_，close() 安全。
    bool close_session = false;
    if (sess && sess->state() != SessionState::Closed) {
        suppress_session_close_ = true;
        close_session = true;
    }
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

// ---- 心跳（客户端级，设计文档 4.4）----

void Client::start_hb() {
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

void Client::hb_tick() {
    session_ptr sess = std::atomic_load_explicit(&session_,
                                                std::memory_order_acquire);
    if (sess && sess->is_open()) {
        std::string content = hb_content_;
        const heartbeat_content_fn fn = hb_fn_;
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
    if (interval <= 0 || !hb_timer_)
        return;
    auto weak = weak_from_this();
    detail::arm_timer(*hb_timer_, interval,
        [weak](const error_code& ec) {
            if (ec)
                return;
            if (auto self = weak.lock())
                self->hb_tick();
        });
}

void Client::stop_hb() {
    detail::cancel_timer(hb_timer_);
}

} // namespace netfw
