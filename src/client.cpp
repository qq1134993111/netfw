// netfw/client.cpp - client implementation (design doc 4)
#include "netfw/client.hpp"

#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"

#include <chrono>
#include <mutex>

namespace netfw {

struct Client::Impl : std::enable_shared_from_this<Client::Impl> {
    Impl(io_context_pool& pool, std::string host, std::uint16_t port)
        : pool(pool), host(std::move(host)), port(port) {}

    io_context_pool& pool;
    const std::string host; // fixed at construction
    const std::uint16_t port;
    std::atomic<net::io_context*> io{nullptr}; // set by start(), read cross-thread
    std::unique_ptr<net::ip::tcp::resolver> resolver;
    // Weak self-reference: strong captures inside session callbacks would
    // form an Impl <-> Session cycle (Impl owns `session`, the session would
    // own Impl back through the callback).
    std::weak_ptr<Impl> weak_self; // set right after construction

    std::atomic<bool> owner_alive{true};
    std::mutex mutex;

    // ---- lifecycle state ----
    bool started = false;
    bool user_stop = false;
    session_ptr session;
    bool ever_connected = false;
    bool connecting = false;
    bool suppress_session_close = false;
    int attempts = 0;
    int last_wait_ms = -1;

    // ---- configuration (mutex guarded) ----
    int max_reconnect = 0; // <= 0 means unlimited when no policy fn
    int reconnect_interval_ms = 3000;
    Client::reconnect_policy_fn reconnect_fn;
    int hb_interval_ms = 0;
    std::string hb_content;
    Client::heartbeat_content_fn hb_fn;
    int recv_timeout_ms = 0;
    int connect_timeout_ms = 0;
    socket_options sock_opts;
    tls_config tls_cfg;
    void* user_data = nullptr;
    matcher_fn matcher;

    // ---- callbacks (mutex guarded) ----
    std::function<void()> on_connected;
    std::function<void(const error_code&, bool)> on_connect_failed;
    std::function<void(const error_code&, bool)> on_disconnected;
    client_data_callback on_data;

    // ---- timers (io thread only) ----
    std::unique_ptr<net::steady_timer> connect_timer;
    std::unique_ptr<net::steady_timer> reconnect_timer;
    std::unique_ptr<net::steady_timer> hb_timer;

    // ------------------------------------------------------------------
    bool still_current(const session_ptr& sess) {
        std::lock_guard<std::mutex> lock(mutex);
        return owner_alive.load() && !user_stop && session == sess;
    }

    void connect_flow_start();
    void do_connect(const net::ip::tcp::resolver::results_type& results);
    void on_connected_success(const session_ptr& sess);
    void on_connect_timeout();
    void handle_error(const error_code& ec);
    void session_closed(const error_code& ec);   // session strand thread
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
// Client public API
// ---------------------------------------------------------------------------

Client::Client(io_context_pool& pool, std::string host, std::uint16_t port)
    : d_(std::make_shared<Impl>(pool, std::move(host), port)),
      host_(d_->host), port_(port), pool_(pool) {
    d_->weak_self = d_;
}

Client::~Client() {
    std::shared_ptr<Impl> d = d_;
    {
        std::lock_guard<std::mutex> lock(d->mutex);
        d->owner_alive.store(false);
        d->user_stop = true;
        d->started = false;
    }
    if (net::io_context* io = d->io.load())
        net::post(*io, [d] { d->teardown(); });
}

void Client::set_on_connected(std::function<void()> callback) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->on_connected = std::move(callback);
}

void Client::set_on_connect_failed(
    std::function<void(const error_code&, bool will_reconnect)> callback) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->on_connect_failed = std::move(callback);
}

void Client::set_on_disconnected(
    std::function<void(const error_code&, bool will_reconnect)> callback) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->on_disconnected = std::move(callback);
}

void Client::set_on_data(client_data_callback callback) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->on_data = std::move(callback);
}

void Client::set_matcher(matcher_fn matcher) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->matcher = std::move(matcher);
}

void Client::set_reconnect(int max_attempts, int interval_ms,
                           reconnect_policy_fn fn) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->max_reconnect = max_attempts;
    d_->reconnect_interval_ms = interval_ms;
    d_->reconnect_fn = std::move(fn);
}

void Client::set_heartbeat(int interval_ms, std::string content,
                           heartbeat_content_fn fn) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->hb_interval_ms = interval_ms;
    d_->hb_content = std::move(content);
    d_->hb_fn = std::move(fn);
}

void Client::set_recv_timeout(int millis) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->recv_timeout_ms = millis;
}

void Client::set_connect_timeout(int millis) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->connect_timeout_ms = millis;
}

void Client::set_socket_options(socket_options opts) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->sock_opts = std::move(opts);
}

void Client::set_tls_config(tls_config config) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->tls_cfg = std::move(config);
}

void Client::set_user_data(void* data) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->user_data = data;
}

void Client::start() {
    std::shared_ptr<Impl> d = d_;
    {
        std::lock_guard<std::mutex> lock(d->mutex);
        if (d->started)
            return;
        d->started = true;
        d->user_stop = false;
        d->attempts = 0;
        d->ever_connected = false;
        d->connecting = false;
    }
    net::io_context& io = d->pool.next();
    d->io = &io;
    NETFW_LOG(LogLevel::Info, "client starting, connecting to "
        << d->host << ":" << d->port);
    net::post(io, [d] { d->connect_flow_start(); });
}

void Client::stop() {
    std::shared_ptr<Impl> d = d_;
    {
        std::lock_guard<std::mutex> lock(d->mutex);
        if (!d->started)
            return;
        d->started = false;
        d->user_stop = true;
    }
    if (net::io_context* io = d->io.load())
        net::post(*io, [d] { d->do_user_stop(); });
}

bool Client::is_connected() const {
    session_ptr sess;
    {
        std::lock_guard<std::mutex> lock(d_->mutex);
        sess = d_->session;
    }
    return sess && sess->is_open();
}

void Client::send(const std::string& data) {
    send(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

void Client::send(const std::uint8_t* data, std::size_t len) {
    session_ptr sess;
    {
        std::lock_guard<std::mutex> lock(d_->mutex);
        sess = d_->session;
    }
    if (sess)
        sess->send(data, len);
    else
        NETFW_LOG(LogLevel::Debug, "client send dropped (no active session)");
}

session_ptr Client::session() const {
    std::lock_guard<std::mutex> lock(d_->mutex);
    return d_->session;
}

// ---------------------------------------------------------------------------
// Client::Impl - connection flow (runs on the chosen io_context thread)
// ---------------------------------------------------------------------------

void Client::Impl::connect_flow_start() {
    if (!owner_alive.load())
        return;
    if (!resolver)
        resolver = std::make_unique<net::ip::tcp::resolver>(*io.load());
    const std::string port_str = std::to_string(port);
    resolver->async_resolve(
        host, port_str,
        [d = shared_from_this()](const error_code& ec,
                   net::ip::tcp::resolver::results_type results) {
            if (!d->owner_alive.load())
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
    if (!owner_alive.load())
        return;

    session_ptr sess;
    {
        std::lock_guard<std::mutex> lock(mutex);
        sess = std::make_shared<Session>(*io.load(), nullptr, sock_opts, tls_cfg);
        sess->set_tls_client_role(true);
        sess->set_user_data(user_data);
        session = sess;
        connecting = true;
        if (matcher)
            sess->set_matcher(matcher);
        if (recv_timeout_ms > 0)
            sess->set_recv_timeout(recv_timeout_ms);
    }

    // Session-lifetime callbacks capture weak: the session is owned by Impl
    // (`session` member), so a strong capture here would be a reference cycle.
    sess->set_on_data(
        [weak = weak_self](const session_ptr&, const std::uint8_t* p,
                   std::size_t n) -> std::int32_t {
            auto d = weak.lock();
            if (!d || !d->owner_alive.load())
                return 0;
            client_data_callback cb;
            {
                std::lock_guard<std::mutex> lock(d->mutex);
                cb = d->on_data;
            }
            if (!cb)
                return 0;
            try {
                return cb(p, n);
            } catch (const std::exception& e) {
                NETFW_LOG(LogLevel::Error, "client on_data threw: " << e.what());
                return -1;
            } catch (...) {
                return -1;
            }
        });
    sess->set_on_closed([weak = weak_self](const error_code& ec) {
        if (auto d = weak.lock())
            d->session_closed(ec);
    });

    // Connect timeout.
    int connect_timeout = 0;
    {
        std::lock_guard<std::mutex> lock(mutex);
        connect_timeout = connect_timeout_ms;
    }
    if (connect_timeout > 0) {
        connect_timer = std::make_unique<net::steady_timer>(*io.load());
        connect_timer->expires_after(std::chrono::milliseconds(connect_timeout));
        connect_timer->async_wait([d = shared_from_this()](const error_code& ec) {
            if (ec || !d->owner_alive.load())
                return;
            d->on_connect_timeout();
        });
    }

    std::vector<net::ip::tcp::endpoint> endpoints(results.begin(),
                                                  results.end());

    auto socket = std::make_unique<net::ip::tcp::socket>(*io.load());
    error_code open_ec;
    socket->open(endpoints.front().protocol(), open_ec);
    if (open_ec) {
        NETFW_LOG(LogLevel::Warn, "client socket open failed: "
            << open_ec.message());
        handle_error(open_ec);
        return;
    }
    socket_options::apply(*socket, sock_opts);

    // Bind the socket reference BEFORE the unique_ptr is moved into the
    // completion handler. Argument evaluation order is unspecified: if the
    // handler argument (which moves `socket`) were evaluated first, `*socket`
    // would bind to a moved-from (null) pointer and asio's range_connect_op
    // would later dereference it.
    net::ip::tcp::socket& sock_ref = *socket;
    net::async_connect(
        sock_ref, endpoints,
        [d = shared_from_this(), sess, socket = std::move(socket)](
            const error_code& ec, const net::ip::tcp::endpoint&) {
            if (!d->owner_alive.load())
                return;
            if (ec) {
                if (ec == net::error::operation_aborted)
                    return; // cancelled by stop()/timeout path
                NETFW_LOG(LogLevel::Warn, "client connect failed: "
                    << ec.message());
                d->handle_error(ec);
                return;
            }
            if (!d->still_current(sess))
                return;
            d->connect_timer.reset();
            sess->attach_socket(std::move(*socket));
            if (!sess->is_open() &&
                sess->state() != SessionState::Connecting) {
                // e.g. TLS context creation failed
                NETFW_LOG(LogLevel::Error, "client session setup failed");
                d->handle_error(net::error::operation_not_supported);
                return;
            }
            if (sess->is_tls()) {
                sess->async_handshake([d, sess](const error_code& hec) {
                    if (!d->owner_alive.load())
                        return;
                    net::post(*d->io.load(), [d, sess, hec] {
                        if (!d->still_current(sess))
                            return;
                        {
                            std::lock_guard<std::mutex> lock(d->mutex);
                            d->connecting = false;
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
                });
            } else {
                {
                    std::lock_guard<std::mutex> lock(d->mutex);
                    d->connecting = false;
                }
                d->on_connected_success(sess);
            }
        });
}

void Client::Impl::on_connected_success(const session_ptr& sess) {
    {
        std::lock_guard<std::mutex> lock(mutex);
        ever_connected = true;
        attempts = 0;
    }
    NETFW_LOG(LogLevel::Info, "client connected to " << host << ":" << port);
    std::function<void()> cb;
    {
        std::lock_guard<std::mutex> lock(mutex);
        cb = on_connected;
    }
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
    if (!owner_alive.load())
        return;
    bool is_connecting = false;
    {
        std::lock_guard<std::mutex> lock(mutex);
        is_connecting = connecting;
    }
    if (is_connecting) {
        NETFW_LOG(LogLevel::Warn, "client connect timed out");
        handle_error(net::error::timed_out);
    }
}

void Client::Impl::handle_error(const error_code& ec) {
    if (!owner_alive.load())
        return;
    session_ptr sess;
    {
        std::lock_guard<std::mutex> lock(mutex);
        connecting = false;
        sess = session;
        session.reset();
        if (connect_timer) {
            connect_timer->cancel();
            connect_timer.reset();
        }
    }
    if (sess && sess->state() != SessionState::Closed) {
        suppress_session_close = true;
        sess->close();
    }
    finish_attempt(ec);
}

void Client::Impl::session_closed(const error_code& ec) {
    // Called on the session's strand; hop to the client io_context because
    // timers and connection state live there.
    if (!owner_alive.load())
        return;
    net::post(*io.load(),
              [d = shared_from_this(), ec] { d->session_closed_on_io(ec); });
}

void Client::Impl::session_closed_on_io(const error_code& ec) {
    if (!owner_alive.load())
        return;
    {
        std::lock_guard<std::mutex> lock(mutex);
        if (suppress_session_close) {
            suppress_session_close = false;
            return;
        }
        session.reset();
    }
    finish_attempt(ec);
}

void Client::Impl::finish_attempt(const error_code& ec) {
    if (!owner_alive.load())
        return;
    stop_hb();
    {
        std::lock_guard<std::mutex> lock(mutex);
        ++attempts;
    }
    const bool will = decide_reconnect();

    bool was_connected = false;
    std::function<void(const error_code&, bool)> cb;
    {
        std::lock_guard<std::mutex> lock(mutex);
        was_connected = ever_connected;
        ever_connected = false;
        connecting = false;
        cb = was_connected ? on_disconnected : on_connect_failed;
    }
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
    int max_a = 0;
    int interval = 0;
    Client::reconnect_policy_fn fn;
    bool stopped = false;
    int current = 0;
    {
        std::lock_guard<std::mutex> lock(mutex);
        stopped = user_stop;
        max_a = max_reconnect;
        interval = reconnect_interval_ms;
        fn = reconnect_fn;
        current = attempts;
        last_wait_ms = -1;
    }
    if (stopped)
        return false;
    if (fn) {
        try {
            auto result = fn(current, max_a, interval);
            last_wait_ms = result.second;
            return result.first;
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "reconnect policy threw: " << e.what());
            return false;
        }
    }
    if (max_a <= 0)
        return true; // unlimited
    return current < max_a;
}

void Client::Impl::schedule_reconnect() {
    int wait = 0;
    {
        std::lock_guard<std::mutex> lock(mutex);
        wait = last_wait_ms > 0 ? last_wait_ms : reconnect_interval_ms;
    }
    if (wait < 0)
        wait = reconnect_interval_ms;
    NETFW_LOG(LogLevel::Info, "client will reconnect in " << wait << " ms");
    reconnect_timer = std::make_unique<net::steady_timer>(*io.load());
    reconnect_timer->expires_after(std::chrono::milliseconds(wait));
    reconnect_timer->async_wait([d = shared_from_this()](const error_code& ec) {
        if (ec || !d->owner_alive.load())
            return;
        bool go = false;
        {
            std::lock_guard<std::mutex> lock(d->mutex);
            go = d->started && !d->user_stop;
        }
        if (go)
            d->connect_flow_start();
    });
}

void Client::Impl::do_user_stop() {
    if (!owner_alive.load())
        return;
    if (connect_timer) {
        connect_timer->cancel();
        connect_timer.reset();
    }
    if (reconnect_timer) {
        reconnect_timer->cancel();
        reconnect_timer.reset();
    }
    stop_hb();

    session_ptr sess;
    bool was_connected = false;
    bool was_connecting = false;
    {
        std::lock_guard<std::mutex> lock(mutex);
        sess = session;
        session.reset();
        was_connected = ever_connected;
        was_connecting = connecting;
        ever_connected = false;
        connecting = false;
    }
    if (sess && sess->state() != SessionState::Closed) {
        suppress_session_close = true;
        sess->close();
    }

    // design doc 4.1: stop() triggers on_disconnected(operation_aborted,
    // false); a stop while still connecting surfaces as connect failure.
    std::function<void(const error_code&, bool)> cb;
    if (was_connected) {
        std::lock_guard<std::mutex> lock(mutex);
        cb = on_disconnected;
    } else if (was_connecting) {
        std::lock_guard<std::mutex> lock(mutex);
        cb = on_connect_failed;
    }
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
    owner_alive.store(false);
    if (connect_timer) {
        connect_timer->cancel();
        connect_timer.reset();
    }
    if (reconnect_timer) {
        reconnect_timer->cancel();
        reconnect_timer.reset();
    }
    stop_hb();
    session_ptr sess;
    {
        std::lock_guard<std::mutex> lock(mutex);
        sess = session;
        session.reset();
    }
    if (sess)
        sess->close();
    resolver.reset();
}

// ---- heartbeat (client level, design doc 4.4) ----

void Client::Impl::start_hb() {
    int interval = 0;
    {
        std::lock_guard<std::mutex> lock(mutex);
        interval = hb_interval_ms;
    }
    if (interval <= 0)
        return;
    if (!hb_timer)
        hb_timer = std::make_unique<net::steady_timer>(*io.load());
    hb_tick();
}

void Client::Impl::hb_tick() {
    if (!owner_alive.load())
        return;
    session_ptr sess;
    {
        std::lock_guard<std::mutex> lock(mutex);
        sess = session;
    }
    if (sess && sess->is_open()) {
        std::string content;
        Client::heartbeat_content_fn fn;
        {
            std::lock_guard<std::mutex> lock(mutex);
            fn = hb_fn;
            content = hb_content;
        }
        if (fn) {
            try {
                content = fn(sess->user_data());
            } catch (const std::exception& e) {
                NETFW_LOG(LogLevel::Error, "heartbeat fn threw: " << e.what());
                content.clear();
            }
        }
        if (!content.empty())
            sess->send(content);
    }
    int interval = 0;
    {
        std::lock_guard<std::mutex> lock(mutex);
        interval = hb_interval_ms;
    }
    if (interval <= 0 || !owner_alive.load() || !hb_timer)
        return;
    hb_timer->expires_after(std::chrono::milliseconds(interval));
    hb_timer->async_wait([d = shared_from_this()](const error_code& ec) {
        if (ec || !d->owner_alive.load())
            return;
        d->hb_tick();
    });
}

void Client::Impl::stop_hb() {
    if (hb_timer) {
        hb_timer->cancel();
        hb_timer.reset();
    }
}

} // namespace netfw