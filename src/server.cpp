// netfw/server.cpp - server implementation (design doc 5)
#include "netfw/server.hpp"

#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"

#include <future>
#include <mutex>

namespace netfw {

struct Server::Impl : std::enable_shared_from_this<Server::Impl> {
    Impl(io_context_pool& pool)
        : pool(pool) {}

    io_context_pool& pool;
    // Owned by Impl (not by Server) so that it outlives every posted
    // teardown/session notification: ~Server must not destroy the manager
    // while an async close is still using it. Sessions hold it weakly, so
    // the manager dies with Impl and never extends a session's lifetime.
    std::shared_ptr<SessionManager> mgr = std::make_shared<SessionManager>();

    std::atomic<bool> alive{true};
    std::atomic<bool> listening{false};
    std::mutex mutex;

    std::atomic<net::io_context*> accept_io{nullptr};
    std::unique_ptr<net::ip::tcp::acceptor> acceptor; // accept_io thread only

    socket_options sock_opts;
    tls_config tls_cfg;

    std::function<void(const session_ptr&)> on_accept;
    std::function<void(const error_code&, const session_ptr&)> on_tls_handshake;
    std::function<void(const session_ptr&)> on_connect;
    std::function<void(const error_code&, const session_ptr&)> on_close;

    void do_listen(const std::string& host, std::uint16_t port,
                   std::promise<bool>& result);
    void do_accept();
    void setup_session(net::ip::tcp::socket&& socket, net::io_context& target_io);
    void finish_handshake(const session_ptr& sess, const error_code& ec);
    void session_gone(const session_ptr& sess, const error_code& ec);
    void teardown();
};

// ---------------------------------------------------------------------------
// Server public API
// ---------------------------------------------------------------------------

Server::Server(io_context_pool& pool)
    : d_(std::make_shared<Impl>(pool)) {
}

SessionManager& Server::sessions() { return *d_->mgr; }

void Server::close_session(std::uint64_t id) { d_->mgr->close_session(id); }

Server::~Server() {
    std::shared_ptr<Impl> d = d_;
    d->alive.store(false);
    d->listening.store(false);
    if (net::io_context* io = d->accept_io.load())
        net::post(*io, [d] { d->teardown(); });
}

void Server::set_on_accept(std::function<void(const session_ptr&)> callback) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->on_accept = std::move(callback);
}

void Server::set_on_tls_handshake(
    std::function<void(const error_code&, const session_ptr&)> callback) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->on_tls_handshake = std::move(callback);
}

void Server::set_on_connect(std::function<void(const session_ptr&)> callback) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->on_connect = std::move(callback);
}

void Server::set_on_close(
    std::function<void(const error_code&, const session_ptr&)> callback) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->on_close = std::move(callback);
}

void Server::set_socket_options(socket_options opts) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->sock_opts = std::move(opts);
}

void Server::set_tls_config(tls_config config) {
    std::lock_guard<std::mutex> lock(d_->mutex);
    d_->tls_cfg = std::move(config);
}

bool Server::listen(const std::string& host, std::uint16_t port) {
    std::shared_ptr<Impl> d = d_;
    net::io_context& io = d->pool.next();
    d->accept_io = &io;
    std::promise<bool> promise;
    auto future = promise.get_future();
    net::post(io, [d, host, port, &promise] {
        d->do_listen(host, port, promise);
    });
    return future.get();
}

void Server::stop() {
    std::shared_ptr<Impl> d = d_;
    bool expected = true;
    if (!d->listening.compare_exchange_strong(expected, false))
        return; // not listening
    if (net::io_context* io = d->accept_io.load())
        net::post(*io, [d] { d->teardown(); });
}

bool Server::is_listening() const {
    return d_->listening.load();
}

// ---------------------------------------------------------------------------
// Server::Impl
// ---------------------------------------------------------------------------

void Server::Impl::do_listen(const std::string& host, std::uint16_t port,
                             std::promise<bool>& result) {
    if (!alive.load()) {
        result.set_value(false);
        return;
    }
    if (listening.load()) {
        result.set_value(true);
        return;
    }

    error_code ec;
    net::ip::tcp::resolver resolver(*accept_io.load());
    auto results = resolver.resolve(host, std::to_string(port), ec);
    if (ec || results.empty()) {
        NETFW_LOG(LogLevel::Error, "server resolve/bind-prep failed for "
            << host << ":" << port << ": "
            << (ec ? ec.message() : std::string("no results")));
        result.set_value(false);
        return;
    }

    acceptor = std::make_unique<net::ip::tcp::acceptor>(*accept_io.load());
    acceptor->open(results.begin()->endpoint().protocol(), ec);
    if (!ec)
        acceptor->set_option(net::socket_base::reuse_address(true), ec);
    if (!ec)
        acceptor->bind(*results.begin(), ec);
    if (!ec)
        acceptor->listen(net::socket_base::max_listen_connections, ec);
    if (ec) {
        NETFW_LOG(LogLevel::Error, "server listen failed on " << host << ":"
            << port << ": " << ec.message());
        acceptor.reset();
        result.set_value(false);
        return;
    }

    listening.store(true);
    NETFW_LOG(LogLevel::Info, "server listening on " << host << ":" << port);
    result.set_value(true);
    do_accept();
}

void Server::Impl::do_accept() {
    if (!alive.load() || !listening.load() || !acceptor)
        return;

    auto socket = std::make_shared<net::ip::tcp::socket>(*accept_io.load());
    acceptor->async_accept(
        *socket, [d = shared_from_this(), socket](const error_code& ec) {
            if (!d->alive.load())
                return;
            if (!ec) {
                if (d->listening.load()) {
                    // Dispatch the new connection to a pool io_context
                    // (round robin, design doc 5.1).
                    const std::size_t idx = d->pool.next_index();
                    net::post(d->pool.at(idx), [d, socket, idx] {
                        d->setup_session(std::move(*socket), d->pool.at(idx));
                    });
                }
            } else {
                if (!d->listening.load() ||
                    ec == net::error::operation_aborted)
                    return;
                NETFW_LOG(LogLevel::Warn, "server accept error: "
                    << ec.message());
                // Transient accept errors: keep accepting.
            }
            d->do_accept();
        });
}

void Server::Impl::setup_session(net::ip::tcp::socket&& socket,
                                 net::io_context& target_io) {
    if (!alive.load())
        return;

    socket_options opts;
    tls_config tls;
    std::function<void(const session_ptr&)> cb_accept;
    std::function<void(const session_ptr&)> cb_connect;
    std::function<void(const error_code&, const session_ptr&)> cb_hs;
    {
        std::lock_guard<std::mutex> lock(mutex);
        opts = sock_opts;
        tls = tls_cfg;
        cb_accept = on_accept;
        cb_connect = on_connect;
        cb_hs = on_tls_handshake;
    }

    auto sess = std::make_shared<Session>(target_io, mgr, opts, tls);
    std::weak_ptr<Session> weak_sess = sess;
    // Weak Impl capture: a strong one would form an Impl <-> mgr <-> session
    // cycle that only teardown() could break -- and teardown is dropped
    // (never run) when the pool is stopped before the server is destroyed.
    sess->set_on_closed(
        [weak = std::weak_ptr<Impl>(shared_from_this()), weak_sess](
            const error_code& ec) {
            auto d = weak.lock();
            if (!d)
                return;
            if (auto s = weak_sess.lock())
                d->session_gone(s, ec);
        });

    sess->attach_socket(std::move(socket));

    // TLS context creation failure leaves the session without transport.
    if (!sess->is_open() && sess->state() != SessionState::Connecting) {
        NETFW_LOG(LogLevel::Error, "server session " << sess->id()
            << " setup failed, closing");
        sess->close(); // fires on_close through the session hook
        return;
    }

    // on_accept: TCP accept succeeded (design doc 5.2 #1). For TLS the
    // handshake has not started yet.
    if (cb_accept) {
        try {
            cb_accept(sess);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_accept threw: " << e.what());
        }
    }

#ifdef NETFW_HAS_TLS
    const bool tls_mode = tls.enabled;
#else
    const bool tls_mode = false;
#endif

    if (tls_mode && sess->is_tls()) {
        sess->async_handshake([d = shared_from_this(), sess](const error_code& ec) {
            if (!d->alive.load())
                return;
            d->finish_handshake(sess, ec);
        });
    } else {
        // Plain TCP: business-ready right after accept.
        if (cb_connect) {
            try {
                cb_connect(sess);
            } catch (const std::exception& e) {
                NETFW_LOG(LogLevel::Error, "on_connect threw: " << e.what());
            }
        }
        sess->start();
    }
}

void Server::Impl::finish_handshake(const session_ptr& sess,
                                    const error_code& ec) {
    if (!alive.load())
        return;

    std::function<void(const error_code&, const session_ptr&)> cb_hs;
    {
        std::lock_guard<std::mutex> lock(mutex);
        cb_hs = on_tls_handshake;
    }
    if (cb_hs) {
        try {
            cb_hs(ec, sess);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_tls_handshake threw: " << e.what());
        }
    }

    if (ec) {
        NETFW_LOG(LogLevel::Warn, "server TLS handshake failed for session "
            << sess->id() << ": " << ec.message());
        sess->close(); // fires on_close
        return;
    }

    NETFW_LOG(LogLevel::Info, "server session " << sess->id()
        << " TLS handshake ok");
    std::function<void(const session_ptr&)> cb_connect;
    {
        std::lock_guard<std::mutex> lock(mutex);
        cb_connect = on_connect;
    }
    if (cb_connect) {
        try {
            cb_connect(sess);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_connect threw: " << e.what());
        }
    }
    sess->start();
}

void Server::Impl::session_gone(const session_ptr& sess, const error_code& ec) {
    if (!alive.load())
        return;
    NETFW_LOG(LogLevel::Debug, "server session " << sess->id() << " closed: "
        << (ec ? ec.message() : std::string("ok")));
    std::function<void(const error_code&, const session_ptr&)> cb;
    {
        std::lock_guard<std::mutex> lock(mutex);
        cb = on_close;
    }
    if (cb) {
        try {
            cb(ec, sess);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_close threw: " << e.what());
        }
    }
}

void Server::Impl::teardown() {
    if (acceptor) {
        error_code ec;
        acceptor->close(ec);
        acceptor.reset();
    }
    listening.store(false);
    mgr->close_all();
}

} // namespace netfw