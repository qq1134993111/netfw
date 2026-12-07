// netfw/server.cpp - 服务端实现（设计文档 5）
#include "netfw/server.hpp"

#include "netfw/detail/timer.hpp"
#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"

#include <future>
#include <mutex>

namespace netfw {

struct Server::Impl : std::enable_shared_from_this<Server::Impl> {
    Impl(io_context_pool& pool)
        : pool_(pool) {}

    io_context_pool& pool_;
    // 由 Impl（而非 Server）拥有，以便比所有 post 出去的
    // teardown/会话通知活得更久：~Server 不能在异步关闭仍在使用 manager
    // 时销毁它。会话对 manager 持有弱引用，因此 manager 随 Impl 一起
    // 消亡，永远不会延长会话的生命周期。
    std::shared_ptr<SessionManager> mgr_ = std::make_shared<SessionManager>();

    std::atomic<bool> alive_{true};
    std::atomic<bool> listening_{false};
    std::mutex mutex_;

    std::atomic<net::io_context*> accept_io_{nullptr};
    std::unique_ptr<net::ip::tcp::acceptor> acceptor_; // 仅 accept_io 线程访问

    socket_options sock_opts_;
    tls_config tls_cfg_;

    std::function<void(const session_ptr&)> on_accept_;
    std::function<void(const error_code&, const session_ptr&)> on_tls_handshake_;
    std::function<void(const session_ptr&)> on_connect_;
    std::function<void(const error_code&, const session_ptr&)> on_close_;

    // 修复 P1-3：增加 accept 错误退避，防止持续性错误导致忙循环
    std::atomic<int> consecutive_accept_errors_{0};
    // 修复 MAJOR（第二轮评审）：退避 timer 现在是 Impl 成员，由
    // teardown() 取消，而不是被 async_wait handler 捕获的栈上局部
    // shared_ptr。这保证 timer 不会比 server 活得久，也不会在
    // stop/重新 listen 的循环中累积。
    std::unique_ptr<net::steady_timer> backoff_timer_; // 仅 accept_io 线程访问
    static constexpr int s_kMaxConsecutiveErrors = 100;
    static constexpr int s_kBackoffDelayMs = 100;

    void do_listen(const std::string& host, std::uint16_t port,
                   std::promise<bool>& result);
    void do_accept();
    void setup_session(net::ip::tcp::socket&& socket, net::io_context& target_io);
    void finish_handshake(const session_ptr& sess, const error_code& ec);
    void session_gone(const session_ptr& sess, const error_code& ec);
    void teardown();
};

// ---------------------------------------------------------------------------
// Server 公共 API
// ---------------------------------------------------------------------------

Server::Server(io_context_pool& pool)
    : d_(std::make_shared<Impl>(pool)) {
}

SessionManager& Server::sessions() { return *d_->mgr_; }

void Server::close_session(std::uint64_t id) { d_->mgr_->close_session(id); }

Server::~Server() {
    std::shared_ptr<Impl> d = d_;
    d->alive_.store(false);
    d->listening_.store(false);
    
    // 修复 P2-1：在 accept 的 io_context 上 post teardown。如果池已经
    // 停止，post 的任务不会运行；这是可以接受的：Impl 在这里被销毁，
    // 随之销毁 SessionManager，而每个会话的 on_closed 回调都捕获指向
    // Impl 的 weak_ptr，因此任何迟到的通知都会安全地变成 no-op，
    // 而不是访问已释放的状态。
    if (net::io_context* io = d->accept_io_.load())
        net::post(*io, [d] { d->teardown(); });
}

void Server::set_on_accept(std::function<void(const session_ptr&)> callback) {
    std::lock_guard<std::mutex> lock(d_->mutex_);
    d_->on_accept_ = std::move(callback);
}

void Server::set_on_tls_handshake(
    std::function<void(const error_code&, const session_ptr&)> callback) {
    std::lock_guard<std::mutex> lock(d_->mutex_);
    d_->on_tls_handshake_ = std::move(callback);
}

void Server::set_on_connect(std::function<void(const session_ptr&)> callback) {
    std::lock_guard<std::mutex> lock(d_->mutex_);
    d_->on_connect_ = std::move(callback);
}

void Server::set_on_close(
    std::function<void(const error_code&, const session_ptr&)> callback) {
    std::lock_guard<std::mutex> lock(d_->mutex_);
    d_->on_close_ = std::move(callback);
}

void Server::set_socket_options(socket_options opts) {
    std::lock_guard<std::mutex> lock(d_->mutex_);
    d_->sock_opts_ = std::move(opts);
}

void Server::set_tls_config(tls_config config) {
    std::lock_guard<std::mutex> lock(d_->mutex_);
    d_->tls_cfg_ = std::move(config);
}

bool Server::listen(const std::string& host, std::uint16_t port) {
    std::shared_ptr<Impl> d = d_;
    net::io_context& io = d->pool_.next();
    d->accept_io_ = &io;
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
    if (!d->listening_.compare_exchange_strong(expected, false))
        return; // 未在监听
    if (net::io_context* io = d->accept_io_.load())
        net::post(*io, [d] { d->teardown(); });
}

bool Server::is_listening() const {
    return d_->listening_.load();
}

// ---------------------------------------------------------------------------
// Server::Impl 实现
// ---------------------------------------------------------------------------

void Server::Impl::do_listen(const std::string& host, std::uint16_t port,
                             std::promise<bool>& result) {
    if (!alive_.load()) {
        result.set_value(false);
        return;
    }
    if (listening_.load()) {
        result.set_value(true);
        return;
    }

    error_code ec;
    // 修复 NULL-002：accept_io 在 listen() 中被设置，但 do_listen 也可能
    // 在 post 之后、accept_io 赋值之前被调用（理论上），或池已停止时
    // accept_io 为空。解引用前必须检查。
    net::io_context* accept_io_ptr = accept_io_.load();
    if (!accept_io_ptr) {
        NETFW_LOG(LogLevel::Error, "server do_listen: accept_io is null");
        result.set_value(false);
        return;
    }
    net::ip::tcp::resolver resolver(*accept_io_ptr);
    auto results = resolver.resolve(host, std::to_string(port), ec);
    if (ec || results.empty()) {
        NETFW_LOG(LogLevel::Error, "server resolve/bind-prep failed for "
            << host << ":" << port << ": "
            << (ec ? ec.message() : std::string("no results")));
        result.set_value(false);
        return;
    }

    // 上一轮监听阶段遗留的挂起退避已过时；丢弃它，使其既不会触发到
    // 本阶段，也不会在各轮之间累积。
    if (backoff_timer_) {
        error_code tec;
        backoff_timer_->cancel(tec);
        backoff_timer_.reset();
    }

    acceptor_ = std::make_unique<net::ip::tcp::acceptor>(*accept_io_ptr);
    acceptor_->open(results.begin()->endpoint().protocol(), ec);
    if (!ec)
        acceptor_->set_option(net::socket_base::reuse_address(true), ec);
    if (!ec)
        acceptor_->bind(*results.begin(), ec);
    if (!ec)
        acceptor_->listen(net::socket_base::max_listen_connections, ec);
    if (ec) {
        NETFW_LOG(LogLevel::Error, "server listen failed on " << host << ":"
            << port << ": " << ec.message());
        acceptor_.reset();
        result.set_value(false);
        return;
    }

    listening_.store(true);
    NETFW_LOG(LogLevel::Info, "server listening on " << host << ":" << port);
    result.set_value(true);
    do_accept();
}

void Server::Impl::do_accept() {
    if (!alive_.load() || !listening_.load() || !acceptor_)
        return;

    // 关键：目标 io_context 必须在 accept 之前选定，新 socket 直接用它构造。
    // asio 的 I/O 对象在构造时就把执行上下文固化进自己的 executor，之后
    // 一路 move（attach_socket → Transport）也不会换绑。如果用 accept_io
    // 构造，新连接的所有读写都会注册在 accept_io 的反应堆上、completion
    // 也派发回 accept_io，池的轮询分发就只剩"会话对象挂在别的线程"这一层，
    // 反而为每次 I/O 完成多付出一次跨线程跳转。
    const std::size_t idx = pool_.next_index();
    auto socket = std::make_shared<net::ip::tcp::socket>(pool_.at(idx));

    acceptor_->async_accept(
        *socket, [d = shared_from_this(), socket, idx](const error_code& ec) {
            if (!d->alive_.load())
                return;
            if (!ec) {
                // 修复 P1-3：accept 成功时重置错误计数
                d->consecutive_accept_errors_.store(0);
                if (d->listening_.load()) {
                    // 这一跳无法省掉：accept 的 completion 总是派发在
                    // acceptor 的 executor（accept_io）上，而会话状态机
                    // 必须从它自己的 io 线程起步。好在它是每连接一次，
                    // 不是每 I/O 一次（socket 已经绑在目标上下文上了）。
                    net::post(d->pool_.at(idx), [d, socket, idx] {
                        d->setup_session(std::move(*socket), d->pool_.at(idx));
                    });
                }
            } else {
                if (!d->listening_.load() ||
                    ec == net::error::operation_aborted)
                    return;
                
                // 修复 P1-3：为持续性 accept 错误实现退避。
                // 计数器饱和封顶：长期运行的 server 不能让它无限增长
                // （进而溢出）。
                int errors = d->consecutive_accept_errors_.fetch_add(1) + 1;
                if (errors >= d->s_kMaxConsecutiveErrors) {
                    d->consecutive_accept_errors_.store(
                        d->s_kMaxConsecutiveErrors);
                    NETFW_LOG(LogLevel::Warn, "server accept error (count="
                        << d->s_kMaxConsecutiveErrors << "): " << ec.message()
                        << ", backing off for " << d->s_kBackoffDelayMs << "ms");

                    // 用成员 timer 延迟重试，而不是忙循环。timer 由
                    // Impl 拥有，并被 teardown()/do_listen() 取消，
                    // 因此不可能比 server 活得久。
                    // 定时器创建失败（OOM）不能让 accept 循环停摆——那会让
                    // 服务端静默地再也不接受连接。此时清零计数并立即重试，
                    // 退化为"没有退避"，但 accept 继续跑。
                    if (!d->backoff_timer_)
                        d->backoff_timer_ =
                            detail::make_timer(*d->accept_io_.load());
                    if (d->backoff_timer_) {
                        detail::arm_timer(*d->backoff_timer_,
                            d->s_kBackoffDelayMs,
                            [d](const error_code& tec) {
                                if (tec || !d->alive_.load())
                                    return;
                                // 退避后重置计数；下一轮错误流重新获得
                                // 100 次错误的预算。
                                d->consecutive_accept_errors_.store(0);
                                d->do_accept();
                            });
                    } else {
                        NETFW_LOG(LogLevel::Error, "server backoff timer "
                            "unavailable, retrying accept without backoff");
                        d->consecutive_accept_errors_.store(0);
                        d->do_accept();
                    }
                    return;
                }
                
                NETFW_LOG(LogLevel::Warn, "server accept error: "
                    << ec.message());
                // 瞬时 accept 错误：可能带退避地继续接受连接
            }
            d->do_accept();
        });
}

void Server::Impl::setup_session(net::ip::tcp::socket&& socket,
                                 net::io_context& target_io) {
    if (!alive_.load())
        return;

    socket_options opts;
    tls_config tls;
    std::function<void(const session_ptr&)> cb_accept;
    std::function<void(const session_ptr&)> cb_connect;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        opts = sock_opts_;
        tls = tls_cfg_;
        cb_accept = on_accept_;
        cb_connect = on_connect_;
        // 修复 F5：此处的 cb_hs 赋值后从未使用（on_tls_handshake 在
        // finish_handshake 中单独取用），已删除，省去一次加锁与拷贝。
    }

    auto sess = std::make_shared<Session>(target_io, mgr_, opts, tls);
    std::weak_ptr<Session> weak_sess = sess;
    // Impl 用弱引用捕获：强捕获会形成 Impl <-> mgr <-> session 循环，
    // 只有 teardown() 才能打破它——而如果池在 server 销毁之前已停止，
    // teardown 会被丢弃（永远不会运行）。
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

    // TLS context 创建失败会使会话没有 transport。
    if (!sess->is_open() && sess->state() != SessionState::Connecting) {
        NETFW_LOG(LogLevel::Error, "server session " << sess->id()
            << " setup failed, closing");
        sess->close(); // 通过会话钩子触发 on_close
        return;
    }

    // on_accept：TCP accept 成功（设计文档 5.2 #1）。TLS 模式下握手
    // 尚未开始。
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
            if (!d->alive_.load())
                return;
            d->finish_handshake(sess, ec);
        });
    } else {
        // 纯 TCP：accept 之后立即可用。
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
    if (!alive_.load())
        return;

    std::function<void(const error_code&, const session_ptr&)> cb_hs;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        cb_hs = on_tls_handshake_;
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
        sess->close(); // 触发 on_close
        return;
    }

    NETFW_LOG(LogLevel::Info, "server session " << sess->id()
        << " TLS handshake ok");
    std::function<void(const session_ptr&)> cb_connect;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        cb_connect = on_connect_;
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
    if (!alive_.load())
        return;
    NETFW_LOG(LogLevel::Debug, "server session " << sess->id() << " closed: "
        << (ec ? ec.message() : std::string("ok")));
    std::function<void(const error_code&, const session_ptr&)> cb;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        cb = on_close_;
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
    // 修复 MAJOR（第二轮评审）：先取消任何挂起的 accept 错误退避
    // timer，使其绝不可能在 teardown 之后触发（或在 stop() + listen()
    // 之后触发到后续的监听阶段）。
    if (backoff_timer_) {
        error_code tec;
        backoff_timer_->cancel(tec);
        backoff_timer_.reset();
    }
    if (acceptor_) {
        error_code ec;
        acceptor_->close(ec);
        acceptor_.reset();
    }
    listening_.store(false);
    mgr_->close_all();
}

} // namespace netfw