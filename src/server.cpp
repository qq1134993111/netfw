// netfw/server.cpp - 服务端实现（设计文档 5）
#include "netfw/server.hpp"

#include "netfw/detail/timer.hpp"
#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"

#include <future>
#include <utility>

namespace netfw {

// ---------------------------------------------------------------------------
// Server 公共 API
// ---------------------------------------------------------------------------

Server::Server(io_context_pool& pool)
    : pool_(pool), mgr_(std::make_shared<SessionManager>()) {}

std::shared_ptr<Server> Server::create(io_context_pool& pool) {
    // 构造函数私有，std::make_shared 无法访问；这里用 new 完成构造。
    // Server 的创建频率很低（每个服务端一次），多一次分配换来编译期的
    // "只能由 shared_ptr 持有"保证是值得的。
    return std::shared_ptr<Server>(new Server(pool));
}

Server::~Server() {
    listening_.store(false);

    net::io_context* io = accept_io_.load();
    if (!io)
        return; // 从未 listen()：没有需要归位到 accept 线程的资源

    // 析构可能发生在任意线程，而 acceptor 的析构会取消挂起的 async_accept，
    // 必须与 accept_io 线程上的 completion 派发串行。这里把资源 move 进
    // 任务，并且不捕获 this：最后一个 shared_ptr 释放后对象已不可再用，
    // 任何迟到的 handler 拿到的 weak_ptr 都已失效，不会碰这些资源。
    auto acceptor = std::move(acceptor_);
    auto backoff = std::move(backoff_timer_);
    auto mgr = std::move(mgr_);
    net::post(*io, [acceptor = std::move(acceptor),
                    backoff = std::move(backoff),
                    mgr = std::move(mgr)]() mutable {
        if (backoff) {
            error_code ec;
            backoff->cancel(ec);
            backoff.reset();
        }
        if (acceptor) {
            error_code ec;
            acceptor->close(ec);
            acceptor.reset();
        }
        if (mgr)
            mgr->close_all();
    });
}

SessionManager& Server::sessions() { return *mgr_; }

void Server::close_session(std::uint64_t id) { mgr_->close_session(id); }

void Server::set_on_accept(std::function<void(const session_ptr&)> callback) {
    std::lock_guard<std::mutex> lock(mutex_);
    on_accept_ = std::move(callback);
}

void Server::set_on_tls_handshake(
    std::function<void(const error_code&, const session_ptr&)> callback) {
    std::lock_guard<std::mutex> lock(mutex_);
    on_tls_handshake_ = std::move(callback);
}

void Server::set_on_connect(std::function<void(const session_ptr&)> callback) {
    std::lock_guard<std::mutex> lock(mutex_);
    on_connect_ = std::move(callback);
}

void Server::set_on_close(
    std::function<void(const error_code&, const session_ptr&)> callback) {
    std::lock_guard<std::mutex> lock(mutex_);
    on_close_ = std::move(callback);
}

void Server::clear_callbacks() {
    // 不加新锁：复用已有的 mutex_（回调本来就是"取副本后在锁外执行"）。
    std::lock_guard<std::mutex> lock(mutex_);
    on_accept_ = {};
    on_tls_handshake_ = {};
    on_connect_ = {};
    on_close_ = {};
}

void Server::set_socket_options(socket_options opts) {
    std::lock_guard<std::mutex> lock(mutex_);
    sock_opts_ = std::move(opts);
}

void Server::set_tls_config(tls_config config) {
    std::lock_guard<std::mutex> lock(mutex_);
    tls_cfg_ = std::move(config);
}

bool Server::listen(const std::string& host, std::uint16_t port) {
    // create() 保证对象一定由 shared_ptr 持有。
    auto self = shared_from_this();

    net::io_context& io = pool_.next();
    accept_io_.store(&io);

    auto promise = std::make_shared<std::promise<bool>>();
    auto future = promise->get_future();
    // 任务强持有 self：listen() 阻塞期间即使调用方丢掉 shared_ptr，
    // do_listen 也一定能在仍存活的 Server 上执行完。
    net::post(io, [self, host, port, promise] {
        bool ok = false;
        try {
            ok = self->do_listen(host, port);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "server listen threw: " << e.what());
        }
        promise->set_value(ok);
    });
    return future.get();
}

void Server::stop() {
    bool expected = true;
    if (!listening_.compare_exchange_strong(expected, false))
        return; // 未在监听
    if (net::io_context* io = accept_io_.load()) {
        auto weak = weak_from_this();
        net::post(*io, [weak] {
            if (auto self = weak.lock())
                self->teardown();
        });
    }
}

bool Server::is_listening() const {
    return listening_.load();
}

// ---------------------------------------------------------------------------
// 内部实现（accept_io 线程）
// ---------------------------------------------------------------------------

bool Server::do_listen(const std::string& host, std::uint16_t port) {
    if (listening_.load())
        return true;

    error_code ec;
    // 修复 NULL-002：accept_io 在 listen() 中被设置，但 do_listen 也可能
    // 在 post 之后、accept_io 赋值之前被调用（理论上），或池已停止时
    // accept_io 为空。解引用前必须检查。
    net::io_context* accept_io_ptr = accept_io_.load();
    if (!accept_io_ptr) {
        NETFW_LOG(LogLevel::Error, "server do_listen: accept_io is null");
        return false;
    }
    net::ip::tcp::resolver resolver(*accept_io_ptr);
    auto results = resolver.resolve(host, std::to_string(port), ec);
    if (ec || results.empty()) {
        NETFW_LOG(LogLevel::Error, "server resolve/bind-prep failed for "
            << host << ":" << port << ": "
            << (ec ? ec.message() : std::string("no results")));
        return false;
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
        return false;
    }

    listening_.store(true);
    NETFW_LOG(LogLevel::Info, "server listening on " << host << ":" << port);
    try {
        do_accept();
    } catch (const std::exception& e) {
        // 监听已经建立：accept 循环启动失败（例如分配失败）只记录日志，
        // 不让 listen() 误报失败。
        NETFW_LOG(LogLevel::Error, "server accept loop start failed: "
            << e.what());
    }
    return true;
}

void Server::do_accept() {
    if (!listening_.load() || !acceptor_)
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
        *socket, [weak = weak_from_this(), socket, idx](const error_code& ec) {
            auto self = weak.lock();
            if (!self)
                return; // Server 已析构：socket 随本 handler 一起释放

            if (!ec) {
                // 修复 P1-3：accept 成功时重置错误计数
                self->consecutive_accept_errors_ = 0;
                if (self->listening_.load()) {
                    // 这一跳无法省掉：accept 的 completion 总是派发在
                    // acceptor 的 executor（accept_io）上，而会话状态机
                    // 必须从它自己的 io 线程起步。好在它是每连接一次，
                    // 不是每 I/O 一次（socket 已经绑在目标上下文上了）。
                    net::post(self->pool_.at(idx), [weak, socket, idx] {
                        if (auto s = weak.lock())
                            s->setup_session(std::move(*socket),
                                             s->pool_.at(idx));
                    });
                }
                self->do_accept();
                return;
            }

            if (!self->listening_.load() ||
                ec == net::error::operation_aborted)
                return;

            // 修复 P1-3：为持续性 accept 错误实现退避。
            // 计数器饱和封顶：长期运行的 server 不能让它无限增长
            // （进而溢出）。
            const int errors = ++self->consecutive_accept_errors_;
            if (errors >= s_kMaxConsecutiveErrors) {
                self->consecutive_accept_errors_ = s_kMaxConsecutiveErrors;
                NETFW_LOG(LogLevel::Warn, "server accept error (count="
                    << s_kMaxConsecutiveErrors << "): " << ec.message()
                    << ", backing off for " << s_kBackoffDelayMs << "ms");

                // 用成员 timer 延迟重试，而不是忙循环。timer 由 Server 拥有，
                // 并被 teardown()/do_listen() 取消，因此不可能比 server
                // 活得久。定时器创建失败（OOM）不能让 accept 循环停摆——那
                // 会让服务端静默地再也不接受连接。此时清零计数并立即重试，
                // 退化为"没有退避"，但 accept 继续跑。
                if (!self->backoff_timer_)
                    self->backoff_timer_ =
                        detail::make_timer(*self->accept_io_.load());
                if (self->backoff_timer_) {
                    detail::arm_timer(*self->backoff_timer_,
                        s_kBackoffDelayMs, [weak](const error_code& tec) {
                            if (tec)
                                return; // 已取消
                            auto s = weak.lock();
                            if (!s)
                                return;
                            // 退避后重置计数；下一轮错误流重新获得
                            // 100 次错误的预算。
                            s->consecutive_accept_errors_ = 0;
                            s->do_accept();
                        });
                } else {
                    NETFW_LOG(LogLevel::Error, "server backoff timer "
                        "unavailable, retrying accept without backoff");
                    self->consecutive_accept_errors_ = 0;
                    self->do_accept();
                }
                return;
            }

            NETFW_LOG(LogLevel::Warn, "server accept error: " << ec.message());
            // 瞬时 accept 错误：继续接受连接
            self->do_accept();
        });
}

void Server::setup_session(net::ip::tcp::socket&& socket,
                           net::io_context& target_io) {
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
    }

    auto sess = std::make_shared<Session>(target_io, mgr_, opts, tls);
    std::weak_ptr<Session> weak_sess = sess;
    // 会话回调只持弱引用：Server 析构后回调变成 no-op，不会延长它的
    // 生命周期。
    sess->set_on_closed(
        [weak = weak_from_this(), weak_sess](const error_code& ec) {
            auto self = weak.lock();
            if (!self)
                return;
            if (auto s = weak_sess.lock())
                self->session_gone(s, ec);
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
        sess->async_handshake([weak = weak_from_this(), sess](
                                  const error_code& ec) {
            if (auto self = weak.lock())
                self->finish_handshake(sess, ec);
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

void Server::finish_handshake(const session_ptr& sess,
                              const error_code& ec) {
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

void Server::session_gone(const session_ptr& sess, const error_code& ec) {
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

void Server::teardown() {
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
    if (mgr_)
        mgr_->close_all();
}

} // namespace netfw
