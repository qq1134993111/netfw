// netfw/server.cpp - 服务端实现（设计文档 5）
#include "netfw/server.hpp"

#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"

#include <future>
#include <utility>

namespace netfw {

// ---------------------------------------------------------------------------
// Server 公共 API
// ---------------------------------------------------------------------------

Server::Server(IoContextPool& pool)
    : pool_(pool),
      mgr_(std::make_shared<SessionManager>()),
      accept_loop_(std::make_shared<detail::AcceptLoop>(pool)) {}

std::shared_ptr<Server> Server::Create(IoContextPool& pool) {
    // 构造函数私有，std::make_shared 无法访问；这里用 new 完成构造。
    // Server 的创建频率很低（每个服务端一次），多一次分配换来编译期的
    // "只能由 shared_ptr 持有"保证是值得的。
    return std::shared_ptr<Server>(new Server(pool));
}

Server::~Server() {
    listening_.store(false);

    netfw::IoContext* io = accept_io_.load();
    if (!io)
        return; // 从未 listen()：没有需要归位到 accept 线程的资源

    // 析构可能发生在任意线程，而 acceptor 的销毁会取消挂起的 async_accept，
    // 必须与 accept_io 线程上的 completion 派发串行。把 AcceptLoop 和
    // SessionManager move 进任务，并且不捕获 this：最后一个 shared_ptr
    // 释放后对象已不可再用，任何迟到的 handler 拿到的 weak_ptr 都已失效。
    auto loop = accept_loop_;
    auto mgr = std::move(mgr_);
    Post(*io, [loop = std::move(loop), mgr = std::move(mgr)]() mutable {
        if (loop)
            loop->Shutdown();
        if (mgr)
            mgr->CloseAll();
    });
}

SessionManager& Server::Sessions() { return *mgr_; }

void Server::CloseSession(std::uint64_t id) { mgr_->CloseSession(id); }

void Server::SetOnAccept(std::function<void(const session_ptr&)> callback) {
    callbacks_.SetOnAccept(std::move(callback));
}

void Server::SetOnTlsHandshake(
    std::function<void(const error_code&, const session_ptr&)> callback) {
    callbacks_.SetOnTlsHandshake(std::move(callback));
}

void Server::SetOnConnect(std::function<void(const session_ptr&)> callback) {
    callbacks_.SetOnConnect(std::move(callback));
}

void Server::SetOnClose(
    std::function<void(const error_code&, const session_ptr&)> callback) {
    callbacks_.SetOnClose(std::move(callback));
}

void Server::SetOnData(session_data_callback callback) {
    std::lock_guard<std::mutex> lock(mutex_);
    on_data_ = std::move(callback);
}

void Server::SetMatcher(matcher_fn matcher) {
    std::lock_guard<std::mutex> lock(mutex_);
    matcher_ = std::move(matcher);
}

void Server::ClearCallbacks() {
    // 组件内部一把锁；分发路径仍是"取快照后在锁外调用"。
    callbacks_.Clear();
    // 默认数据回调/分包器也属于用户回调，一并清掉（断开会话回调环）。
    std::lock_guard<std::mutex> lock(mutex_);
    on_data_ = {};
    matcher_ = {};
}

void Server::SetSocketOptions(SocketOptions opts) {
    std::lock_guard<std::mutex> lock(mutex_);
    sock_opts_ = std::move(opts);
}

void Server::SetTlsConfig(TlsConfig config) {
    std::lock_guard<std::mutex> lock(mutex_);
    tls_cfg_ = std::move(config);
}

bool Server::Listen(const std::string& host, std::uint16_t port) {
    // Create() 保证对象一定由 shared_ptr 持有。
    auto self = shared_from_this();

    netfw::IoContext& io = pool_.Next();
    accept_io_.store(&io);

    auto promise = std::make_shared<std::promise<bool>>();
    auto future = promise->get_future();
    // 任务强持有 self：listen() 阻塞期间即使调用方丢掉 shared_ptr，
    // DoListen 也一定能在仍存活的 Server 上执行完。
    Post(io, [self, host, port, promise] {
        bool ok = false;
        try {
            ok = self->DoListen(host, port);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "server listen threw: " << e.what());
        }
        promise->set_value(ok);
    });
    return future.get();
}

void Server::Stop() {
    bool expected = true;
    if (!listening_.compare_exchange_strong(expected, false))
        return; // 未在监听
    if (netfw::IoContext* io = accept_io_.load()) {
        auto weak = weak_from_this();
        Post(*io, [weak] {
            if (auto self = weak.lock())
                self->Teardown();
        });
    }
}

bool Server::IsListening() const {
    return listening_.load();
}

// ---------------------------------------------------------------------------
// 内部实现（accept_io 线程）
// ---------------------------------------------------------------------------

bool Server::DoListen(const std::string& host, std::uint16_t port) {
    if (listening_.load())
        return true;

    // 池已停止时 listen() 可能没来得及设置 accept_io_，解引用前先检查。
    netfw::IoContext* accept_io_ptr = accept_io_.load();
    if (!accept_io_ptr) {
        NETFW_LOG(LogLevel::Error, "server DoListen: accept_io is null");
        return false;
    }

    // accept 的 completion 派发在 accept_io 上，而会话必须从自己的 io
    // 线程起步，所以每连接 post 一次到目标上下文。
    auto weak = weak_from_this();
    const bool ok = accept_loop_->Start(
        *accept_io_ptr, host, port,
        [weak](net::ip::tcp::socket&& socket, std::size_t idx) {
            auto self = weak.lock();
            if (!self)
                return; // Server 已析构：socket 随本回调释放
#if defined(NETFW_BOOST_ASIO_162)
            // Boost 1.62 的 Asio 要求 completion handler 可拷贝，socket 不能
            // 直接 move 进 lambda，用 shared_ptr 持有；现代 Asio 走下面的
            // unique_ptr（move capture）路径，避免额外堆分配/共享所有权。
            auto holder =
                std::make_shared<net::ip::tcp::socket>(std::move(socket));
            Post(self->pool_.At(idx),
                [weak, holder, idx]() mutable {
                    if (auto s = weak.lock())
                        s->SetupSession(std::move(*holder), s->pool_.At(idx));
                });
#else
            Post(self->pool_.At(idx),
                [weak, socket = std::move(socket), idx]() mutable {
                    if (auto s = weak.lock())
                        s->SetupSession(std::move(socket), s->pool_.At(idx));
                });
#endif
        });
    if (!ok)
        return false;

    listening_.store(true);
    return true;
}

void Server::SetupSession(net::ip::tcp::socket&& socket,
                           netfw::IoContext& target_io) {
    SocketOptions opts;
    TlsConfig tls;
    session_data_callback default_on_data;
    matcher_fn default_matcher;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        opts = sock_opts_;
        tls = tls_cfg_;
        default_on_data = on_data_;
        default_matcher = matcher_;
    }
    // 回调快照：组件内部取一次锁，之后全部在锁外使用。
    const auto cbs = callbacks_.Get();

    auto sess = std::make_shared<Session>(target_io, mgr_, opts, tls);
    // 先下发服务端默认值，on_accept/on_connect 里再按会话覆盖。
    if (default_matcher)
        sess->SetMatcher(std::move(default_matcher));
    if (default_on_data)
        sess->SetOnData(std::move(default_on_data));
    std::weak_ptr<Session> weak_sess = sess;
    // 会话回调只持弱引用：Server 析构后回调变成 no-op，不会延长它的
    // 生命周期。
    sess->SetOnClosed(
        [weak = weak_from_this(), weak_sess](const error_code& ec) {
            auto self = weak.lock();
            if (!self)
                return;
            if (auto s = weak_sess.lock())
                self->SessionGone(s, ec);
        });

    sess->AttachSocket(std::move(socket));

    // TLS context 创建失败会使会话没有 transport。
    if (!sess->IsOpen() && sess->State() != SessionState::Connecting) {
        NETFW_LOG(LogLevel::Error, "server session " << sess->Id()
            << " setup failed, closing");
        sess->Close(); // 通过会话钩子触发 on_close
        return;
    }

    // on_accept：TCP accept 成功（设计文档 5.2 #1）。TLS 模式下握手
    // 尚未开始。
    if (cbs.on_accept) {
        try {
            cbs.on_accept(sess);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_accept threw: " << e.what());
        }
    }

#ifdef NETFW_HAS_TLS
    const bool tls_mode = tls.enabled;
#else
    const bool tls_mode = false;
#endif

    if (tls_mode && sess->IsTls()) {
        sess->AsyncHandshake([weak = weak_from_this(), sess](
                                  const error_code& ec) {
            if (auto self = weak.lock())
                self->FinishHandshake(sess, ec);
        });
    } else {
        // 纯 TCP：accept 之后立即可用。
        if (cbs.on_connect) {
            try {
                cbs.on_connect(sess);
            } catch (const std::exception& e) {
                NETFW_LOG(LogLevel::Error, "on_connect threw: " << e.what());
            }
        }
        sess->Start();
    }
}

void Server::FinishHandshake(const session_ptr& sess,
                              const error_code& ec) {
    const auto cbs = callbacks_.Get();
    if (cbs.on_tls_handshake) {
        try {
            cbs.on_tls_handshake(ec, sess);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_tls_handshake threw: " << e.what());
        }
    }

    if (ec) {
        NETFW_LOG(LogLevel::Warn, "server TLS handshake failed for session "
            << sess->Id() << ": " << ec.message());
        sess->Close(); // 触发 on_close
        return;
    }

    NETFW_LOG(LogLevel::Info, "server session " << sess->Id()
        << " TLS handshake ok");
    if (cbs.on_connect) {
        try {
            cbs.on_connect(sess);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_connect threw: " << e.what());
        }
    }
    sess->Start();
}

void Server::SessionGone(const session_ptr& sess, const error_code& ec) {
    NETFW_LOG(LogLevel::Debug, "server session " << sess->Id() << " closed: "
        << (ec ? ec.message() : std::string("ok")));
    const auto cbs = callbacks_.Get();
    if (cbs.on_close) {
        try {
            cbs.on_close(ec, sess);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_close threw: " << e.what());
        }
    }
}

void Server::Teardown() {
    if (accept_loop_)
        accept_loop_->Shutdown();
    listening_.store(false);
    if (mgr_)
        mgr_->CloseAll();
}

} // namespace netfw
