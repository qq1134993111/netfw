// netfw/session.cpp - Session 实现（设计文档 2 与 3）
#include "netfw/session.hpp"

#include "netfw/detail/transport.hpp"
#include "netfw/log.hpp"
#include "netfw/session_manager.hpp"

#include <atomic>
#include <chrono>
#include <deque>
#include <mutex>

namespace netfw {

namespace {

std::atomic<std::uint64_t> g_next_session_id{1};

constexpr std::size_t kDefaultShrinkThreshold = 256 * 1024;
constexpr int kDefaultShrinkBelowCount = 16;

} // namespace

std::uint64_t Session::next_id() {
    return g_next_session_id.fetch_add(1);
}

struct Session::Impl {
    Impl(net::io_context& io, const std::shared_ptr<SessionManager>& mgr,
         const socket_options& opts, const tls_config& tls)
        : io(io), mgr(mgr), opts(opts), tls(tls), owner_ref(nullptr) {}

    net::io_context& io;
    // 串行化说明（替代原先的每会话 strand）：
    // Session 的每个异步操作都绑定在这一个 io_context 上，而
    // io_context_pool 保证每个 io_context 只由一个工作线程运行
    // （见 io_context_pool.hpp 的 INVARIANT）。asio 在运行 io_context
    // 的线程上派发 completion handler，因此一个会话的所有读/写/定时器
    // 回调本来就在那一个线程上串行执行——把它们 post 回 `io` 仍然在
    // 同一线程，不需要 strand。切勿在多个线程上 run 同一个 io_context，
    // 除非在这里重新引入 strand（或等效的串行化机制）。
    std::weak_ptr<SessionManager> mgr; // 未被管理时为空（客户端侧）
    socket_options opts;
    tls_config tls;
    bool tls_client_role = false; // 通过 Session::set_tls_client_role 设置
    Session* owner_ref; // 回指指针，由 Session 构造路径设置一次

    std::unique_ptr<detail::Transport> transport;
    std::unique_ptr<streambuf> buf;

    std::atomic<SessionState> state{SessionState::Disconnected};
    std::atomic<void*> user_data{nullptr};
    std::atomic<bool> reading{false};
    std::weak_ptr<Session> weak_self; // 由 attach_socket()/start() 设置

    session_data_callback on_data;
    matcher_fn matcher;
    std::function<void(const error_code&)> on_closed;
    bool closed_notified = false;

    // ---- 异步发送队列（线程安全入口）----
    std::mutex send_mutex;
    std::deque<std::string> send_queue;
    // 用 atomic：`writing` 也会被不持有 send_mutex 的 do_write 路径清除
    // （写期间关闭 / 写错误），而 send() 在 mutex 保护下从任意用户线程
    // 访问它。
    std::atomic<bool> writing{false};

    // ---- 定时器 ----
    std::unique_ptr<net::steady_timer> recv_timer;
    std::unique_ptr<net::steady_timer> hb_timer;
    std::atomic<int> recv_timeout_ms{0};
    std::atomic<int> hb_interval_ms{0};
    std::string hb_content;

    // ---- streambuf 收缩策略（设计文档 3.4）----
    std::size_t shrink_threshold = kDefaultShrinkThreshold;
    int shrink_below_count = kDefaultShrinkBelowCount;
    bool saw_big_message = false;
    int below_streak = 0;

    // ------------------------------------------------------------------
    void do_read(Session& owner);
    void on_read_some_done(Session& owner, const error_code& ec, std::size_t n);
    void on_read_until_done(Session& owner, const error_code& ec, std::size_t matched);
    void do_write(Session& owner);
    void close_internal(const error_code& ec);
    void notify_closed(const error_code& ec);
    void arm_recv_timer();
    void on_recv_timeout();
    void arm_hb_timer();
    void hb_fire();
    void maybe_shrink(std::size_t delivered);
};

// ---------------------------------------------------------------------------
// Session 公共 API
// ---------------------------------------------------------------------------

Session::Session(net::io_context& io, const std::shared_ptr<SessionManager>& mgr,
                 const socket_options& opts, const tls_config& tls)
    : d_(new Impl(io, mgr, opts, tls)), id_(next_id()) {
    d_->owner_ref = this;
}

Session::~Session() = default;

void Session::attach_socket(net::ip::tcp::socket&& socket) {
    d_->weak_self = weak_from_this();
    socket_options::apply(socket, d_->opts);
#ifdef NETFW_HAS_TLS
    if (d_->tls.enabled) {
        auto method = d_->tls_client_role ? net::ssl::context::tlsv12_client
                                          : net::ssl::context::tlsv12_server;
        auto ctx = d_->tls.make_context(method);
        if (ctx) {
            d_->transport = detail::make_tls_transport(
                std::move(socket), std::move(ctx), d_->tls_client_role);
        } else {
            NETFW_LOG(LogLevel::Error, "session " << id_
                << ": TLS context creation failed, closing session");
            // 降级处理：关闭 socket，该会话将被视为失败。
            error_code ec;
            socket.close(ec);
            return;
        }
    } else
#endif
    {
        d_->transport = detail::make_plain_transport(std::move(socket));
    }

    d_->state.store(SessionState::Connected, std::memory_order_release);
    NETFW_LOG(LogLevel::Info, "session " << id_ << " attached (tls="
        << (d_->transport && d_->transport->is_tls() ? "yes" : "no") << ")");

    if (auto m = d_->mgr.lock())
        m->add(shared_from_this());
}

void Session::start() {
    d_->weak_self = weak_from_this();
    auto weak = weak_from_this();
    net::post(d_->io, [weak] {
        auto s = weak.lock();
        if (!s) return;
        auto* d = s->d_.get();
        bool expected = false;
        if (!d->reading.compare_exchange_strong(expected, true))
            return; // 已经启动过
        if (d->state.load(std::memory_order_acquire) == SessionState::Closed ||
            !d->transport) {
            d->reading.store(false);
            return;
        }
        if (!d->buf)
            d->buf = std::make_unique<streambuf>();
        NETFW_LOG(LogLevel::Debug, "session " << s->id_ << " reading started");
        if (d->recv_timeout_ms.load() > 0)
            d->arm_recv_timer();
        if (d->hb_interval_ms.load() > 0)
            d->arm_hb_timer();
        d->do_read(*s);
    });
}

void Session::close() {
    auto weak = weak_from_this();
    net::post(d_->io, [weak] {
        if (auto s = weak.lock())
            s->d_->close_internal(net::error::operation_aborted);
    });
}

void Session::async_handshake(std::function<void(const error_code&)> callback) {
    if (!d_->transport) {
        if (callback) callback(net::error::not_connected);
        return;
    }
    d_->transport->async_handshake(std::move(callback));
}

void Session::set_tls_client_role(bool as_client) {
    d_->tls_client_role = as_client;
}

void Session::send(std::string data) {
    auto* d = d_.get();
    if (d->state.load(std::memory_order_acquire) != SessionState::Connected ||
        !d->transport || data.empty()) {
        if (!data.empty())
            NETFW_LOG(LogLevel::Debug, "session " << id_
                << " send dropped (not connected)");
        return;
    }
    bool kick = false;
    {
        std::lock_guard<std::mutex> lock(d->send_mutex);
        // 把调用方的负载 move 进队列（右值调用方少一次拷贝；
        // 左值调用方的 `data` 本来就已经是一次拷贝）。
        d->send_queue.emplace_back(std::move(data));
        if (!d->writing) {
            d->writing = true;
            kick = true;
        }
    }
    if (kick) {
        // 与 buffer 重载相同的 weak_ptr 模式：post 出去的任务可能比
        // Session 活得久，绝不从其中持有强引用。
        auto weak = weak_from_this();
        net::post(d->io, [weak] {
            if (auto s = weak.lock())
                s->d_->do_write(*s);
        });
    }
}

void Session::send(const std::uint8_t* data, std::size_t len) {
    auto* d = d_.get();
    if (d->state.load(std::memory_order_acquire) != SessionState::Connected ||
        !d->transport || len == 0) {
        if (len > 0)
            NETFW_LOG(LogLevel::Debug, "session " << id_
                << " send dropped (not connected)");
        return;
    }
    bool kick = false;
    {
        std::lock_guard<std::mutex> lock(d->send_mutex);
        d->send_queue.emplace_back(reinterpret_cast<const char*>(data), len);
        if (!d->writing) {
            d->writing = true;
            kick = true;
        }
    }
    if (kick) {
        auto weak = weak_from_this();
        net::post(d->io, [weak] {
            if (auto s = weak.lock())
                s->d_->do_write(*s);
        });
    }
}

void Session::set_on_data(session_data_callback callback) {
    d_->on_data = std::move(callback);
}

void Session::set_matcher(matcher_fn matcher) {
    d_->matcher = std::move(matcher);
}

void Session::set_on_closed(std::function<void(const error_code&)> callback) {
    d_->on_closed = std::move(callback);
}

SessionState Session::state() const {
    return d_->state.load(std::memory_order_acquire);
}

bool Session::is_open() const {
    return state() == SessionState::Connected;
}

bool Session::is_tls() const {
    return d_->transport && d_->transport->is_tls();
}

std::string Session::remote_ip() const {
    if (!d_->transport) return {};
    try {
        return d_->transport->socket().remote_endpoint().address().to_string();
    } catch (...) {
        return {};
    }
}

std::uint16_t Session::remote_port() const {
    if (!d_->transport) return 0;
    try {
        return d_->transport->socket().remote_endpoint().port();
    } catch (...) {
        return 0;
    }
}

std::string Session::local_ip() const {
    if (!d_->transport) return {};
    try {
        return d_->transport->socket().local_endpoint().address().to_string();
    } catch (...) {
        return {};
    }
}

std::uint16_t Session::local_port() const {
    if (!d_->transport) return 0;
    try {
        return d_->transport->socket().local_endpoint().port();
    } catch (...) {
        return 0;
    }
}

void* Session::user_data() const {
    return d_->user_data.load();
}

void Session::set_user_data(void* data) {
    d_->user_data.store(data);
}

void Session::set_recv_timeout(int millis) {
    d_->recv_timeout_ms.store(millis);
    auto weak = weak_from_this();
    net::post(d_->io, [weak, millis] {
        auto s = weak.lock();
        if (!s) return;
        auto* d = s->d_.get();
        if (millis <= 0) {
            if (d->recv_timer) {
                d->recv_timer->cancel();
                d->recv_timer.reset();
            }
            return;
        }
        if (d->state.load(std::memory_order_acquire) == SessionState::Connected &&
            d->reading.load()) {
            if (!d->recv_timer)
                d->recv_timer = std::make_unique<net::steady_timer>(d->io);
            d->arm_recv_timer();
        }
    });
}

int Session::recv_timeout() const {
    return d_->recv_timeout_ms.load();
}

void Session::set_heartbeat(int millis, std::string content) {
    d_->hb_interval_ms.store(millis);
    d_->hb_content = std::move(content);
    auto weak = weak_from_this();
    net::post(d_->io, [weak, millis] {
        auto s = weak.lock();
        if (!s) return;
        auto* d = s->d_.get();
        if (millis <= 0) {
            if (d->hb_timer) {
                d->hb_timer->cancel();
                d->hb_timer.reset();
            }
            return;
        }
        if (d->state.load(std::memory_order_acquire) == SessionState::Connected &&
            d->reading.load()) {
            if (!d->hb_timer)
                d->hb_timer = std::make_unique<net::steady_timer>(d->io);
            d->arm_hb_timer();
        }
    });
}

int Session::heartbeat_interval() const {
    return d_->hb_interval_ms.load();
}

std::string Session::heartbeat_content() const {
    return d_->hb_content;
}

void Session::set_shrink_policy(std::size_t threshold, int below_count) {
    d_->shrink_threshold = threshold;
    d_->shrink_below_count = below_count;
}

// ---------------------------------------------------------------------------
// Impl 实现
// ---------------------------------------------------------------------------

void Session::Impl::do_read(Session& owner) {
    if (state.load(std::memory_order_acquire) == SessionState::Closed ||
        !transport || !buf)
        return;
    // 挂起的异步操作本身不会让 Session 保持存活：asio 会存储 completion
    // handler，但对拥有 stream/streambuf 的对象不持有任何引用。因此捕获
    // 一个 shared_ptr，使 Session（连同其 transport、ssl::stream 和 SSL
    // 对象）在整个操作期间保持存活。如果在读还在进行时销毁 Session，
    // IOCP 的完成回调会对已释放的 SSL 对象执行 SSL_read（use-after-free /
    // 访问违规）。
    auto self = owner.shared_from_this();
    // 捕获 io_context 指针（稳定：由池拥有，比任何 Session 都长寿），
    // 而不是 strand 副本或 `this`。
    net::io_context* io_ptr = &io;
    if (matcher) {
        transport->async_read_until(*buf, matcher,
            [self, io_ptr](const error_code& ec, std::size_t n) {
                net::post(*io_ptr, [self, ec, n] {
                    self->d_->on_read_until_done(*self, ec, n);
                });
            });
    } else {
        transport->async_read_some(*buf,
            [self, io_ptr](const error_code& ec, std::size_t n) {
                net::post(*io_ptr, [self, ec, n] {
                    self->d_->on_read_some_done(*self, ec, n);
                });
            });
    }
}

void Session::Impl::on_read_some_done(Session& owner, const error_code& ec,
                                      std::size_t n) {
    if (ec) {
        if (ec == net::error::operation_aborted)
            return; // 关闭过程中被取消
        NETFW_LOG(LogLevel::Warn, "session " << owner.id_ << " read error: "
            << ec.message());
        close_internal(ec);
        return;
    }
    if (n == 0) {
        // 对端执行了有序关闭 / EOF。
        close_internal(net::error::eof);
        return;
    }
    // async_read_some 不会自动 commit；把刚读到的字节移入 get 区，
    // 使其通过 buf->data() 可见。
    buf->commit(n);
    arm_recv_timer();

    // asio::streambuf 的 get 区是一块连续数组（见 Asio 文档），且 data()
    // 返回单段的 const_buffers_1，因此缓冲的字节可以直接交给回调——
    // 无需拷贝。len == 0 在这里不可能出现（n == 0 已在上方提前返回），
    // 但保留大小检查，即使将来情况变化也能保持 ptr/len 一致。
    const std::uint8_t* ptr = nullptr;
    const std::size_t len = buf->size();
    if (len > 0) {
        auto bufs = buf->data();
        ptr = net::buffer_cast<const std::uint8_t*>(bufs);
    }

    std::int32_t ret;
    if (on_data) {
        try {
            ret = on_data(owner.shared_from_this(), ptr, len);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "session " << owner.id_
                << " on_data threw: " << e.what());
            ret = -1;
        } catch (...) {
            ret = -1;
        }
    } else {
        ret = static_cast<std::int32_t>(len);
    }

    if (ret < 0) {
        NETFW_LOG(LogLevel::Warn, "session " << owner.id_
            << " closed by decode error (on_data < 0)");
        close_internal(net::error::invalid_argument);
        return;
    }

    const std::size_t consume_n =
        ret > 0 ? std::min<std::size_t>(static_cast<std::size_t>(ret), len) : 0;
    if (consume_n > 0)
        buf->consume(consume_n);
    maybe_shrink(len);
    do_read(owner);
}

void Session::Impl::on_read_until_done(Session& owner, const error_code& ec,
                                       std::size_t matched) {
    if (ec) {
        if (ec == net::error::operation_aborted)
            return;
        if (ec == net::error::not_found) {
            NETFW_LOG(LogLevel::Error, "session " << owner.id_
                << " matcher overflow: no complete packet within buffer limit");
            close_internal(ec);
            return;
        }
        NETFW_LOG(LogLevel::Warn, "session " << owner.id_
            << " read error: " << ec.message());
        close_internal(ec);
        return;
    }
    if (matched == 0) {
        close_internal(net::error::eof);
        return;
    }
    arm_recv_timer();

    // asio::streambuf 的 get 区是一块连续数组，且 data() 返回单段的
    // const_buffers_1，因此已匹配的包可以直接交给回调——无需拷贝。
    // matched == 0 的情况已在上方返回。
    const std::uint8_t* ptr = nullptr;
    if (matched > 0) {
        auto bufs = buf->data();
        ptr = net::buffer_cast<const std::uint8_t*>(bufs);
    }

    std::int32_t ret;
    if (on_data) {
        try {
            ret = on_data(owner.shared_from_this(), ptr, matched);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "session " << owner.id_
                << " on_data threw: " << e.what());
            ret = -1;
        } catch (...) {
            ret = -1;
        }
    } else {
        ret = static_cast<std::int32_t>(matched);
    }

    if (ret < 0) {
        NETFW_LOG(LogLevel::Warn, "session " << owner.id_
            << " closed by decode error (on_data < 0)");
        close_internal(net::error::invalid_argument);
        return;
    }

    // 包模式：消费整个已匹配的包（设计文档 3.3），然后继续读；
    // 尾部字节留给下一次匹配。
    buf->consume(matched);
    maybe_shrink(matched);
    do_read(owner);
}

void Session::Impl::do_write(Session& owner) {
    if (state.load(std::memory_order_acquire) == SessionState::Closed ||
        !transport) {
        writing = false;
        return;
    }
    // 消息必须比异步写活得更久。asio 不会保持缓冲区存活，因此用
    // shared_ptr 在堆上分配，并在 completion handler 中捕获它
    // （对于 SSO 大小的负载，普通局部变量 + std::move 在本函数返回后
    // 就会悬垂）。
    std::shared_ptr<std::string> msg;
    {
        std::lock_guard<std::mutex> lock(send_mutex);
        if (send_queue.empty()) {
            writing = false;
            return;
        }
        msg = std::make_shared<std::string>(std::move(send_queue.front()));
        send_queue.pop_front();
    }

    // 让整个写操作期间 Session 保持存活（理由见 do_read），同时让 `msg`
    // 也保持存活：asio 在写期间会引用该缓冲区。
    auto self = owner.shared_from_this();

    // 修复 CRITICAL（第二轮评审）：如果*启动*写操作时抛异常（asio 内部
    // 可能分配内存，例如 bad_alloc），completion handler 永远不会运行，
    // `writing` 将永远保持 true，悄悄卡住之后所有的 send()。这里重置
    // 标志并重新安排队列排空。
    //
    // - `writing` 是 atomic，与写期间关闭 / 写错误路径一样，清除时不
    //   持有 send_mutex。该失败路径完全不碰 mutex，因此不存在锁序问题。
    // - 已出队的消息被丢弃并记日志：在内存压力下重新入队可能在
    //   抛出/重试循环中空转。
    // - do_write 通过重新 post 而不是递归调用：持续失败不能增长调用栈。
    //   do_write() 自己处理空队列的情况，所以无条件重新 post 是安全的。
    // 为 completion handler 捕获 io_context 指针：写完成由 socket 操作
    // 派发，Session 通过 `self` 保活，但通过稳定指针 post 可以避免
    // handler 内部对 Impl 生命周期的任何依赖。
    net::io_context* io_ptr = &io;
    auto on_write_start_failure = [this, &owner, self, io_ptr](const char* what) {
        NETFW_LOG(LogLevel::Error, "session " << owner.id_
            << " failed to start write: " << what
            << ", message dropped, resetting write state");
        writing = false;
        // `self` 是强 shared_ptr：post 出去的排空任务会让 Session 保持
        // 存活直到运行。这里这样做是安全的，因为该任务本来就运行在会话
        // 的 io 线程上——Impl 的属主是 Session，所以强捕获不会形成
        // do_read()/send() 中 weak 捕获所要防止的 Impl <-> Session 循环。
        net::post(*io_ptr, [self] {
            self->d_->do_write(*self);
        });
    };
    try {
        transport->async_write(
            net::const_buffer(msg->data(), msg->size()),
            [self, msg, io_ptr](const error_code& ec) {
                net::post(*io_ptr, [self, ec] {
                    auto* d = self->d_.get();
                    if (ec && ec != net::error::operation_aborted) {
                        NETFW_LOG(LogLevel::Warn, "session " << self->id_
                            << " write error: " << ec.message());
                        d->writing = false;
                        d->close_internal(ec);
                        return;
                    }
                    d->do_write(*self);
                });
            });
    } catch (const std::exception& e) {
        on_write_start_failure(e.what());
    } catch (...) {
        on_write_start_failure("unknown exception");
    }
}

void Session::Impl::close_internal(const error_code& ec) {
    if (state.exchange(SessionState::Closed) == SessionState::Closed)
        return;
    NETFW_LOG(LogLevel::Info, "session closing: " << (ec ? ec.message()
                                                         : std::string("ok")));
    if (recv_timer) {
        recv_timer->cancel();
        recv_timer.reset();
    }
    if (hb_timer) {
        hb_timer->cancel();
        hb_timer.reset();
    }
    {
        std::lock_guard<std::mutex> lock(send_mutex);
        send_queue.clear();
        writing = false;
    }
    if (transport) {
        // 关闭 socket 以停止 IO 并取消挂起的操作，但不要在这里销毁
        // transport / streambuf。挂起的异步读或写可能仍引用它们，而
        // 其 completion handler（持有本 Session 的 shared_ptr）正是让
        // 它们保持存活的依据。它们在 ~Impl 中销毁——届时所有 handler
        // 都已排空完毕。
        transport->shutdown_and_close();
    }
    notify_closed(ec);
}

void Session::Impl::notify_closed(const error_code& ec) {
    if (closed_notified)
        return;
    closed_notified = true;
    if (owner_ref) {
        if (auto m = mgr.lock())
            m->remove(owner_ref->id_);
    }
    if (on_closed) {
        try {
            on_closed(ec);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_closed threw: " << e.what());
        }
    }
}

void Session::Impl::arm_recv_timer() {
    const int ms = recv_timeout_ms.load();
    if (ms <= 0)
        return;
    if (!recv_timer)
        recv_timer = std::make_unique<net::steady_timer>(io);
    recv_timer->cancel(); // 丢弃之前的挂起等待（如果有）
    recv_timer->expires_after(std::chrono::milliseconds(ms));
    auto weak = weak_self;
    // 捕获 io_context 指针，而不是 `this`：已取消的 timer 仍会派发其
    // handler（带 operation_aborted），该派发可能与 ~Impl 竞争。
    // io_context 比任何 Session 都长寿（由池拥有），内部的 weak_self
    // 守卫使迟到的触发成为 no-op。
    net::io_context* io_ptr = &io;
    recv_timer->async_wait([weak, io_ptr](const error_code& ec) {
        if (ec)
            return; // 已取消 / 已关闭
        net::post(*io_ptr, [weak] {
            if (auto s = weak.lock())
                s->d_->on_recv_timeout();
        });
    });
}

void Session::Impl::on_recv_timeout() {
    if (state.load(std::memory_order_acquire) != SessionState::Connected)
        return;
    NETFW_LOG(LogLevel::Info, "session recv timeout");
    close_internal(net::error::timed_out);
}

void Session::Impl::arm_hb_timer() {
    const int ms = hb_interval_ms.load();
    if (ms <= 0)
        return;
    if (!hb_timer)
        hb_timer = std::make_unique<net::steady_timer>(io);
    hb_timer->expires_after(std::chrono::milliseconds(ms));
    auto weak = weak_self;
    // 捕获 io_context 指针而非 `this`——见 arm_recv_timer()。
    net::io_context* io_ptr = &io;
    hb_timer->async_wait([weak, io_ptr](const error_code& ec) {
        if (ec)
            return;
        net::post(*io_ptr, [weak] {
            if (auto s = weak.lock())
                s->d_->hb_fire();
        });
    });
}

void Session::Impl::hb_fire() {
    if (state.load(std::memory_order_acquire) != SessionState::Connected)
        return;
    if (hb_interval_ms.load() <= 0 || !owner_ref)
        return;
    // 拷贝：hb_content 是未来每一次心跳的持久模板；send(std::string)
    // 按值接收负载，所以这里必须传左值拷贝（move 会耗尽心跳内容）。
    owner_ref->send(hb_content);
    arm_hb_timer(); // 串联下一次心跳
}

void Session::Impl::maybe_shrink(std::size_t delivered) {
    if (shrink_threshold == 0 || shrink_below_count <= 0)
        return;
    if (delivered >= shrink_threshold) {
        saw_big_message = true;
        below_streak = 0;
        return;
    }
    if (!saw_big_message)
        return;
    if (++below_streak < shrink_below_count)
        return;
    below_streak = 0;
    saw_big_message = false;
    if (!buf || buf->size() != 0)
        return; // 还有残留数据；保留分配
    buf = std::make_unique<streambuf>();
    NETFW_LOG(LogLevel::Info, "session streambuf shrunk after "
        << shrink_below_count << " small messages");
}

} // namespace netfw