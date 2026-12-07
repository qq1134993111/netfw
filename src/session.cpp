// netfw/session.cpp - Session 实现（设计文档 2 与 3）
#include "netfw/session.hpp"

#include "netfw/detail/timer.hpp"
#include "netfw/detail/transport.hpp"
#include "netfw/log.hpp"
#include "netfw/session_manager.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <deque>
#include <limits>
#include <mutex>

namespace netfw {

namespace {

std::atomic<std::uint64_t> g_next_session_id{1};

constexpr std::size_t kDefaultShrinkThreshold = 256 * 1024;
constexpr int kDefaultShrinkBelowCount = 16;

// 修复 DOS-001：包模式下单个包的字节上限。无分隔符的对端不能无限
// 撑大 streambuf；超过此值主动关闭会话（net::error::message_size）。
// 注意这是"单包"上限，不是"缓冲区总量"上限——get 区里已匹配的包
// 加上尾部溢出字节总量可能略大于此值（asio 按 64 KiB 粒度增长）。
constexpr std::size_t kMaxPacketBytes = 16 * 1024 * 1024; // 16 MiB

// 修复 STATEINV-002：on_data 返回 0（半包）后延迟重读的间隔。
// 5ms 足够让正常半包场景（对端继续发送）在下一次重读时拿到完整包，
// 同时封死"对端无新数据 + 回调恒返回 0"的忙循环。
constexpr int kHalfPacketResumeDelayMs = 5;

} // namespace

std::uint64_t Session::next_id() {
    return g_next_session_id.fetch_add(1);
}

struct Session::Impl {
    Impl(net::io_context& io, const std::shared_ptr<SessionManager>& mgr,
         const socket_options& opts, const tls_config& tls)
        : io_(io), mgr_(mgr), opts_(opts), tls_(tls), owner_ref_(nullptr) {}

    net::io_context& io_;
    // 串行化说明（替代原先的每会话 strand）：
    // Session 的每个异步操作都绑定在这一个 io_context 上——socket 在
    // 创建时就用它构造（服务端见 Server::Impl::do_accept，客户端见
    // Client::Impl::do_connect），定时器也用它——而 io_context_pool 保证
    // 每个 io_context 只由一个工作线程运行（见 io_context_pool.hpp 的
    // INVARIANT）。asio 在运行 io_context 的线程上派发 completion
    // handler，因此一个会话的所有读/写/定时器回调本来就在那一个线程上
    // 串行执行，不需要 strand，也不需要再 post 回自己切一次线程。
    // 切勿在多个线程上 run 同一个 io_context，除非在这里重新引入 strand
    //（或等效的串行化机制）。
    std::weak_ptr<SessionManager> mgr_; // 未被管理时为空（客户端侧）
    socket_options opts_;
    tls_config tls_;
    bool tls_client_role_ = false; // 通过 Session::set_tls_client_role 设置
    Session* owner_ref_; // 回指指针，由 Session 构造路径设置一次

    std::unique_ptr<detail::Transport> transport_;
    std::unique_ptr<streambuf> buf_;

    std::atomic<SessionState> state_{SessionState::Disconnected};
    std::atomic<void*> user_data_{nullptr};
    std::atomic<bool> reading_{false};
    std::weak_ptr<Session> weak_self_; // 由 attach_socket()/start() 设置

    session_data_callback on_data_;
    matcher_fn matcher_;
    std::function<void(const error_code&)> on_closed_;
    // 修复 LOGIC-019：closed_notified 此前是普通 bool，notify_closed 的
    // check-then-set 在存在非 io 线程关闭路径时构成竞态（可能触发
    // on_closed 两次，违反 session.hpp:90 的"恰好一次"契约）。改为
    // atomic 并用 exchange 做原子 test-and-set。
    std::atomic<bool> closed_notified_{false};

    // ---- 异步发送队列（线程安全入口）----
    std::mutex send_mutex_;
    std::deque<std::string> send_queue_;
    // `writing` = "有一次排空在途"：已经 kick 出去但还没跑的 do_write，
    // 或者正在等 completion 的那次 async_write。用 atomic 是因为它也会被
    // 不持有 send_mutex 的路径清除（do_write 的提前返回、写错误）。
    //
    // 为什么不能用"队列是否为空"代替：从 do_write 直接把队首当缓冲区写
    // 之后，**飞行中的那条消息仍留在队首**，于是"队列非空"同时表示
    // "有一条正在写"和"有待写的消息"，两者无法区分。任何多出来的一次
    // do_write 都只会再次取到同一个队首、对同一块缓冲区发起第二次
    // async_write —— 对端收到重复字节，且两次写交错会撕裂消息。而"多出
    // 来的一次"是真实存在的：send() 的 kick 在跨线程调用时是 post，队首
    // 状态在它跑之前还会变化；启动失败的重试 post 也可能与 send() 的
    // kick 撞在一起。
    //
    // 想只靠队列判断，就必须把飞行中的消息移出队列（回到 shared_ptr 或
    // 单独 in_flight 成员保存），那等于把"逐消息分配"的收益还回去，而且
    // "排空已调度但还没跑"这个窗口仍然需要一个标志来兜住。
    std::atomic<bool> writing_{false};

    // 流模式下单次读的块大小（见 Session::set_read_chunk）。用 atomic：
    // setter 可从任意线程调用，attach_socket / transport 在 io 线程读取。
    std::atomic<std::size_t> read_chunk_{detail::kDefaultReadChunk};

    // ---- 定时器 ----
    std::unique_ptr<net::steady_timer> recv_timer_;
    std::unique_ptr<net::steady_timer> hb_timer_;
    // 修复 STATEINV-002：半包（on_data 返回 0）后延迟重读用的 timer。
    // 必须是成员（不能是栈上局部），否则 async_wait 挂起后函数返回、
    // timer 析构会取消挂起的等待。
    std::unique_ptr<net::steady_timer> resume_timer_;
    std::atomic<int> recv_timeout_ms_{0};
    std::atomic<int> hb_interval_ms_{0};
    // 修复 RACE-001（方案 A）：hb_content 的写入（set_heartbeat）通过
    // post 到会话 io 线程完成，读取（hb_fire）也在 io 线程，二者串行，
    // 因此无需互斥。heartbeat_content() 作为任意线程可调的 public
    // getter，读的是下方受 mutex 保护的快照（修复 F3）。
    std::string hb_content_;
    // 修复 F3：getter 可从任意线程调用，不能无锁读 io 线程独占的
    // hb_content。写入方（io 线程）在更新 hb_content 后同步刷新此快照；
    // getter 只读快照，不阻塞 hb_fire 的无锁路径。
    mutable std::mutex hb_snapshot_mutex_;
    std::string hb_content_snapshot_;

    // ---- streambuf 收缩策略（设计文档 3.4）----
    std::size_t shrink_threshold_ = kDefaultShrinkThreshold;
    int shrink_below_count_ = kDefaultShrinkBelowCount;
    bool saw_big_message_ = false;
    int below_streak_ = 0;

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
    d_->owner_ref_ = this;
}

Session::~Session() = default;

void Session::attach_socket(net::ip::tcp::socket&& socket) {
    d_->weak_self_ = weak_from_this();
#ifndef NDEBUG
    // 调试期校验（约束见 session.hpp）：socket 必须绑定在本会话的
    // io_context 上。asio 的执行上下文在 I/O 对象构造时固化，move 不会
    // 换绑；传进来一个绑在别处的 socket，它的反应堆注册和 completion
    // 派发都会留在那个上下文里，会话的串行化前提随之失效。
    assert(static_cast<const void*>(&socket.get_executor().context()) ==
           static_cast<const void*>(&d_->io_));
#endif
    // 修复 ERR-002：socket_options::apply 的返回值此前被丢弃，TCP_NODELAY
    // / SO_KEEPALIVE 设置失败会被静默忽略。现在记录日志（不拒绝会话——
    // 这些是性能/保活优化，失败不应阻断连接，但必须可见）。
    if (!socket_options::apply(socket, d_->opts_))
        NETFW_LOG(LogLevel::Warn, "session " << id_
            << ": some socket options could not be applied");
#ifdef NETFW_HAS_TLS
    if (d_->tls_.enabled) {
        // 修复 LOGIC-014：默认使用库支持的最高版本（tlsv1_*，含 TLS 1.3），
        // 不再静默钉死 TLS 1.2。需要与只支持 1.2 的对端互操作时，
        // 显式设置 tls.pin_tls12 = true。
        auto method = d_->tls_.pin_tls12
            ? (d_->tls_client_role_ ? net::ssl::context::tlsv12_client
                                   : net::ssl::context::tlsv12_server)
            : (d_->tls_client_role_ ? net::ssl::context::tlsv1_client
                                   : net::ssl::context::tlsv1_server);
        auto ctx = d_->tls_.make_context(method);
        if (ctx) {
            d_->transport_ = detail::make_tls_transport(
                std::move(socket), std::move(ctx), d_->tls_client_role_);
        } else {
            NETFW_LOG(LogLevel::Error, "session " << id_
                << ": TLS context creation failed, closing session");
            // 修复 STATEINV-001：失败分支必须把会话驱动到终态并触发
            // on_closed 恰好一次（session.hpp:90 的契约）。此前只关
            // socket 就 return，会话停留在 Disconnected 且从不通知。
            error_code ec;
            socket.close(ec);
            d_->state_.store(SessionState::Closed, std::memory_order_release);
            d_->notify_closed(net::error::not_connected);
            return;
        }
    } else
#endif
    {
        d_->transport_ = detail::make_plain_transport(std::move(socket));
    }

    // 应用可能在 attach 之前设置的读取块大小（set_read_chunk 早于 transport
    // 建立时只写了原子变量）。
    if (d_->transport_)
        d_->transport_->set_read_chunk(
            d_->read_chunk_.load(std::memory_order_relaxed));

    d_->state_.store(SessionState::Connected, std::memory_order_release);
    NETFW_LOG(LogLevel::Info, "session " << id_ << " attached (tls="
        << (d_->transport_ && d_->transport_->is_tls() ? "yes" : "no") << ")");

    if (auto m = d_->mgr_.lock())
        m->add(shared_from_this());
}

void Session::start() {
    d_->weak_self_ = weak_from_this();
    auto weak = weak_from_this();
    // dispatch 而不是 post：从会话自己的 io 线程调用时（Server 的
    // setup_session、Client 的 on_connected_success 都是）直接就地执行，
    // 不再多绕一圈事件循环；从其他线程调用时行为与 post 相同。
    net::dispatch(d_->io_, [weak] {
        auto s = weak.lock();
        if (!s) return;
        auto* d = s->d_.get();
        bool expected = false;
        if (!d->reading_.compare_exchange_strong(expected, true))
            return; // 已经启动过
        if (d->state_.load(std::memory_order_acquire) == SessionState::Closed ||
            !d->transport_) {
            d->reading_.store(false);
            return;
        }
        if (!d->buf_)
            d->buf_ = std::make_unique<streambuf>();
        NETFW_LOG(LogLevel::Debug, "session " << s->id_ << " reading started");
        if (d->recv_timeout_ms_.load() > 0)
            d->arm_recv_timer();
        if (d->hb_interval_ms_.load() > 0)
            d->arm_hb_timer();
        d->do_read(*s);
    });
}

void Session::close() {
    auto weak = weak_from_this();
    // dispatch：已在 io 线程上（例如从 on_data / on_close 回调里关闭会话）
    // 就地关闭；其他线程调用时等价于 post，仍然安全。
    net::dispatch(d_->io_, [weak] {
        if (auto s = weak.lock())
            s->d_->close_internal(net::error::operation_aborted);
    });
}

void Session::async_handshake(std::function<void(const error_code&)> callback) {
    if (!d_->transport_) {
        if (callback) callback(net::error::not_connected);
        return;
    }
    d_->transport_->async_handshake(std::move(callback));
}

void Session::set_tls_client_role(bool as_client) {
    d_->tls_client_role_ = as_client;
}

void Session::send(std::string data) {
    auto* d = d_.get();
    if (d->state_.load(std::memory_order_acquire) != SessionState::Connected ||
        !d->transport_ || data.empty()) {
        if (!data.empty())
            NETFW_LOG(LogLevel::Debug, "session " << id_
                << " send dropped (not connected)");
        return;
    }
    bool kick = false;
    {
        std::lock_guard<std::mutex> lock(d->send_mutex_);
        // 把调用方的负载 move 进队列（右值调用方少一次拷贝；
        // 左值调用方的 `data` 本来就已经是一次拷贝）。
        d->send_queue_.emplace_back(std::move(data));
        if (!d->writing_) {
            d->writing_ = true;
            kick = true;
        }
    }
    if (kick) {
        // 与 buffer 重载相同的 weak_ptr 模式：投递出去的任务可能比
        // Session 活得久，绝不从其中持有强引用。
        // dispatch：从 io 线程上的回调里调用 send()（最常见的回声场景）
        // 时同步启动写，省掉一次事件循环往返。
        auto weak = weak_from_this();
        net::dispatch(d->io_, [weak] {
            if (auto s = weak.lock())
                s->d_->do_write(*s);
        });
    }
}

void Session::send(const std::uint8_t* data, std::size_t len) {
    auto* d = d_.get();
    if (d->state_.load(std::memory_order_acquire) != SessionState::Connected ||
        !d->transport_ || len == 0) {
        if (len > 0)
            NETFW_LOG(LogLevel::Debug, "session " << id_
                << " send dropped (not connected)");
        return;
    }
    bool kick = false;
    {
        std::lock_guard<std::mutex> lock(d->send_mutex_);
        d->send_queue_.emplace_back(reinterpret_cast<const char*>(data), len);
        if (!d->writing_) {
            d->writing_ = true;
            kick = true;
        }
    }
    if (kick) {
        // 同上：已在 io 线程上时直接开写，否则投递。
        auto weak = weak_from_this();
        net::dispatch(d->io_, [weak] {
            if (auto s = weak.lock())
                s->d_->do_write(*s);
        });
    }
}

void Session::set_on_data(session_data_callback callback) {
    d_->on_data_ = std::move(callback);
}

void Session::set_matcher(matcher_fn matcher) {
    d_->matcher_ = std::move(matcher);
}

void Session::set_on_closed(std::function<void(const error_code&)> callback) {
    d_->on_closed_ = std::move(callback);
}

SessionState Session::state() const {
    return d_->state_.load(std::memory_order_acquire);
}

bool Session::is_open() const {
    return state() == SessionState::Connected;
}

bool Session::is_tls() const {
    return d_->transport_ && d_->transport_->is_tls();
}

std::string Session::remote_ip() const {
    if (!d_->transport_) return {};
    try {
        return d_->transport_->socket().remote_endpoint().address().to_string();
    } catch (...) {
        return {};
    }
}

std::uint16_t Session::remote_port() const {
    if (!d_->transport_) return 0;
    try {
        return d_->transport_->socket().remote_endpoint().port();
    } catch (...) {
        return 0;
    }
}

std::string Session::local_ip() const {
    if (!d_->transport_) return {};
    try {
        return d_->transport_->socket().local_endpoint().address().to_string();
    } catch (...) {
        return {};
    }
}

std::uint16_t Session::local_port() const {
    if (!d_->transport_) return 0;
    try {
        return d_->transport_->socket().local_endpoint().port();
    } catch (...) {
        return 0;
    }
}

void* Session::user_data() const {
    return d_->user_data_.load();
}

void Session::set_user_data(void* data) {
    d_->user_data_.store(data);
}

void Session::set_read_chunk(std::size_t bytes) {
    bytes = detail::clamp_read_chunk(bytes);
    d_->read_chunk_.store(bytes, std::memory_order_relaxed);
    // transport 在 attach_socket 里创建，然后把 state 置为 Connected（release），
    // 所以这里用 acquire 读 state 之后再取 transport 是安全的——与 send()
    // 的发布/订阅模式相同。尚未 attach 时值只在原子变量里，attach_socket
    // 会负责应用。
    if (d_->state_.load(std::memory_order_acquire) == SessionState::Connected &&
        d_->transport_)
        d_->transport_->set_read_chunk(bytes);
}

std::size_t Session::read_chunk() const {
    return d_->read_chunk_.load(std::memory_order_relaxed);
}

void Session::set_recv_timeout(int millis) {
    d_->recv_timeout_ms_.store(millis);
    auto weak = weak_from_this();
    // 配置写入必须归位到 io 线程（timer 归它独占）；dispatch 让
    // 从 on_connect 之类的回调里调用时直接生效。
    net::dispatch(d_->io_, [weak, millis] {
        auto s = weak.lock();
        if (!s) return;
        auto* d = s->d_.get();
        if (millis <= 0) {
            detail::cancel_timer(d->recv_timer_);
            return;
        }
        if (d->state_.load(std::memory_order_acquire) == SessionState::Connected &&
            d->reading_.load()) {
            d->arm_recv_timer(); // 定时器由 arm_recv_timer 按需创建
        }
    });
}

int Session::recv_timeout() const {
    return d_->recv_timeout_ms_.load();
}

void Session::set_heartbeat(int millis, std::string content) {
    d_->hb_interval_ms_.store(millis);
    auto weak = weak_from_this();
    // 修复 RACE-001（方案 A）：hb_content 的写入也在 io 线程完成，
    // 与 hb_fire / heartbeat_content() 的读取串行，无需互斥。
    // dispatch 而非 post：从 on_connect 回调里设置心跳时就地生效。
    net::dispatch(d_->io_, [weak, millis, content = std::move(content)] {
        auto s = weak.lock();
        if (!s) return;
        auto* d = s->d_.get();
        d->hb_content_ = std::move(content);
        // 修复 F3：同步刷新快照，使任意线程调用的 getter 读到一致值。
        // 写入与 getter 都持锁；hb_fire 仍只读 io 线程独占的 hb_content。
        {
            std::lock_guard<std::mutex> lock(d->hb_snapshot_mutex_);
            d->hb_content_snapshot_ = d->hb_content_;
        }
        if (millis <= 0) {
            detail::cancel_timer(d->hb_timer_);
            return;
        }
        if (d->state_.load(std::memory_order_acquire) == SessionState::Connected &&
            d->reading_.load()) {
            d->arm_hb_timer(); // 定时器由 arm_hb_timer 按需创建
        }
    });
}

int Session::heartbeat_interval() const {
    return d_->hb_interval_ms_.load();
}

std::string Session::heartbeat_content() const {
    // 修复 F3：读快照（mutex 保护），可从任意线程安全调用。
    // hb_fire 的热路径仍走无锁的 hb_content，不受此锁影响。
    std::lock_guard<std::mutex> lock(d_->hb_snapshot_mutex_);
    return d_->hb_content_snapshot_;
}

void Session::set_shrink_policy(std::size_t threshold, int below_count) {
    // 修复 THREAD-001：shrink_threshold / shrink_below_count 是普通字段，
    // io 线程在 maybe_shrink 中每条消息都读。此前在调用者线程无同步写，
    // 构成数据竞争。改为归位到 io 线程写入（dispatch：已在 io 线程时
    // 就地写）。
    auto weak = weak_from_this();
    net::dispatch(d_->io_, [weak, threshold, below_count] {
        if (auto s = weak.lock()) {
            s->d_->shrink_threshold_ = threshold;
            s->d_->shrink_below_count_ = below_count;
        }
    });
}

// ---------------------------------------------------------------------------
// Impl 实现
// ---------------------------------------------------------------------------

void Session::Impl::do_read(Session& owner) {
    if (state_.load(std::memory_order_acquire) == SessionState::Closed ||
        !transport_ || !buf_)
        return;
    // 挂起的异步操作本身不会让 Session 保持存活：asio 会存储 completion
    // handler，但对拥有 stream/streambuf 的对象不持有任何引用。因此捕获
    // 一个 shared_ptr，使 Session（连同其 transport、ssl::stream 和 SSL
    // 对象）在整个操作期间保持存活。如果在读还在进行时销毁 Session，
    // IOCP 的完成回调会对已释放的 SSL 对象执行 SSL_read（use-after-free /
    // 访问违规）。
    auto self = owner.shared_from_this();
    // 不再 post 回 `io`：socket 在创建时就绑定了本会话的 io_context，
    // completion 本来就在本线程派发，这一跳纯属多余。asio 保证 handler
    // 不会在 async_read_some / async_read_until 的调用栈内被调用
    //（即使操作立即完成也是"等价于 post"），因此这里不会自我递归。
    //
    // 启动阶段不捕获异常：异步链路上没有 throw_error（错误一律走 handler
    // 的 error_code），唯一可能抛的是分配操作对象失败（bad_alloc）。那是
    // 进程级的内存枯竭，不做会话级处理——异常会展开到
    // io_context::run()，由 io_context_pool::run_context 记日志并继续。
    if (matcher_) {
        transport_->async_read_until(*buf_, matcher_,
            [self](const error_code& ec, std::size_t n) {
                self->d_->on_read_until_done(*self, ec, n);
            });
    } else {
        transport_->async_read_some(*buf_,
            [self](const error_code& ec, std::size_t n) {
                self->d_->on_read_some_done(*self, ec, n);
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
    buf_->commit(n);
    arm_recv_timer();

    // asio::streambuf 的 get 区是一块连续数组（见 Asio 文档），且 data()
    // 返回单段的 const_buffers_1，因此缓冲的字节可以直接交给回调——
    // 无需拷贝。
    // 修复 NULL-003：len == 0 时给回调一个有效的空指针而不是 nullptr
    // （回调可能把 ptr 交给 std::string(ptr, len) 或日志函数）。
    // 修复 SNPRINTF-001：on_data 的返回通道是 int32，len 是 size_t；
    // 超过 INT32_MAX 的 get 区在转换处静默截断，可能被下游解释为负数
    // （致命解码错误）。主动拒绝超限负载。
    static const std::uint8_t s_kEmptyByte = 0;
    const std::uint8_t* ptr = &s_kEmptyByte;
    const std::size_t len = buf_->size();
    if (len > 0) {
        auto bufs = buf_->data();
        ptr = net::buffer_cast<const std::uint8_t*>(bufs);
    }
    if (len > static_cast<std::size_t>(std::numeric_limits<std::int32_t>::max())) {
        NETFW_LOG(LogLevel::Error, "session " << owner.id_
            << " buffered data exceeds int32 limit (" << len << " bytes), "
            << "closing");
        close_internal(net::error::message_size);
        return;
    }

    std::int32_t ret;
    if (on_data_) {
        try {
            ret = on_data_(owner.shared_from_this(), ptr, len);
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
        buf_->consume(consume_n);
    maybe_shrink(len);

    // 修复 STATEINV-002：on_data 返回 0（半包契约，session.hpp:28）时
    // consume_n == 0，get 区字节保留。如果立刻重发 async_read_some，
    // 在"对端持续无新数据"的场景下（例如对端挂起、或回调实现有 bug
    // 始终返回 0），每次重发都会立即以 0 字节完成并再次触发回调——
    // 形成忙循环打满 io 线程。多连接并发时更严重：每个返回 0 的会话
    // 都占着一个挂起的 async_receive（fd / 内核资源耗尽类 DoS）。
    //
    // 正确语义：返回 0 = "数据不完整，等更多字节"。延迟一小段时间再
    // 重读：对端正常发送时（半包测试场景），新数据到达后重读立即拿到
    // 完整包，只增加一个延迟周期的耗时；对端无新数据时，重读被推迟，
    // 忙循环被封死，挂起的 async_receive 槽位也得到释放。
    //
    // 注意：resume_timer 必须是 Impl 成员而不是栈上局部——async_wait
    // 挂起后本函数即返回，局部 timer 析构会取消挂起的等待，导致永远
    // 不重读（半包数据卡死）。成员 timer 由 Impl 持有，close_internal
    // 中统一取消。
    if (consume_n == 0) {
        auto self = owner.shared_from_this();
        if (!resume_timer_) {
            resume_timer_ = detail::make_timer(io_);
            if (!resume_timer_)
                return; // 定时器不可用（OOM）：本轮不续读，不做会话级处理
        }
        // timer 建在 `io` 上，handler 本来就在本线程，直接续读。
        detail::arm_timer(*resume_timer_, kHalfPacketResumeDelayMs,
            [self](const error_code& tec) {
                if (tec)
                    return; // 已取消（会话关闭）
                if (self->d_->state_.load(std::memory_order_acquire) ==
                        SessionState::Closed ||
                    !self->d_->transport_ || !self->d_->buf_)
                    return;
                self->d_->do_read(*self);
            });
        return;
    }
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

    // 修复 OOBREAD-001：长度必须钳制到 get 区实际字节数。matched 来自
    // asio 报告的匹配长度，而 ptr 来自 buf->data()（get 区起点）；当
    // 上一轮 on_data 短消费/返回 0 留下残留字节、或 read_some 的 commit
    // 不完整时，[ptr, ptr+matched) 会越过已提交字节读到未初始化堆内存。
    // buf->size() 是让"指针起点"与"长度"在构造上一致的唯一手段。
    const std::size_t avail = buf_->size();
    if (matched > avail) {
        NETFW_LOG(LogLevel::Warn, "session " << owner.id_
            << " read_until matched " << matched << " > buffered " << avail
            << ", clamping (possible desync)");
        matched = avail;
    }
    // 修复 DOS-001：无分隔符的对端可无限撑大 streambuf。上限之外主动
    // 关闭会话，而不是让 asio 一直 prepare/grow。
    if (matched > kMaxPacketBytes) {
        NETFW_LOG(LogLevel::Error, "session " << owner.id_
            << " packet exceeds limit (" << matched << " > " << kMaxPacketBytes
            << "), closing");
        close_internal(net::error::message_size);
        return;
    }

    // asio::streambuf 的 get 区是一块连续数组，且 data() 返回单段的
    // const_buffers_1，因此已匹配的包可以直接交给回调——无需拷贝。
    // 修复 NULL-003：matched 钳制后仍可能为 0（avail==0 的防御路径），
    // 此时给回调一个有效的空指针而不是 nullptr。
    static const std::uint8_t s_kEmptyByte = 0;
    const std::uint8_t* ptr = &s_kEmptyByte;
    if (matched > 0) {
        auto bufs = buf_->data();
        ptr = net::buffer_cast<const std::uint8_t*>(bufs);
    }

    // 修复 SNPRINTF-001：on_data 的返回通道是 int32，len 是 size_t。
    // 超过 INT32_MAX 的负载在转换处静默截断，可能被下游解释为负数
    // （致命解码错误）。kMaxPacketBytes 已在上方拒绝超限包，这里再
    // 显式夹紧一次，保证 cast 永不出界。
    std::int32_t ret;
    if (on_data_) {
        try {
            ret = on_data_(owner.shared_from_this(), ptr,
                          std::min<std::size_t>(matched,
                              static_cast<std::size_t>(
                                  std::numeric_limits<std::int32_t>::max())));
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "session " << owner.id_
                << " on_data threw: " << e.what());
            ret = -1;
        } catch (...) {
            ret = -1;
        }
    } else {
        ret = static_cast<std::int32_t>(
            std::min<std::size_t>(matched,
                static_cast<std::size_t>(
                    std::numeric_limits<std::int32_t>::max())));
    }

    if (ret < 0) {
        NETFW_LOG(LogLevel::Warn, "session " << owner.id_
            << " closed by decode error (on_data < 0)");
        close_internal(net::error::invalid_argument);
        return;
    }

    // 包模式：消费整个已匹配的包（设计文档 3.3），然后继续读；尾部
    // 字节留给下一次匹配。注意与流模式不同：包模式下 on_data 的返回
    // 值不驱动消费长度（matcher 已经框定了一个完整包），消费的是
    // 钳制后的 matched，保持 ptr/len/consume 三者同源。
    buf_->consume(matched);
    maybe_shrink(matched);
    do_read(owner);
}

void Session::Impl::do_write(Session& owner) {
    if (state_.load(std::memory_order_acquire) == SessionState::Closed ||
        !transport_) {
        writing_ = false;
        return;
    }
    // 直接写发送队列的队首，不把消息搬出来，也不额外用 shared_ptr 保活。
    //
    // 依据：std::deque 在 push_back/push_front 时**不失效已有元素的引用和
    // 指针**（失效的只有迭代器，这是标准保证）。所以队首的地址在整个异步
    // 写期间都是稳定的：`send()` 在别的线程 push_back 不会让 out 悬垂。
    // 队首元素由 completion handler 弹掉，天然覆盖了"缓冲区必须活到
    // handler 被调用"的 asio 要求，不需要再分配一个 shared_ptr。
    //
    // 配套约束：任何清空队列的路径都必须留下队首（见 close_internal），
    // 否则会释放仍被飞行中的 async_write 引用的内存。
    const std::string* out = nullptr;
    {
        // 取 front() 要读容器内部状态，必须在锁内；取到之后只剩元素的
        // 读写（元素本身不会被并发修改），可以在锁外使用。
        std::lock_guard<std::mutex> lock(send_mutex_);
        if (send_queue_.empty()) {
            writing_ = false;
            return;
        }
        out = &send_queue_.front();
    }

    // 让整个写操作期间 Session 保持存活（理由见 do_read）：asio 只存
    // completion handler，不持有对象引用；handler 持有 self，~Session
    // 就不可能在写进行中发生，队列里的缓冲区也就不会被提前释放。
    auto self = owner.shared_from_this();

    // 启动阶段不捕获异常：异步链路上没有 throw_error（错误一律走 handler
    // 的 error_code），唯一可能抛的是分配 socket 操作对象失败（bad_alloc）。
    // 那是进程级的内存枯竭，不做会话级处理——异常会展开到
    // io_context::run()，由 io_context_pool::run_context 记日志并继续。
    transport_->async_write(
        net::const_buffer(out->data(), out->size()),
        // 写完成本来就派发在本会话的 io 线程上（socket 绑定该上下文），
        // 直接续走队列。asio 保证 handler 不会在 async_write 的调用
        // 栈内被调用，所以这里也不会递归。
        [self](const error_code& ec) {
            auto* d = self->d_.get();
            // 写结束（成功 / 失败 / 取消）才释放缓冲区：弹出队首。
            // close_internal 特意保留队首不 clear，正是为了这一刻。
            {
                std::lock_guard<std::mutex> lock(d->send_mutex_);
                if (!d->send_queue_.empty())
                    d->send_queue_.pop_front();
            }
            if (ec && ec != net::error::operation_aborted) {
                NETFW_LOG(LogLevel::Warn, "session " << self->id_
                    << " write error: " << ec.message());
                d->writing_ = false;
                d->close_internal(ec);
                return;
            }
            d->do_write(*self);
        });
}

void Session::Impl::close_internal(const error_code& ec) {
    if (state_.exchange(SessionState::Closed) == SessionState::Closed)
        return;
    NETFW_LOG(LogLevel::Info, "session closing: " << (ec ? ec.message()
                                                         : std::string("ok")));
    // 关闭路径不能因为取消失败而中断：下面还有 socket 关闭和 on_closed
    // 通知，漏掉任何一个都会让会话卡在 Closed 状态、泄漏且不上报。
    // cancel_timer 内部用错误码重载并忽略错误。
    detail::cancel_timer(recv_timer_);
    detail::cancel_timer(hb_timer_);
    detail::cancel_timer(resume_timer_);
    {
        std::lock_guard<std::mutex> lock(send_mutex_);
        // 队首可能正是飞行中 async_write 的缓冲区（见 do_write）：asio 要求
        // 缓冲区在 completion handler 被调用前一直有效，所以这里不能整队
        // clear()，只丢掉队首之后的消息，队首留给完成 handler 弹出。
        // writing 为真表示"有一次排空在路上或正在写"，保守地保留队首；
        // 若只是排空任务还没跑，多留一条消息到会话析构，无副作用。
        if (writing_ && !send_queue_.empty())
            send_queue_.erase(send_queue_.begin() + 1, send_queue_.end());
        else
            send_queue_.clear();
        writing_ = false;
    }
    if (transport_) {
        // 关闭 socket 以停止 IO 并取消挂起的操作，但不要在这里销毁
        // transport / streambuf。挂起的异步读或写可能仍引用它们，而
        // 其 completion handler（持有本 Session 的 shared_ptr）正是让
        // 它们保持存活的依据。它们在 ~Impl 中销毁——届时所有 handler
        // 都已排空完毕。
        transport_->shutdown_and_close();
    }
    notify_closed(ec);
}

void Session::Impl::notify_closed(const error_code& ec) {
    // 修复 LOGIC-019：原子 test-and-set，保证 on_closed 恰好触发一次。
    bool expected = false;
    if (!closed_notified_.compare_exchange_strong(expected, true))
        return;
    // 顺序：先摘除再通知。这样"管理器里只有活着的会话"在所有可观察点都
    // 成立——尤其是用户回调里：用户在 on_close 里遍历 sessions() 做统计/
    // 广播时不会撞见自己这个已关闭的会话；回调里若重入
    // close_session(id)，find() 已查不到，退化为 no-op，而不是把自己再
    // dispatch 一遍。
    // 反向顺序（先通知再摘除）唯一的好处是"回调期间管理器仍持有会话"，
    // 但这层保活由调用栈提供：close_internal 的每个入口都持有会话强引用
    //（do_read/do_write 的 self、close() 的 dispatch lambda、teardown 的
    // 局部 sess、close_all 的快照），所以 remove 不会在回调前析构会话。
    if (owner_ref_) {
        if (auto m = mgr_.lock())
            m->remove(owner_ref_->id_);
    }
    // 直接调用成员，不拷贝也不加锁：本函数运行在会话 io 线程上，而
    // on_closed 由属主在会话开始收发之前一次性设置（Server 在
    // setup_session 里、Client 在 do_connect 里，都在同一个 io 线程），
    // 写与这里的读天然串行。约束见 session.hpp 的 set_on_closed 注释。
    if (on_closed_) {
        try {
            on_closed_(ec);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_closed threw: " << e.what());
        }
    }
}

void Session::Impl::arm_recv_timer() {
    const int ms = recv_timeout_ms_.load();
    if (ms <= 0)
        return;
    if (!recv_timer_) {
        recv_timer_ = detail::make_timer(io_);
        if (!recv_timer_)
            return; // 降级：本会话没有接收超时
    }
    auto weak = weak_self_;
    // 捕获 weak_self 而不是 `this`：已取消的 timer 仍会派发其 handler
    //（带 operation_aborted），该派发可能与 ~Impl 竞争。weak 守卫使迟到
    // 的触发变成 no-op。timer 建在 `io` 上，handler 本来就在本线程，
    // 直接处理即可。
    detail::arm_timer(*recv_timer_, ms, [weak](const error_code& ec) {
        if (ec)
            return; // 已取消 / 已关闭
        if (auto s = weak.lock())
            s->d_->on_recv_timeout();
    });
}

void Session::Impl::on_recv_timeout() {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected)
        return;
    NETFW_LOG(LogLevel::Info, "session recv timeout");
    close_internal(net::error::timed_out);
}

void Session::Impl::arm_hb_timer() {
    const int ms = hb_interval_ms_.load();
    if (ms <= 0)
        return;
    if (!hb_timer_) {
        hb_timer_ = detail::make_timer(io_);
        if (!hb_timer_)
            return; // 降级：本会话没有心跳
    }
    auto weak = weak_self_;
    // 捕获 weak_self 而非 `this`——见 arm_recv_timer()。
    detail::arm_timer(*hb_timer_, ms, [weak](const error_code& ec) {
        if (ec)
            return;
        if (auto s = weak.lock())
            s->d_->hb_fire();
    });
}

void Session::Impl::hb_fire() {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected)
        return;
    if (hb_interval_ms_.load() <= 0 || !owner_ref_)
        return;
    // 只在发送队列空闲时发心跳：队列里还有业务数据（含正在写的那条，它
    // 留在队首，见 do_write）时跳过这一轮，免得心跳挤在业务报文之间抢
    // 带宽/打断对端的报文流。
    // 队列非空本身说明链路有流量，对端不会因为静默而超时；下一次心跳照
    // 常按原间隔重挂，所以跳过不会让心跳停摆。
    bool idle = false;
    {
        std::lock_guard<std::mutex> lock(send_mutex_);
        idle = send_queue_.empty();
    }
    // 拷贝：hb_content 是未来每一次心跳的持久模板；send(std::string)
    // 按值接收负载，所以这里必须传左值拷贝（move 会耗尽心跳内容）。
    // 修复 RACE-001（方案 A）：写入（set_heartbeat 的 post lambda）与
    // 本读取都在 io 线程串行，直接无锁拷贝。
    // 这里"检查空队列 → send()"之间没有持锁：若此时别的线程刚好入队，
    // 心跳会被追加到队尾（send 只会 emplace_back），顺序仍然正确。
    if (idle)
        owner_ref_->send(hb_content_);
    arm_hb_timer(); // 串联下一次心跳
}

void Session::Impl::maybe_shrink(std::size_t delivered) {
    if (shrink_threshold_ == 0 || shrink_below_count_ <= 0)
        return;
    if (delivered >= shrink_threshold_) {
        saw_big_message_ = true;
        below_streak_ = 0;
        return;
    }
    if (!saw_big_message_)
        return;
    if (++below_streak_ < shrink_below_count_)
        return;
    below_streak_ = 0;
    saw_big_message_ = false;
    if (!buf_ || buf_->size() != 0)
        return; // 还有残留数据；保留分配
    buf_ = std::make_unique<streambuf>();
    NETFW_LOG(LogLevel::Info, "session streambuf shrunk after "
        << shrink_below_count_ << " small messages");
}

} // namespace netfw