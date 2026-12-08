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

// 包模式下单个包的上限：无分隔符的对端不能无限撑大 streambuf，超过就关闭
// 会话（message_size）。这是"单包"上限，不是缓冲区总量（get 区里已匹配的包
// 加上尾部溢出会略大于此值，asio 按 64 KiB 粒度增长）。
constexpr std::size_t kMaxPacketBytes = 16 * 1024 * 1024; // 16 MiB

} // namespace

std::uint64_t Session::next_id() {
    return g_next_session_id.fetch_add(1);
}

// ---------------------------------------------------------------------------
// Session 公共 API
// ---------------------------------------------------------------------------

Session::Session(net::io_context& io, const std::shared_ptr<SessionManager>& mgr,
                 const socket_options& opts, const tls_config& tls)
    : io_(io), mgr_(mgr), opts_(opts), tls_(tls),
      read_chunk_(detail::kDefaultReadChunk),
      id_(next_id()) {
}

Session::~Session() = default;

void Session::attach_socket(net::ip::tcp::socket&& socket) {
    weak_self_ = weak_from_this();
#ifndef NDEBUG
    // 调试期校验（约束见 session.hpp）：socket 必须绑定在本会话的
    // io_context 上。asio 的执行上下文在 I/O 对象构造时固化，move 不会
    // 换绑；传进来一个绑在别处的 socket，它的反应堆注册和 completion
    // 派发都会留在那个上下文里，会话的串行化前提随之失效。
    assert(static_cast<const void*>(&socket.get_executor().context()) ==
           static_cast<const void*>(&io_));
#endif
    // 选项失败不拒绝会话（它们只是性能/保活优化），但要留痕。
    if (!socket_options::apply(socket, opts_))
        NETFW_LOG(LogLevel::Warn, "session " << id_
            << ": some socket options could not be applied");
#ifdef NETFW_HAS_TLS
    if (tls_.enabled) {
        // 默认用库支持的最高版本（tlsv1_*，含 TLS 1.3）；需要和只支持
        // 1.2 的对端互操作时显式 pin_tls12。
        auto method = tls_.pin_tls12
            ? (tls_client_role_ ? net::ssl::context::tlsv12_client
                                   : net::ssl::context::tlsv12_server)
            : (tls_client_role_ ? net::ssl::context::tlsv1_client
                                   : net::ssl::context::tlsv1_server);
        auto ctx = tls_.make_context(method);
        if (ctx) {
            transport_ = detail::make_tls_transport(
                std::move(socket), std::move(ctx), tls_client_role_);
        } else {
            NETFW_LOG(LogLevel::Error, "session " << id_
                << ": TLS context creation failed, closing session");
            // 失败也必须把会话驱动到终态并通知 on_closed（恰好一次），
            // 不能只关 socket 就返回。
            error_code ec;
            socket.close(ec);
            state_.store(SessionState::Closed, std::memory_order_release);
            notify_closed(net::error::not_connected);
            return;
        }
    } else
#endif
    {
        transport_ = detail::make_plain_transport(std::move(socket));
    }

    // 应用可能在 attach 之前设置的读取块大小（set_read_chunk 早于 transport
    // 建立时只写了原子变量）。
    if (transport_)
        transport_->set_read_chunk(
            read_chunk_.load(std::memory_order_relaxed));

    state_.store(SessionState::Connected, std::memory_order_release);
    NETFW_LOG(LogLevel::Info, "session " << id_ << " attached (tls="
        << (transport_ && transport_->is_tls() ? "yes" : "no") << ")");

    if (auto m = mgr_.lock())
        m->add(shared_from_this());
}

void Session::start() {
    weak_self_ = weak_from_this();
    auto weak = weak_from_this();
    // dispatch 而非 post：从会话自己的 io 线程调用时（Server/Client 的
    // 回调路径）就地执行，其他线程调用等价于 post。
    net::dispatch(io_, [weak] {
        auto s = weak.lock();
        if (!s) return;
        bool expected = false;
        if (!s->reading_.compare_exchange_strong(expected, true))
            return; // 已经启动过
        if (s->state_.load(std::memory_order_acquire) == SessionState::Closed ||
            !s->transport_) {
            s->reading_.store(false);
            return;
        }
        if (!s->buf_)
            s->buf_ = std::make_unique<streambuf>();
        NETFW_LOG(LogLevel::Debug, "session " << s->id_ << " reading started");
        if (s->recv_timeout_ms_.load() > 0)
            s->arm_recv_timer();
        if (s->hb_interval_ms_.load() > 0)
            s->arm_hb_timer();
        s->do_read();
    });
}

void Session::close() {
    auto weak = weak_from_this();
    // dispatch：已在 io 线程上（例如从 on_data / on_close 回调里关闭会话）
    // 就地关闭；其他线程调用时等价于 post，仍然安全。
    net::dispatch(io_, [weak] {
        if (auto s = weak.lock())
            s->close_internal(net::error::operation_aborted);
    });
}

void Session::async_handshake(std::function<void(const error_code&)> callback) {
    if (!transport_) {
        if (callback) callback(net::error::not_connected);
        return;
    }
    transport_->async_handshake(std::move(callback));
}

void Session::set_tls_client_role(bool as_client) {
    tls_client_role_ = as_client;
}

void Session::send(std::string data) {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected ||
        !transport_ || data.empty()) {
        if (!data.empty())
            NETFW_LOG(LogLevel::Debug, "session " << id_
                << " send dropped (not connected)");
        return;
    }
    bool kick = false;
    {
        std::lock_guard<std::mutex> lock(send_mutex_);
        // 右值调用方的负载直接 move 进队列。
        send_queue_.emplace_back(std::move(data));
        if (!writing_) {
            writing_ = true;
            kick = true;
        }
    }
    if (kick) {
        // handler 只持弱引用（任务可能比 Session 活得久）；dispatch 让
        // io 线程上发起的 send() 直接开写，省一次事件循环往返。
        auto weak = weak_from_this();
        net::dispatch(io_, [weak] {
            if (auto s = weak.lock())
                s->do_write();
        });
    }
}

void Session::send(const std::uint8_t* data, std::size_t len) {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected ||
        !transport_ || len == 0) {
        if (len > 0)
            NETFW_LOG(LogLevel::Debug, "session " << id_
                << " send dropped (not connected)");
        return;
    }
    bool kick = false;
    {
        std::lock_guard<std::mutex> lock(send_mutex_);
        send_queue_.emplace_back(reinterpret_cast<const char*>(data), len);
        if (!writing_) {
            writing_ = true;
            kick = true;
        }
    }
    if (kick) {
        // 同上：已在 io 线程上时直接开写，否则投递。
        auto weak = weak_from_this();
        net::dispatch(io_, [weak] {
            if (auto s = weak.lock())
                s->do_write();
        });
    }
}

void Session::set_on_data(session_data_callback callback) {
    on_data_ = std::move(callback);
}

void Session::set_matcher(matcher_fn matcher) {
    matcher_ = std::move(matcher);
}

void Session::set_on_closed(std::function<void(const error_code&)> callback) {
    on_closed_ = std::move(callback);
}

SessionState Session::state() const {
    return state_.load(std::memory_order_acquire);
}

bool Session::is_open() const {
    return state() == SessionState::Connected;
}

bool Session::is_tls() const {
    return transport_ && transport_->is_tls();
}

std::string Session::remote_ip() const {
    if (!transport_) return {};
    try {
        return transport_->socket().remote_endpoint().address().to_string();
    } catch (...) {
        return {};
    }
}

std::uint16_t Session::remote_port() const {
    if (!transport_) return 0;
    try {
        return transport_->socket().remote_endpoint().port();
    } catch (...) {
        return 0;
    }
}

std::string Session::local_ip() const {
    if (!transport_) return {};
    try {
        return transport_->socket().local_endpoint().address().to_string();
    } catch (...) {
        return {};
    }
}

std::uint16_t Session::local_port() const {
    if (!transport_) return 0;
    try {
        return transport_->socket().local_endpoint().port();
    } catch (...) {
        return 0;
    }
}

void* Session::user_data() const {
    return user_data_.load();
}

void Session::set_user_data(void* data) {
    user_data_.store(data);
}

void Session::set_read_chunk(std::size_t bytes) {
    bytes = detail::clamp_read_chunk(bytes);
    read_chunk_.store(bytes, std::memory_order_relaxed);
    // transport 在 attach_socket 里创建，然后把 state 置为 Connected（release），
    // 所以这里用 acquire 读 state 之后再取 transport 是安全的——与 send()
    // 的发布/订阅模式相同。尚未 attach 时值只在原子变量里，attach_socket
    // 会负责应用。
    if (state_.load(std::memory_order_acquire) == SessionState::Connected &&
        transport_)
        transport_->set_read_chunk(bytes);
}

std::size_t Session::read_chunk() const {
    return read_chunk_.load(std::memory_order_relaxed);
}

void Session::set_recv_timeout(int millis) {
    recv_timeout_ms_.store(millis);
    auto weak = weak_from_this();
    // 配置写入必须归位到 io 线程（timer 归它独占）；dispatch 让
    // 从 on_connect 之类的回调里调用时直接生效。
    net::dispatch(io_, [weak, millis] {
        auto s = weak.lock();
        if (!s) return;
        if (millis <= 0) {
            detail::cancel_timer(s->recv_timer_);
            return;
        }
        if (s->state_.load(std::memory_order_acquire) == SessionState::Connected &&
            s->reading_.load()) {
            s->arm_recv_timer(); // 定时器由 arm_recv_timer 按需创建
        }
    });
}

int Session::recv_timeout() const {
    return recv_timeout_ms_.load();
}

void Session::set_heartbeat(int millis, std::string content) {
    hb_interval_ms_.store(millis);
    auto weak = weak_from_this();
    // hb_content 的写入在 io 线程完成，和 hb_fire 的读取串行，无需加锁。
    // dispatch 而非 post：从 on_connect 回调里设置心跳时就地生效。
    net::dispatch(io_, [weak, millis, content = std::move(content)] {
        auto s = weak.lock();
        if (!s) return;
        s->hb_content_ = std::move(content);
        // 同步刷新快照：任意线程调用的 heartbeat_content() 读的是它。
        {
            std::lock_guard<std::mutex> lock(s->hb_snapshot_mutex_);
            s->hb_content_snapshot_ = s->hb_content_;
        }
        if (millis <= 0) {
            detail::cancel_timer(s->hb_timer_);
            return;
        }
        if (s->state_.load(std::memory_order_acquire) == SessionState::Connected &&
            s->reading_.load()) {
            s->arm_hb_timer(); // 定时器由 arm_hb_timer 按需创建
        }
    });
}

int Session::heartbeat_interval() const {
    return hb_interval_ms_.load();
}

std::string Session::heartbeat_content() const {
    // 任意线程可调：读快照，不碰 hb_fire 的无锁读取路径。
    std::lock_guard<std::mutex> lock(hb_snapshot_mutex_);
    return hb_content_snapshot_;
}

void Session::set_shrink_policy(std::size_t threshold, int below_count) {
    // 两个字段由 io 线程在 maybe_shrink 中无锁读取，所以写入要归位到
    // io 线程（dispatch：已在 io 线程时就地写）。
    auto weak = weak_from_this();
    net::dispatch(io_, [weak, threshold, below_count] {
        if (auto s = weak.lock()) {
            s->shrink_threshold_ = threshold;
            s->shrink_below_count_ = below_count;
        }
    });
}

// ---------------------------------------------------------------------------
// 内部实现
// ---------------------------------------------------------------------------

void Session::do_read() {
    if (state_.load(std::memory_order_acquire) == SessionState::Closed ||
        !transport_ || !buf_)
        return;
    // 挂起的异步操作不会让 Session 保持存活，所以 handler 捕获 self，
    // 让 Session（连同 transport / ssl::stream / SSL 对象）活到操作结束。
    // 不必 post 回 io：socket 已绑定本会话的 io_context，completion 本来
    // 就在本线程派发；asio 也保证 handler 不会在 async_read 的调用栈内
    // 被调用，不会自我递归。
    //
    // 启动阶段不捕获异常：错误都走 handler 的 error_code，唯一可能抛的是
    // 分配操作对象失败（bad_alloc），按进程级内存枯竭处理——异常展开到
    // io_context::run()，由 io_context_pool 记日志后继续。
    auto self = shared_from_this();
    if (matcher_) {
        transport_->async_read_until(*buf_, matcher_,
            [self](const error_code& ec, std::size_t n) {
                self->on_read_until_done(ec, n);
            });
    } else {
        transport_->async_read_some(*buf_,
            [self](const error_code& ec, std::size_t n) {
                self->on_read_some_done(ec, n);
            });
    }
}

void Session::on_read_some_done(const error_code& ec, std::size_t n) {
    if (ec) {
        if (ec == net::error::operation_aborted)
            return; // 关闭过程中被取消
        NETFW_LOG(LogLevel::Warn, "session " << id_ << " read error: "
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

    // get 区连续，data() 是单段 const_buffers_1，可以直接交给回调，无需拷贝。
    // len == 0 时给回调一个有效的空指针（回调可能做 string(ptr, len)）。
    // on_data 的返回通道是 int32：超过 INT32_MAX 会被截断成负数（被当成
    // 解码错误），这里主动拒绝。
    static const std::uint8_t s_kEmptyByte = 0;
    const std::uint8_t* ptr = &s_kEmptyByte;
    const std::size_t len = buf_->size();
    if (len > 0) {
        auto bufs = buf_->data();
        ptr = net::buffer_cast<const std::uint8_t*>(bufs);
    }
    if (len > static_cast<std::size_t>(std::numeric_limits<std::int32_t>::max())) {
        NETFW_LOG(LogLevel::Error, "session " << id_
            << " buffered data exceeds int32 limit (" << len << " bytes), "
            << "closing");
        close_internal(net::error::message_size);
        return;
    }

    std::int32_t ret;
    if (on_data_) {
        try {
            ret = on_data_(shared_from_this(), ptr, len);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "session " << id_
                << " on_data threw: " << e.what());
            ret = -1;
        } catch (...) {
            ret = -1;
        }
    } else {
        ret = static_cast<std::int32_t>(len);
    }

    if (ret < 0) {
        NETFW_LOG(LogLevel::Warn, "session " << id_
            << " closed by decode error (on_data < 0)");
        close_internal(net::error::invalid_argument);
        return;
    }

    const std::size_t consume_n =
        ret > 0 ? std::min<std::size_t>(static_cast<std::size_t>(ret), len) : 0;
    if (consume_n > 0)
        buf_->consume(consume_n);
    maybe_shrink(len);

    // on_data 返回 0（半包）时不消费、保留 get 区数据，立刻继续读：
    // async_read_some 只在内核收到新字节时才完成，对端没有新数据就挂起，
    // 不会忙循环；有新数据时与保留的半包拼在一起再交给 on_data。
    do_read();
}

void Session::on_read_until_done(const error_code& ec, std::size_t matched) {
    if (ec) {
        if (ec == net::error::operation_aborted)
            return;
        if (ec == net::error::not_found) {
            NETFW_LOG(LogLevel::Error, "session " << id_
                << " matcher overflow: no complete packet within buffer limit");
            close_internal(ec);
            return;
        }
        NETFW_LOG(LogLevel::Warn, "session " << id_
            << " read error: " << ec.message());
        close_internal(ec);
        return;
    }
    if (matched == 0) {
        close_internal(net::error::eof);
        return;
    }
    arm_recv_timer();

    // matched 来自 asio，ptr 指向 get 区起点；钳制到 buf->size()，避免
    // 上一轮残留/短消费时 [ptr, ptr+matched) 越过已提交字节读到未初始化内存。
    const std::size_t avail = buf_->size();
    if (matched > avail) {
        NETFW_LOG(LogLevel::Warn, "session " << id_
            << " read_until matched " << matched << " > buffered " << avail
            << ", clamping (possible desync)");
        matched = avail;
    }
    // 无分隔符的对端可能无限撑大 streambuf；超过单包上限直接关闭。
    if (matched > kMaxPacketBytes) {
        NETFW_LOG(LogLevel::Error, "session " << id_
            << " packet exceeds limit (" << matched << " > " << kMaxPacketBytes
            << "), closing");
        close_internal(net::error::message_size);
        return;
    }

    // get 区连续、data() 为单段，已匹配的包可直接交给回调（无需拷贝）。
    // matched 仍可能为 0（avail==0 的防御路径），给回调一个有效空指针。
    static const std::uint8_t s_kEmptyByte = 0;
    const std::uint8_t* ptr = &s_kEmptyByte;
    if (matched > 0) {
        auto bufs = buf_->data();
        ptr = net::buffer_cast<const std::uint8_t*>(bufs);
    }

    // 返回通道是 int32：夹紧到 INT32_MAX，保证下面的 cast 不出界
    //（更大的包已在上面被 kMaxPacketBytes 拒绝）。
    std::int32_t ret;
    if (on_data_) {
        try {
            ret = on_data_(shared_from_this(), ptr,
                          std::min<std::size_t>(matched,
                              static_cast<std::size_t>(
                                  std::numeric_limits<std::int32_t>::max())));
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "session " << id_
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
        NETFW_LOG(LogLevel::Warn, "session " << id_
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
    do_read();
}

void Session::do_write() {
    if (state_.load(std::memory_order_acquire) == SessionState::Closed ||
        !transport_) {
        writing_ = false;
        return;
    }
    // 直接写队首，不搬出消息、也不额外用 shared_ptr 保活：deque 的
    // push_back/push_front 不失效已有元素的引用（标准保证），所以异步写
    // 期间队首地址稳定；队首由完成回调弹出，正好覆盖 asio "缓冲区必须
    // 活到 handler 被调用"的要求。
    // 配套约束：任何清队列的路径都必须留下队首（见 close_internal）。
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

    // handler 持有 self，保证写期间 Session 及其队列不会析构（同 do_read）。
    auto self = shared_from_this();

    // 同 do_read：启动阶段的 bad_alloc 交给 io_context::run() 处理。
    transport_->async_write(
        net::const_buffer(out->data(), out->size()),
        // 写完成本来就派发在本会话的 io 线程上（socket 绑定该上下文），
        // 直接续走队列。asio 保证 handler 不会在 async_write 的调用
        // 栈内被调用，所以这里也不会递归。
        [self](const error_code& ec) {
            // 写结束（成功 / 失败 / 取消）才释放缓冲区：弹出队首。
            // close_internal 特意保留队首不 clear，正是为了这一刻。
            {
                std::lock_guard<std::mutex> lock(self->send_mutex_);
                if (!self->send_queue_.empty())
                    self->send_queue_.pop_front();
            }
            if (ec && ec != net::error::operation_aborted) {
                NETFW_LOG(LogLevel::Warn, "session " << self->id_
                    << " write error: " << ec.message());
                self->writing_ = false;
                self->close_internal(ec);
                return;
            }
            self->do_write();
        });
}

void Session::close_internal(const error_code& ec) {
    if (state_.exchange(SessionState::Closed) == SessionState::Closed)
        return;
    NETFW_LOG(LogLevel::Info, "session closing: " << (ec ? ec.message()
                                                         : std::string("ok")));
    // 取消失败不能中断关闭流程：后面还有 socket 关闭和 on_closed 通知。
    detail::cancel_timer(recv_timer_);
    detail::cancel_timer(hb_timer_);
    {
        std::lock_guard<std::mutex> lock(send_mutex_);
        // 队首可能正在被 async_write 引用，必须留给完成回调弹出；这里只
        // 丢掉它之后的消息。writing_ 为真只表示"排空在路上或正在写"，
        // 保守保留一条到会话析构没有副作用。
        if (writing_ && !send_queue_.empty())
            send_queue_.erase(send_queue_.begin() + 1, send_queue_.end());
        else
            send_queue_.clear();
        writing_ = false;
    }
    if (transport_) {
        // 只关 socket、取消挂起的操作；transport / streambuf 留给 ~Session
        // 销毁——挂起的 handler 还引用它们，而 handler 持有 Session 的
        // shared_ptr，所以那时它们一定已经排空。
        transport_->shutdown_and_close();
    }
    notify_closed(ec);
}

void Session::notify_closed(const error_code& ec) {
    // 原子 test-and-set：on_closed 恰好触发一次。
    bool expected = false;
    if (!closed_notified_.compare_exchange_strong(expected, true))
        return;
    // 先摘除再通知：用户回调里遍历 sessions() 时不会看到自己这个已关闭的
    // 会话，回调里重入 close_session(id) 也只会是 no-op。回调期间的保活由
    // 调用栈上的强引用提供（close_internal 的所有入口都持有会话）。
    if (auto m = mgr_.lock())
        m->remove(id_);
    // 直接调用成员、不加锁：本函数在会话 io 线程上，on_closed 由属主在
    // 开始收发前一次性设置（约束见 session.hpp）。
    if (on_closed_) {
        try {
            on_closed_(ec);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "on_closed threw: " << e.what());
        }
    }
}

void Session::arm_recv_timer() {
    const int ms = recv_timeout_ms_.load();
    if (ms <= 0)
        return;
    if (!recv_timer_) {
        recv_timer_ = detail::make_timer(io_);
        if (!recv_timer_)
            return; // 降级：本会话没有接收超时
    }
    // handler 用弱引用：已取消的定时器仍会派发一次（operation_aborted），
    // 那次派发可能与 ~Session 竞争，weak 让它安全地变成 no-op。
    auto weak = weak_self_;
    detail::arm_timer(*recv_timer_, ms, [weak](const error_code& ec) {
        if (ec)
            return; // 已取消 / 已关闭
        if (auto s = weak.lock())
            s->on_recv_timeout();
    });
}

void Session::on_recv_timeout() {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected)
        return;
    NETFW_LOG(LogLevel::Info, "session recv timeout");
    close_internal(net::error::timed_out);
}

void Session::arm_hb_timer() {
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
            s->hb_fire();
    });
}

void Session::hb_fire() {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected)
        return;
    if (hb_interval_ms_.load() <= 0)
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
    // 拷贝而不是 move：hb_content 是每次心跳的持久模板，move 会把它掏空。
    // 读取在 io 线程、与 set_heartbeat 的写入串行，无需加锁。
    // "检查空队列 → send()"之间不持锁：这期间别人的入队只会追加到队尾，
    // 顺序仍然正确。
    if (idle)
        send(hb_content_);
    arm_hb_timer(); // 串联下一次心跳
}

void Session::maybe_shrink(std::size_t delivered) {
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
    // 收缩前的容量就是这一轮的峰值分配；新 buffer 只保留 asio 的初始
    // 预留容量，之后按需增长。
    const std::size_t old_capacity = buf_->capacity();
    buf_ = std::make_unique<streambuf>();
    NETFW_LOG(LogLevel::Info, "session " << id_
        << " streambuf shrunk: shrink_threshold=" << shrink_threshold_
        << ", shrink_below_count=" << shrink_below_count_
        << ", capacity " << old_capacity << " -> " << buf_->capacity()
        << " bytes");
}

} // namespace netfw