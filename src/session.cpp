// netfw/session.cpp - Session 实现（设计文档 2 与 3）
#include "netfw/session.hpp"

#include "netfw/detail/send_core.hpp"
#include "netfw/detail/transport.hpp"
#include "netfw/log.hpp"
#include "netfw/session_manager.hpp"

#include <atomic>
#include <cassert>
#include <limits>
#include <mutex>

namespace netfw {

namespace {

std::atomic<std::uint64_t> g_next_session_id{1};

} // namespace

std::uint64_t Session::next_id() {
    return g_next_session_id.fetch_add(1);
}

// ---------------------------------------------------------------------------
// Session 公共 API
// ---------------------------------------------------------------------------

Session::Session(net::io_context& io, const std::shared_ptr<SessionManager>& mgr,
                 const socket_options& opts, const tls_config& tls,
                 std::shared_ptr<detail::send_core> send_core)
    : io_(io), mgr_(mgr), opts_(opts), tls_(tls),
      id_(next_id()),
      send_core_(send_core ? std::move(send_core)
                           : std::make_shared<detail::send_core>()),
      recv_timeout_(io), heartbeat_(io) {
    // 组件的定时器 handler 只在 weak owner（本 Session）仍存活时才回调，
    // 因此这里捕获裸 this 是安全的；回调本身只在 io 线程执行。
    recv_timeout_.set_on_timeout([this] { on_recv_timeout(); });
    heartbeat_.set_on_tick([this] { on_heartbeat(); });
    read_loop_.set_data_handler(
        [this](const std::uint8_t* p, std::size_t n) { return handle_data(p, n); });
    read_loop_.set_close_handler(
        [this](const error_code& ec) { close_internal(ec); });
    read_loop_.set_activity_handler([this] { recv_timeout_.touch(); });
}

Session::~Session() { send_core_->detach(this); }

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
        transport_->set_read_chunk(read_loop_.read_chunk());

    // 绑定发送队列。kick 负责把 do_write 切回本会话的 io 线程；它可能在
    // Client::send() 的用户线程上被调用，所以必须 dispatch 而不是直接调用。
    auto weak = weak_from_this();
    send_core_->attach(this, [weak] {
        if (auto s = weak.lock())
            net::dispatch(s->io_, [s] { s->do_write(); });
    });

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
        NETFW_LOG(LogLevel::Debug, "session " << s->id_ << " reading started");
        s->recv_timeout_.bind(s->weak_self_);
        s->heartbeat_.bind(s->weak_self_);
        s->recv_timeout_.start();
        s->heartbeat_.start();
        if (!s->transport_) {
            s->reading_.store(false);
            return;
        }
        s->read_loop_.start(
            *s->transport_, std::shared_ptr<void>(s->shared_from_this()),
            s->id_);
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

bool Session::send(std::string data) {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected ||
        !transport_ || data.empty()) {
        if (!data.empty())
            NETFW_LOG(LogLevel::Debug, "session " << id_
                << " send dropped (not connected)");
        return false;
    }
    // 队列由 send_core 持有（Client 场景下跨连接复用），入队/kick 在核心内
    // 完成；Session 只负责"当前是否可写"的判断。
    if (!send_core_->enqueue(std::move(data))) {
        NETFW_LOG(LogLevel::Debug, "session " << id_
            << " send dropped (send queue detached)");
        return false;
    }
    return true;
}

bool Session::send(const std::uint8_t* data, std::size_t len) {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected ||
        !transport_ || len == 0) {
        if (len > 0)
            NETFW_LOG(LogLevel::Debug, "session " << id_
                << " send dropped (not connected)");
        return false;
    }
    if (!send_core_->enqueue(data, len)) {
        NETFW_LOG(LogLevel::Debug, "session " << id_
            << " send dropped (send queue detached)");
        return false;
    }
    return true;
}

void Session::set_on_data(session_data_callback callback) {
    on_data_ = std::move(callback);
}

void Session::set_matcher(matcher_fn matcher) {
    read_loop_.set_matcher(std::move(matcher));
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
    read_loop_.set_read_chunk(bytes);
    // transport 在 attach_socket 里创建，然后把 state 置为 Connected（release），
    // 所以这里用 acquire 读 state 之后再取 transport 是安全的——与 send()
    // 的发布/订阅模式相同。尚未 attach 时值只在组件里，attach_socket
    // 会负责应用。
    if (state_.load(std::memory_order_acquire) == SessionState::Connected &&
        transport_)
        transport_->set_read_chunk(bytes);
}

std::size_t Session::read_chunk() const {
    return read_loop_.read_chunk();
}

void Session::set_recv_timeout(int millis) {
    recv_timeout_.set_interval(millis);
    auto weak = weak_from_this();
    // 配置写入必须归位到 io 线程（timer 归它独占）；dispatch 让
    // 从 on_connect 之类的回调里调用时直接生效。
    net::dispatch(io_, [weak] {
        if (auto s = weak.lock())
            s->recv_timeout_.reload();
    });
}

int Session::recv_timeout() const {
    return recv_timeout_.interval();
}

void Session::set_heartbeat(int millis, std::string content) {
    heartbeat_.set_interval(millis);
    auto weak = weak_from_this();
    // hb_content 的写入在 io 线程完成，和心跳回调的读取串行，无需加锁。
    // dispatch 而非 post：从 on_connect 回调里设置心跳时就地生效。
    net::dispatch(io_, [weak, content = std::move(content)] {
        auto s = weak.lock();
        if (!s) return;
        s->hb_content_ = std::move(content);
        // 同步刷新快照：任意线程调用的 heartbeat_content() 读的是它。
        {
            std::lock_guard<std::mutex> lock(s->hb_snapshot_mutex_);
            s->hb_content_snapshot_ = s->hb_content_;
        }
        s->heartbeat_.reload();
    });
}

int Session::heartbeat_interval() const {
    return heartbeat_.interval();
}

std::string Session::heartbeat_content() const {
    // 任意线程可调：读快照，不碰心跳回调的无锁读取路径。
    std::lock_guard<std::mutex> lock(hb_snapshot_mutex_);
    return hb_content_snapshot_;
}

void Session::set_shrink_policy(std::size_t threshold, int below_count) {
    // 收缩状态由 io 线程在 maybe_shrink 中无锁读写，所以写入要归位到
    // io 线程（dispatch：已在 io 线程时就地写）。
    auto weak = weak_from_this();
    net::dispatch(io_, [weak, threshold, below_count] {
        if (auto s = weak.lock())
            s->read_loop_.set_shrink_policy(threshold, below_count);
    });
}

// ---------------------------------------------------------------------------
// 内部实现
// ---------------------------------------------------------------------------

std::int32_t Session::handle_data(const std::uint8_t* data, std::size_t len) {
    if (!on_data_)
        return static_cast<std::int32_t>(len);
    try {
        return on_data_(shared_from_this(), data, len);
    } catch (const std::exception& e) {
        NETFW_LOG(LogLevel::Error, "session " << id_
            << " on_data threw: " << e.what());
        return -1;
    } catch (...) {
        return -1;
    }
}

void Session::do_write() {
    if (state_.load(std::memory_order_acquire) == SessionState::Closed ||
        !transport_)
        return; // 已关闭（或已被新连接取代）的会话不碰共享队列

    // 把队首 move 到 write_buf_ 并从队列移除：完成回调里不再需要队列锁。
    // write_buf_ 是会话成员、地址稳定，asio 的 async_write 可以一直引用它。
    if (!send_core_->take_front(this, write_buf_))
        return;

    // handler 持有 self，保证写期间 Session（连同 write_buf_）不会析构。
    auto self = shared_from_this();
    transport_->async_write(
        net::const_buffer(write_buf_.data(), write_buf_.size()),
        [self](const error_code& ec) {
            if (ec && ec != net::error::operation_aborted) {
                NETFW_LOG(LogLevel::Warn, "session " << self->id_
                    << " write error: " << ec.message());
                self->close_internal(ec);
                return;
            }
            self->do_write(); // 继续排空（没有消息时 take_front 会复位状态）
        });
}

void Session::close_internal(const error_code& ec) {
    if (state_.exchange(SessionState::Closed) == SessionState::Closed)
        return;
    NETFW_LOG(LogLevel::Info, "session closing: " << (ec ? ec.message()
                                                         : std::string("ok")));
    // 取消失败不能中断关闭流程：后面还有 socket 关闭和 on_closed 通知。
    read_loop_.stop();
    recv_timeout_.stop();
    heartbeat_.stop();
    // 断开共享发送队列：未写消息立即丢弃；在飞消息已移入 write_buf_，
    // 由完成回调和 ~Session 负责释放。之后新连接可以 attach 同一个 core。
    send_core_->detach(this);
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

void Session::on_recv_timeout() {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected)
        return;
    NETFW_LOG(LogLevel::Info, "session recv timeout");
    close_internal(net::error::timed_out);
}

void Session::on_heartbeat() {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected)
        return;
    if (heartbeat_.interval() <= 0)
        return;
    // 只在发送队列空闲时发心跳：还有未写的业务数据就跳过这一轮，免得
    // 心跳挤在业务报文之间。队列非空本身说明链路有流量，对端不会因静默
    // 超时；下一次心跳照常重挂，跳过不会让它停摆。
    //（正在 async_write 的那条已经移出队列，因此它不会阻止心跳入队；
    // 心跳只会排在它之后发送，不会插到报文中间。）
    const bool idle = send_core_->empty();
    // 拷贝而不是 move：hb_content 是每次心跳的持久模板，move 会把它掏空。
    // 读取在 io 线程、与 set_heartbeat 的写入串行，无需加锁。
    // "检查空队列 → send()"之间不持锁：这期间别人的入队只会追加到队尾，
    // 顺序仍然正确。
    if (idle)
        send(hb_content_);
}

} // namespace netfw