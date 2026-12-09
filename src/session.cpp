// netfw/session.cpp - Session 实现（设计文档 2 与 3）
#include "netfw/session.hpp"

#include "netfw/detail/send_queue.hpp"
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

std::uint64_t Session::NextId() {
    return g_next_session_id.fetch_add(1);
}

// ---------------------------------------------------------------------------
// Session 公共 API
// ---------------------------------------------------------------------------

Session::Session(netfw::IoContext& io, const std::shared_ptr<SessionManager>& mgr,
                 const SocketOptions& opts, const TlsConfig& tls,
                 std::shared_ptr<detail::SendQueue> send_queue)
    : io_(io), mgr_(mgr), opts_(opts), tls_(tls),
      id_(NextId()),
      send_queue_(send_queue ? std::move(send_queue)
                           : std::make_shared<detail::SendQueue>()),
      write_pump_(send_queue_),
      recv_timeout_(io) {
    // 组件的定时器 handler 只在 weak owner（本 Session）仍存活时才回调，
    // 因此这里捕获裸 this 是安全的；回调本身只在 io 线程执行。
    recv_timeout_.SetOnTimeout([this] { OnRecvTimeout(); });
    heartbeat_.SetOnTick([this] { OnHeartbeat(); });
    write_pump_.SetOnError([this](const error_code& ec) {
        NETFW_LOG(LogLevel::Warn, "session " << id_
            << " Write error: " << ec.message());
        CloseInternal(ec);
    });
    read_loop_.SetDataHandler(
        [this](const std::uint8_t* p, std::size_t n) { return HandleData(p, n); });
    read_loop_.SetCloseHandler(
        [this](const error_code& ec) { CloseInternal(ec); });
    read_loop_.SetActivityHandler([this] { recv_timeout_.Touch(); });
}

Session::~Session() { send_queue_->Detach(this); }

void Session::AttachSocket(net::ip::tcp::socket&& socket) {
    weak_self_ = weak_from_this();
#ifndef NDEBUG
    // 调试期校验（约束见 session.hpp）：socket 必须绑定在本会话的
    // io_context 上。asio 的执行上下文在 I/O 对象构造时固化，move 不会
    // 换绑；传进来一个绑在别处的 socket，它的反应堆注册和 completion
    // 派发都会留在那个上下文里，会话的串行化前提随之失效。
#if defined(NETFW_BOOST_ASIO_162)
    assert(static_cast<const void*>(&socket.get_io_service()) ==
           static_cast<const void*>(&io_));
#else
    assert(static_cast<const void*>(&socket.get_executor().context()) ==
           static_cast<const void*>(&io_));
#endif
#endif
    // 选项失败不拒绝会话（它们只是性能/保活优化），但要留痕。
    if (!SocketOptions::Apply(socket, opts_))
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
        auto ctx = tls_.MakeContext(method);
        if (ctx) {
            transport_ = detail::MakeTlsTransport(
                std::move(socket), std::move(ctx), tls_client_role_);
        } else {
            NETFW_LOG(LogLevel::Error, "session " << id_
                << ": TLS context creation failed, closing session");
            // 失败也必须把会话驱动到终态并通知 on_closed（恰好一次），
            // 不能只关 socket 就返回。
            error_code ec;
            socket.close(ec);
            state_.store(SessionState::Closed, std::memory_order_release);
            NotifyClosed(net::error::not_connected);
            return;
        }
    } else
#endif
    {
        transport_ = detail::MakePlainTransport(std::move(socket));
    }

    // 应用可能在 Attach 之前设置的读取块大小（SetReadChunk 早于 transport
    // 建立时只写了原子变量）。
    if (transport_)
        transport_->SetReadChunk(read_loop_.ReadChunk());

    // 绑定发送队列。kick 负责把 WritePump 切回本会话的 io 线程；它可能在
    // Client::Send() 的用户线程上被调用，所以必须 dispatch 而不是直接调用。
    write_pump_.Attach(*transport_, this, weak_self_);
    auto weak = weak_from_this();
    send_queue_->Attach(this, [weak] {
        if (auto s = weak.lock())
            Dispatch(s->io_, [s] {
                s->write_pump_.Write(std::shared_ptr<void>(s));
            });
    });

    state_.store(SessionState::Connected, std::memory_order_release);
    NETFW_LOG(LogLevel::Info, "session " << id_ << " attached (tls="
        << (transport_ && transport_->IsTls() ? "yes" : "no") << ")");

    if (auto m = mgr_.lock())
        m->Add(shared_from_this());
}

void Session::Start() {
    weak_self_ = weak_from_this();
    auto weak = weak_from_this();
    // dispatch 而非 post：从会话自己的 io 线程调用时（Server/Client 的
    // 回调路径）就地执行，其他线程调用等价于 post。
    Dispatch(io_, [weak] {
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
        s->recv_timeout_.Bind(s->weak_self_);
        s->recv_timeout_.Start();
        s->heartbeat_.Start(s->io_, s->weak_self_);
        if (!s->transport_) {
            s->reading_.store(false);
            return;
        }
        s->read_loop_.Start(
            *s->transport_, std::shared_ptr<void>(s->shared_from_this()),
            s->id_);
    });
}

void Session::Close() {
    auto weak = weak_from_this();
    // dispatch：已在 io 线程上（例如从 on_data / on_close 回调里关闭会话）
    // 就地关闭；其他线程调用时等价于 post，仍然安全。
    Dispatch(io_, [weak] {
        if (auto s = weak.lock())
            s->CloseInternal(net::error::operation_aborted);
    });
}

void Session::AsyncHandshake(std::function<void(const error_code&)> callback) {
    if (!transport_) {
        if (callback) callback(net::error::not_connected);
        return;
    }
    transport_->AsyncHandshake(std::move(callback));
}

void Session::SetTlsClientRole(bool as_client) {
    tls_client_role_ = as_client;
}

bool Session::Send(std::string data) {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected ||
        !transport_ || data.empty()) {
        if (!data.empty())
            NETFW_LOG(LogLevel::Debug, "session " << id_
                << " Send dropped (not connected)");
        return false;
    }
    // 队列由 SendQueue 持有（Client 场景下跨连接复用），入队/kick 在核心内
    // 完成；Session 只负责"当前是否可写"的判断。
    if (!send_queue_->Enqueue(std::move(data))) {
        NETFW_LOG(LogLevel::Debug, "session " << id_
            << " Send dropped (Send queue detached)");
        return false;
    }
    return true;
}

bool Session::Send(const void* data, std::size_t len) {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected ||
        !transport_ || len == 0) {
        if (len > 0)
            NETFW_LOG(LogLevel::Debug, "session " << id_
                << " Send dropped (not connected)");
        return false;
    }
    if (!send_queue_->Enqueue(data, len)) {
        NETFW_LOG(LogLevel::Debug, "session " << id_
            << " Send dropped (Send queue detached)");
        return false;
    }
    return true;
}

void Session::SetOnData(session_data_callback callback) {
    on_data_ = std::move(callback);
}

void Session::SetMatcher(matcher_fn matcher) {
    read_loop_.SetMatcher(std::move(matcher));
}

void Session::SetOnClosed(std::function<void(const error_code&)> callback) {
    on_closed_ = std::move(callback);
}

SessionState Session::State() const {
    return state_.load(std::memory_order_acquire);
}

bool Session::IsOpen() const {
    return State() == SessionState::Connected;
}

bool Session::IsTls() const {
    return transport_ && transport_->IsTls();
}

std::string Session::RemoteIp() const {
    if (!transport_) return {};
    try {
        return transport_->Socket().remote_endpoint().address().to_string();
    } catch (...) {
        return {};
    }
}

std::uint16_t Session::RemotePort() const {
    if (!transport_) return 0;
    try {
        return transport_->Socket().remote_endpoint().port();
    } catch (...) {
        return 0;
    }
}

std::string Session::LocalIp() const {
    if (!transport_) return {};
    try {
        return transport_->Socket().local_endpoint().address().to_string();
    } catch (...) {
        return {};
    }
}

std::uint16_t Session::LocalPort() const {
    if (!transport_) return 0;
    try {
        return transport_->Socket().local_endpoint().port();
    } catch (...) {
        return 0;
    }
}

void* Session::UserData() const {
    return user_data_.load();
}

void Session::SetUserData(void* data) {
    user_data_.store(data);
}

void Session::SetReadChunk(std::size_t bytes) {
    bytes = detail::ClampReadChunk(bytes);
    read_loop_.SetReadChunk(bytes);
    // transport 在 AttachSocket 里创建，然后把 state 置为 Connected（release），
    // 所以这里用 acquire 读 state 之后再取 transport 是安全的——与 Send()
    // 的发布/订阅模式相同。尚未 Attach 时值只在组件里，AttachSocket
    // 会负责应用。
    if (state_.load(std::memory_order_acquire) == SessionState::Connected &&
        transport_)
        transport_->SetReadChunk(bytes);
}

std::size_t Session::ReadChunk() const {
    return read_loop_.ReadChunk();
}

void Session::SetRecvTimeout(int millis) {
    recv_timeout_.SetInterval(millis);
    auto weak = weak_from_this();
    // 配置写入必须归位到 io 线程（timer 归它独占）；dispatch 让
    // 从 on_connect 之类的回调里调用时直接生效。
    Dispatch(io_, [weak] {
        if (auto s = weak.lock())
            s->recv_timeout_.Reload();
    });
}

int Session::RecvTimeout() const {
    return recv_timeout_.Interval();
}

void Session::SetHeartbeat(int millis, std::string content) {
    heartbeat_.SetInterval(millis);
    auto weak = weak_from_this();
    // hb_content 的写入在 io 线程完成，和心跳回调的读取串行，无需加锁。
    // dispatch 而非 post：从 on_connect 回调里设置心跳时就地生效。
    Dispatch(io_, [weak, content = std::move(content)] {
        auto s = weak.lock();
        if (!s) return;
        s->hb_content_ = std::move(content);
        // 同步刷新快照：任意线程调用的 HeartbeatContent() 读的是它。
        {
            std::lock_guard<std::mutex> lock(s->hb_snapshot_mutex_);
            s->hb_content_snapshot_ = s->hb_content_;
        }
        s->heartbeat_.Reload();
    });
}

int Session::HeartbeatInterval() const {
    return heartbeat_.Interval();
}

std::string Session::HeartbeatContent() const {
    // 任意线程可调：读快照，不碰心跳回调的无锁读取路径。
    std::lock_guard<std::mutex> lock(hb_snapshot_mutex_);
    return hb_content_snapshot_;
}

void Session::SetShrinkPolicy(std::size_t Threshold, int BelowCount) {
    // 收缩状态由 io 线程在 MaybeShrink 中无锁读写，所以写入要归位到
    // io 线程（dispatch：已在 io 线程时就地写）。
    auto weak = weak_from_this();
    Dispatch(io_, [weak, Threshold, BelowCount] {
        if (auto s = weak.lock())
            s->read_loop_.SetShrinkPolicy(Threshold, BelowCount);
    });
}

// ---------------------------------------------------------------------------
// 内部实现
// ---------------------------------------------------------------------------

std::int32_t Session::HandleData(const std::uint8_t* data, std::size_t len) {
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

void Session::CloseInternal(const error_code& ec) {
    if (state_.exchange(SessionState::Closed) == SessionState::Closed)
        return;
    NETFW_LOG(LogLevel::Info, "session closing: " << (ec ? ec.message()
                                                         : std::string("ok")));
    // 取消失败不能中断关闭流程：后面还有 socket 关闭和 on_closed 通知。
    read_loop_.Stop();
    recv_timeout_.Stop();
    heartbeat_.Stop();
    // 断开共享发送队列：未写消息立即丢弃；在飞消息已移入 WritePump 的
    // 缓冲区，由完成回调和 ~Session 负责释放。之后新连接可以 Attach 同一
    // 个 core。
    write_pump_.Detach();
    send_queue_->Detach(this);
    if (transport_) {
        // 只关 socket、取消挂起的操作；transport / streambuf 留给 ~Session
        // 销毁——挂起的 handler 还引用它们，而 handler 持有 Session 的
        // shared_ptr，所以那时它们一定已经排空。
        transport_->ShutdownAndClose();
    }
    NotifyClosed(ec);
}

void Session::NotifyClosed(const error_code& ec) {
    // 原子 test-and-set：on_closed 恰好触发一次。
    bool expected = false;
    if (!closed_notified_.compare_exchange_strong(expected, true))
        return;
    // 先摘除再通知：用户回调里遍历 sessions() 时不会看到自己这个已关闭的
    // 会话，回调里重入 CloseSession(id) 也只会是 no-op。回调期间的保活由
    // 调用栈上的强引用提供（CloseInternal 的所有入口都持有会话）。
    if (auto m = mgr_.lock())
        m->Remove(id_);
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

void Session::OnRecvTimeout() {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected)
        return;
    NETFW_LOG(LogLevel::Info, "session recv timeout");
    CloseInternal(net::error::timed_out);
}

void Session::OnHeartbeat() {
    if (state_.load(std::memory_order_acquire) != SessionState::Connected)
        return;
    if (heartbeat_.Interval() <= 0)
        return;
    // 只在发送队列空闲时发心跳：还有未写的业务数据就跳过这一轮，免得
    // 心跳挤在业务报文之间。队列非空本身说明链路有流量，对端不会因静默
    // 超时；下一次心跳照常重挂，跳过不会让它停摆。
    //（正在 async_write 的那条已经移出队列，因此它不会阻止心跳入队；
    // 心跳只会排在它之后发送，不会插到报文中间。）
    const bool idle = send_queue_->Empty();
    // 拷贝而不是 move：hb_content 是每次心跳的持久模板，move 会把它掏空。
    // 读取在 io 线程、与 SetHeartbeat 的写入串行，无需加锁。
    // "检查空队列 → Send()"之间不持锁：这期间别人的入队只会追加到队尾，
    // 顺序仍然正确。
    if (idle)
        Send(hb_content_);
}

} // namespace netfw