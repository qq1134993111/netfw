// netfw/session.cpp - Session implementation (design doc 2 & 3)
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
        : io(io), strand(io), mgr(mgr), opts(opts), tls(tls), owner_ref(nullptr) {}

    net::io_context& io;
    // All internal read/write/timer state mutations are serialized here
    // (design doc 7.1). External callers enter via posted tasks.
    net::io_context::strand strand;
    std::weak_ptr<SessionManager> mgr; // empty when not managed (client side)
    socket_options opts;
    tls_config tls;
    bool tls_client_role = false; // set via Session::set_tls_client_role
    Session* owner_ref; // back pointer, set once by Session ctor path

    std::unique_ptr<detail::Transport> transport;
    std::unique_ptr<streambuf> buf;
    std::string deliver_scratch;

    std::atomic<SessionState> state{SessionState::Disconnected};
    std::atomic<void*> user_data{nullptr};
    std::atomic<bool> reading{false};
    std::weak_ptr<Session> weak_self; // set by attach_socket()/start()

    session_data_callback on_data;
    matcher_fn matcher;
    std::function<void(const error_code&)> on_closed;
    bool closed_notified = false;

    // ---- async send queue (thread-safe entry) ----
    std::mutex send_mutex;
    std::deque<std::string> send_queue;
    // Atomic: `writing` is also cleared from do_write paths that run without
    // holding send_mutex (close-during-write / write-error), while send()
    // touches it from arbitrary user threads under the mutex.
    std::atomic<bool> writing{false};

    // ---- timers ----
    std::unique_ptr<net::steady_timer> recv_timer;
    std::unique_ptr<net::steady_timer> hb_timer;
    std::atomic<int> recv_timeout_ms{0};
    std::atomic<int> hb_interval_ms{0};
    std::string hb_content;

    // ---- streambuf shrink policy (design doc 3.4) ----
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
// Session public API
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
            // Degrade: close the socket, session will be treated as failed.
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
    net::post(d_->strand, [weak] {
        auto s = weak.lock();
        if (!s) return;
        auto* d = s->d_.get();
        bool expected = false;
        if (!d->reading.compare_exchange_strong(expected, true))
            return; // already started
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
    net::post(d_->strand, [weak] {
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

void Session::send(const std::string& data) {
    send(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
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
        net::post(d->strand, [weak] {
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
    net::post(d_->strand, [weak, millis] {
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
    net::post(d_->strand, [weak, millis] {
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
// Impl
// ---------------------------------------------------------------------------

void Session::Impl::do_read(Session& owner) {
    if (state.load(std::memory_order_acquire) == SessionState::Closed ||
        !transport || !buf)
        return;
    // The pending async operation does NOT keep the Session alive on its own:
    // asio stores the completion handler but owns no reference to the object
    // that owns the stream/streambuf. Capture a shared_ptr so the Session
    // (and therefore its transport, ssl::stream and SSL object) stays alive
    // for the whole lifetime of the operation. Destroying the Session while a
    // read is still in flight would make the IOCP completion run SSL_read on a
    // freed SSL object (use-after-free / access violation).
    auto self = owner.shared_from_this();
    auto strand_copy = strand; // safe: refers to the io_context, not Impl
    if (matcher) {
        transport->async_read_until(*buf, matcher,
            [self, strand_copy](const error_code& ec, std::size_t n) {
                net::post(strand_copy, [self, ec, n] {
                    self->d_->on_read_until_done(*self, ec, n);
                });
            });
    } else {
        transport->async_read_some(*buf,
            [self, strand_copy](const error_code& ec, std::size_t n) {
                net::post(strand_copy, [self, ec, n] {
                    self->d_->on_read_some_done(*self, ec, n);
                });
            });
    }
}

void Session::Impl::on_read_some_done(Session& owner, const error_code& ec,
                                      std::size_t n) {
    if (ec) {
        if (ec == net::error::operation_aborted)
            return; // cancelled while closing
        NETFW_LOG(LogLevel::Warn, "session " << owner.id_ << " read error: "
            << ec.message());
        close_internal(ec);
        return;
    }
    if (n == 0) {
        // Peer performed an ordered shutdown / EOF.
        close_internal(net::error::eof);
        return;
    }
    // async_read_some does not commit; move the freshly read bytes into the
    // get area so they become visible via buf->data().
    buf->commit(n);
    arm_recv_timer();

    // Build a contiguous view of the buffered data for the callback.
    const std::uint8_t* ptr = nullptr;
    const std::size_t len = buf->size();
    {
        auto bufs = buf->data();
        auto it = bufs.begin();
        if (it != bufs.end()) {
            ptr = net::buffer_cast<const std::uint8_t*>(*it);
            if (net::buffer_size(*it) != len) {
                // Multiple segments: snapshot into scratch buffer.
                deliver_scratch.clear();
                deliver_scratch.reserve(len);
                for (; it != bufs.end(); ++it)
                    deliver_scratch.append(
                        net::buffer_cast<const char*>(*it),
                        net::buffer_size(*it));
                ptr = reinterpret_cast<const std::uint8_t*>(
                    deliver_scratch.data());
            }
        }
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

    // Copy out the matched packet (contiguous delivery to the callback).
    deliver_scratch.clear();
    deliver_scratch.reserve(matched);
    std::size_t remaining = matched;
    for (auto segment : buf->data()) {
        const std::size_t seg = net::buffer_size(segment);
        const std::size_t take = std::min(seg, remaining);
        deliver_scratch.append(
            net::buffer_cast<const char*>(segment), take);
        remaining -= take;
        if (remaining == 0)
            break;
    }

    std::int32_t ret;
    if (on_data) {
        try {
            ret = on_data(owner.shared_from_this(),
                          reinterpret_cast<const std::uint8_t*>(
                              deliver_scratch.data()),
                          deliver_scratch.size());
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "session " << owner.id_
                << " on_data threw: " << e.what());
            ret = -1;
        } catch (...) {
            ret = -1;
        }
    } else {
        ret = static_cast<std::int32_t>(deliver_scratch.size());
    }

    if (ret < 0) {
        NETFW_LOG(LogLevel::Warn, "session " << owner.id_
            << " closed by decode error (on_data < 0)");
        close_internal(net::error::invalid_argument);
        return;
    }

    // Packet mode: consume the whole matched packet (design doc 3.3),
    // then keep reading; any trailing bytes stay for the next match.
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
    // The message must outlive the async write. asio does NOT keep the buffer
    // alive, so heap-allocate it via shared_ptr and capture that in the
    // completion handler (a plain local + std::move would dangle for SSO-sized
    // payloads once this function returns).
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

    // Keep the Session alive for the whole write (see do_read for rationale),
    // and keep `msg` alive too: asio references the buffer during the write.
    auto self = owner.shared_from_this();
    auto strand_copy = strand;
    transport->async_write(
        net::const_buffer(msg->data(), msg->size()),
        [self, strand_copy, msg](const error_code& ec) {
            net::post(strand_copy, [self, ec] {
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
        // Close the socket to stop I/O and cancel pending operations, but do
        // NOT destroy the transport / streambuf here. A pending async read or
        // write may still reference them, and its completion handler (which
        // holds a shared_ptr to this Session) is what keeps them alive. They
        // are destroyed in ~Impl, which runs once every handler has drained.
        transport->shutdown_and_close();
    }
    deliver_scratch.clear();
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
    recv_timer->cancel(); // drop the previous pending wait, if any
    recv_timer->expires_after(std::chrono::milliseconds(ms));
    auto weak = weak_self;
    auto strand_copy = strand;
    recv_timer->async_wait([weak, strand_copy](const error_code& ec) {
        if (ec)
            return; // cancelled / closed
        net::post(strand_copy, [weak] {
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
    auto strand_copy = strand;
    hb_timer->async_wait([weak, strand_copy](const error_code& ec) {
        if (ec)
            return;
        net::post(strand_copy, [weak] {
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
    owner_ref->send(hb_content);
    arm_hb_timer(); // chain the next beat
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
        return; // leftover data present; keep the allocation
    buf = std::make_unique<streambuf>();
    NETFW_LOG(LogLevel::Info, "session streambuf shrunk after "
        << shrink_below_count << " small messages");
}

} // namespace netfw