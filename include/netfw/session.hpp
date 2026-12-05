// netfw/session.hpp - unified Session model (design doc 2 & 3)
#pragma once

#include "netfw/compat.hpp"
#include "netfw/socket_options.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <string>

namespace netfw {

class SessionManager;

enum class SessionState {
    Disconnected, // created, not yet established
    Connecting,   // TCP connect / TLS handshake in progress
    Connected,    // business-ready
    Closed        // terminal state
};

class Session;
using session_ptr = std::shared_ptr<Session>;

// Server-side data callback (design doc 3.1). Return value semantics:
//   > 0 : processed N bytes, framework consumes N bytes from the streambuf
//   == 0: incomplete data (half packet), keep buffered, read more
//   < 0 : fatal error, framework closes this session
using session_data_callback =
    std::function<std::int32_t(const session_ptr&, const std::uint8_t*, std::size_t)>;

// Client-side data callback (same semantics, no session argument).
using client_data_callback =
    std::function<std::int32_t(const std::uint8_t*, std::size_t)>;

// The single object representing both a client connection and a server
// session. All internal read/write/timer work is serialized on a strand
// bound to one io_context (design doc 7.1). send() may be called from any
// thread; it enqueues into an async send queue.
class Session : public std::enable_shared_from_this<Session> {
public:
    // `tls` selects the transport; `mgr` (optional; empty for client
    // sessions) registers the session for management (server side). The
    // session holds the manager weakly, so a session never extends the
    // manager's lifetime and closing one after the server is gone is safe.
    Session(net::io_context& io, const std::shared_ptr<SessionManager>& mgr,
            const socket_options& opts, const tls_config& tls);
    ~Session();

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    // ---- lifecycle -------------------------------------------------------
    // Attach an already accepted socket (server side) or open+connect is
    // handled by Client for the client side.
    void attach_socket(net::ip::tcp::socket&& socket);

    // Start the receive loop and timers (recv-timeout / heartbeat).
    void start();

    // Actively close the connection; cancels all pending async operations.
    // Triggers the on-closed notification exactly once.
    void close();

    // TLS handshake (server side drives this after on_accept; client drives
    // it after TCP connect). No-op with success callback when not TLS.
    void async_handshake(std::function<void(const error_code&)> callback);

    // Mark the session as the TLS client side (context/handshake role).
    // Must be called before attach_socket() when TLS is enabled. The server
    // side keeps the default (false).
    void set_tls_client_role(bool as_client);

    // ---- data ------------------------------------------------------------
    void send(const std::string& data);
    void send(const std::uint8_t* data, std::size_t len);

    // Decode callbacks (design doc 3).
    // Server signature receives the session; client wraps it ignoring the
    // session argument.
    void set_on_data(session_data_callback callback);

    // Packet mode: when a matcher is set the framework only delivers data
    // once the matcher reports a complete packet (design doc 3.3 mode 2).
    void set_matcher(matcher_fn matcher);

    // Invoked exactly once when the session finally closes (owner hook).
    void set_on_closed(std::function<void(const error_code&)> callback);

    // ---- info ------------------------------------------------------------
    std::uint64_t id() const { return id_; }
    SessionState state() const;
    bool is_open() const;
    bool is_tls() const;

    std::string remote_ip() const;
    std::uint16_t remote_port() const;
    std::string local_ip() const;
    std::uint16_t local_port() const;

    void* user_data() const;
    void set_user_data(void* data);

    // ---- per-session tuning (design doc 5.3) ------------------------------
    // Receive timeout in milliseconds; 0 disables. Fires close with
    // net::error::timed_out when no data arrives within the window.
    void set_recv_timeout(int millis);
    int  recv_timeout() const;

    // Heartbeat: send `content` every `millis` milliseconds. 0 disables.
    void set_heartbeat(int millis, std::string content);
    int  heartbeat_interval() const;
    std::string heartbeat_content() const;

    // streambuf memory shrink policy (design doc 3.4): after a message of at
    // least `threshold` bytes was delivered, if `below_count` consecutive
    // messages stay below the threshold the internal buffer is released.
    void set_shrink_policy(std::size_t threshold, int below_count);

    // Session id used by SessionManager.
    static std::uint64_t next_id();

private:
    struct Impl;
    std::unique_ptr<Impl> d_;

    std::uint64_t id_;
};

} // namespace netfw