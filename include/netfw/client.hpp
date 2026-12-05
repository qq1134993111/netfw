// netfw/client.hpp - TCP/TLS client with reconnect, heartbeat, timeout
// (design doc 4)
#pragma once

#include "netfw/compat.hpp"
#include "netfw/session.hpp"
#include "netfw/socket_options.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <string>

namespace netfw {

class io_context_pool;

class Client {
public:
    using reconnect_policy_fn =
        std::function<std::pair<bool, int>(int current, int max, int default_wait_ms)>;
    using heartbeat_content_fn = std::function<std::string(void*)>;

    explicit Client(io_context_pool& pool, std::string host, std::uint16_t port);
    ~Client();

    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    // ---- callbacks (design doc 4.3) ---------------------------------------
    // TCP established (and TLS handshake succeeded when TLS is on).
    void set_on_connected(std::function<void()> callback);
    // Connect attempt failed (timeout / refused / DNS / TLS handshake fail).
    // will_reconnect: true = another attempt is scheduled.
    void set_on_connect_failed(
        std::function<void(const error_code&, bool will_reconnect)> callback);
    // Was connected once, then the link broke (peer close, network error,
    // recv timeout, local stop()). will_reconnect semantics as above.
    void set_on_disconnected(
        std::function<void(const error_code&, bool will_reconnect)> callback);
    // Received data; return value follows the session decode semantics.
    void set_on_data(client_data_callback callback);
    // Packet mode matcher (design doc 3.3 mode 2). Empty = stream mode.
    void set_matcher(matcher_fn matcher);

    // ---- configuration (must be set before start(); safe any time) --------
    void set_reconnect(int max_attempts, int interval_ms,
                       reconnect_policy_fn fn = {});
    void set_heartbeat(int interval_ms, std::string content,
                       heartbeat_content_fn fn = {});
    void set_recv_timeout(int millis);          // 0 = disabled
    void set_connect_timeout(int millis);       // 0 = disabled
    void set_socket_options(socket_options opts);
    void set_tls_config(tls_config config);     // enabled flag honored
    void set_user_data(void* data);             // visible to heartbeat fn

    // ---- lifecycle (design doc 4.1, supports repeated start/stop) ---------
    // Initialize resources, kick off the connect flow and timers.
    void start();
    // Stop: close connection, cancel reconnect/heartbeat/timeout timers,
    // release resources but keep configuration so start() works again.
    // Triggers on_disconnected(operation_aborted, false) when connected and
    // never reconnects afterwards.
    void stop();

    bool is_running() const { return running_.load(); }
    bool is_connected() const;

    // Convenience: send through the current session (dropped when not
    // connected).
    void send(const std::string& data);
    void send(const std::uint8_t* data, std::size_t len);

    session_ptr session() const;

private:
    struct Impl;
    std::shared_ptr<Impl> d_;

    std::string host_;
    std::uint16_t port_;
    io_context_pool& pool_;
    std::atomic<bool> running_{false};
};

} // namespace netfw