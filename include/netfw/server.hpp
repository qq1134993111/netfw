// netfw/server.hpp - TCP/TLS server (design doc 5)
#pragma once

#include "netfw/compat.hpp"
#include "netfw/session.hpp"
#include "netfw/session_manager.hpp"
#include "netfw/socket_options.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <string>

namespace netfw {

class io_context_pool;

class Server {
public:
    explicit Server(io_context_pool& pool);
    ~Server();

    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    // TCP accept succeeded (TLS handshake not started yet for TLS mode).
    void set_on_accept(std::function<void(const session_ptr&)> callback);
    // TLS handshake result. Only fires in TLS mode.
    void set_on_tls_handshake(
        std::function<void(const error_code&, const session_ptr&)> callback);
    // Connection finally usable: plain TCP right after accept, TLS after a
    // successful handshake.
    void set_on_connect(std::function<void(const session_ptr&)> callback);
    // Connection fully closed (any reason).
    void set_on_close(std::function<void(const error_code&, const session_ptr&)> callback);

    // Global socket options applied to every accepted session.
    void set_socket_options(socket_options opts);
    // TLS configuration (server certificate etc.). Must be set before
    // listen(); ignored with a warning when the build lacks TLS support.
    void set_tls_config(tls_config config);

    // Resolve, bind, listen and start accepting. May be called again after
    // stop() (rebind).
    bool listen(const std::string& host, std::uint16_t port);
    // Close acceptor and all sessions; keeps configuration.
    void stop();

    bool is_listening() const;

    SessionManager& sessions() { return sessions_; }
    void close_session(std::uint64_t id) { sessions_.close_session(id); }

private:
    struct Impl;
    std::shared_ptr<Impl> d_;

    SessionManager sessions_;
};

} // namespace netfw