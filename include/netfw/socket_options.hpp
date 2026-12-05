// netfw/socket_options.hpp - socket options & TLS config (design doc 6)
#pragma once

#include "netfw/compat.hpp"

#include <string>

namespace netfw {

// Generic socket options supported by both client and server.
// Zero / false values mean "leave the OS default untouched".
struct socket_options {
    int  recv_buffer_size = 0;   // SO_RCVBUF
    int  send_buffer_size = 0;   // SO_SNDBUF
    bool tcp_nodelay      = false; // TCP_NODELAY
    bool keep_alive       = false; // SO_KEEPALIVE

    // Platform specific keepalive parameters (Windows: SIO_KEEPALIVE_VALS,
    // Linux: TCP_KEEPIDLE/TCP_KEEPINTVL/TCP_KEEPCNT). 0 = leave default.
    std::uint32_t keepalive_idle_ms     = 0;
    std::uint32_t keepalive_interval_ms = 0;
    std::uint32_t keepalive_count       = 0;

    // Apply options to an open (not necessarily connected) socket.
    // Returns false when an option could not be applied (logged as WARN).
    static bool apply(net::ip::tcp::socket& socket, const socket_options& opts);
};

// TLS configuration. The struct always exists so user code compiles with or
// without a TLS library; when the build has no NETFW_HAS_TLS, requesting TLS
// degrades gracefully (returns false / logs a warning).
struct tls_config {
    bool enabled = false;

    // Client side: trust anchor used to verify the server certificate.
    std::string ca_file;
    // Identity (server side, or mutual-TLS client side).
    std::string cert_file;
    std::string key_file;
    // Verify peer certificate (client verifies server; server may verify
    // client when a ca_file is supplied).
    bool verify_peer = true;
    // Host name used for certificate verification / SNI.
    std::string server_name;

#ifdef NETFW_HAS_TLS
    // Build an asio ssl::context from this configuration.
    // Returns nullptr on failure (error logged).
    std::unique_ptr<net::ssl::context> make_context(
        net::ssl::context::method /*side*/) const;
#endif
};

} // namespace netfw