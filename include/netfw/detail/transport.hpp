// netfw/detail/transport.hpp - internal socket/TLS abstraction (not public API)
#pragma once

#include "netfw/compat.hpp"

#include <functional>
#include <memory>

namespace netfw {
namespace detail {

// Thin abstraction over plain TCP and TLS streams so Session can be a single
// non-template class (session_ptr = shared_ptr<Session>).
class Transport {
public:
    virtual ~Transport() = default;

    using read_handler = std::function<void(const error_code&, std::size_t)>;
    using write_handler = std::function<void(const error_code&)>;
    using handshake_handler = std::function<void(const error_code&)>;

    virtual net::ip::tcp::socket& socket() = 0;
    virtual bool is_tls() const = 0;

    // Stream mode: read whatever is available, commit into buf's get area.
    virtual void async_read_some(streambuf& buf, read_handler handler) = 0;

    // Packet mode: read until the user matcher reports a complete packet.
    // On success handler receives (success, matched_bytes); matched bytes
    // remain in buf (application decides consumption), matching asio's
    // async_read_until match-condition semantics.
    virtual void async_read_until(streambuf& buf, const matcher_fn& matcher,
                                  read_handler handler) = 0;

    virtual void async_write(const net::const_buffer& buffer,
                             write_handler handler) = 0;

    // Default: operation not supported (plain transport).
    virtual void async_handshake(handshake_handler handler) {
        if (handler)
            handler(net::error::operation_not_supported);
    }

    virtual void shutdown_and_close() = 0;
};

std::unique_ptr<Transport> make_plain_transport(net::ip::tcp::socket&& socket);

#ifdef NETFW_HAS_TLS
// as_client selects the TLS handshake role.
std::unique_ptr<Transport> make_tls_transport(
    net::ip::tcp::socket&& socket, std::unique_ptr<net::ssl::context> context,
    bool as_client);
#endif

} // namespace detail
} // namespace netfw