// netfw/detail/transport.cpp
#include "netfw/detail/transport.hpp"
#include "netfw/log.hpp"

namespace netfw {
namespace detail {

namespace {

constexpr std::size_t kMaxReadChunk = 64 * 1024;

// Wrap the user matcher into an asio match-condition function object.
// is_match_condition<> accepts function objects exposing result_type.
struct matcher_adapter {
    matcher_fn fn;
    using result_type = std::pair<streambuf_const_iter, bool>;
    result_type operator()(streambuf_const_iter begin,
                           streambuf_const_iter end) const {
        return fn ? fn(begin, end) : std::make_pair(begin, false);
    }
};

template <typename Stream>
void invoke_read_until(Stream& stream, streambuf& buf, const matcher_fn& matcher,
                       Transport::read_handler handler) {
    net::async_read_until(
        stream, buf, matcher_adapter{matcher},
        [handler](const error_code& ec, std::size_t n) { handler(ec, n); });
}

} // namespace

class PlainTransport final : public Transport {
public:
    explicit PlainTransport(net::ip::tcp::socket&& socket)
        : socket_(std::move(socket)) {}

    net::ip::tcp::socket& socket() override { return socket_; }
    bool is_tls() const override { return false; }

    void async_read_some(streambuf& buf, read_handler handler) override {
        // NOTE: basic_stream_socket::async_read_some does NOT commit into a
        // streambuf; the session-level handler commits the returned count.
        try {
            socket_.async_read_some(
                buf.prepare(kMaxReadChunk),
                [handler](const error_code& ec, std::size_t n) { handler(ec, n); });
        } catch (const std::bad_alloc&) {
            handler(net::error_code(
                       static_cast<int>(net::error::basic_errors::no_memory),
                       net::system_category()), 0);
        }
    }

    void async_read_until(streambuf& buf, const matcher_fn& matcher,
                          read_handler handler) override {
        invoke_read_until(socket_, buf, matcher, std::move(handler));
    }

    void async_write(const net::const_buffer& buffer,
                     write_handler handler) override {
        net::async_write(
            socket_, buffer,
            [handler](const error_code& ec, std::size_t) { handler(ec); });
    }

    void shutdown_and_close() override {
        error_code ec;
        socket_.shutdown(net::ip::tcp::socket::shutdown_both, ec);
        socket_.close(ec);
    }

private:
    net::ip::tcp::socket socket_;
};

std::unique_ptr<Transport> make_plain_transport(net::ip::tcp::socket&& socket) {
    return std::make_unique<PlainTransport>(std::move(socket));
}

#ifdef NETFW_HAS_TLS
class TlsTransport final : public Transport {
public:
    TlsTransport(net::ip::tcp::socket&& socket,
                 std::unique_ptr<net::ssl::context> context, bool as_client)
        : context_(std::move(context)),
          stream_(std::make_unique<net::ssl::stream<net::ip::tcp::socket>>(
              std::move(socket), *context_)),
          as_client_(as_client) {}

    net::ip::tcp::socket& socket() override { return stream_->next_layer(); }
    bool is_tls() const override { return true; }

    void async_read_some(streambuf& buf, read_handler handler) override {
        // ssl::stream only accepts mutable buffer sequences; committing into
        // the streambuf is done by the session-level handler.
        try {
            stream_->async_read_some(
                buf.prepare(kMaxReadChunk),
                [handler](const error_code& ec, std::size_t n) { handler(ec, n); });
        } catch (const std::bad_alloc&) {
            handler(net::error_code(
                       static_cast<int>(net::error::basic_errors::no_memory),
                       net::system_category()), 0);
        }
    }

    void async_read_until(streambuf& buf, const matcher_fn& matcher,
                          read_handler handler) override {
        invoke_read_until(*stream_, buf, matcher, std::move(handler));
    }

    void async_write(const net::const_buffer& buffer,
                     write_handler handler) override {
        net::async_write(
            *stream_, buffer,
            [handler](const error_code& ec, std::size_t) { handler(ec); });
    }

    void async_handshake(handshake_handler handler) override {
        stream_->async_handshake(
            as_client_ ? net::ssl::stream_base::client
                       : net::ssl::stream_base::server,
            [handler](const error_code& ec) { handler(ec); });
    }

    void shutdown_and_close() override {
        error_code ec;
        try {
            stream_->shutdown(ec); // best effort close_notify
        } catch (...) {
        }
        stream_->next_layer().close(ec);
    }

private:
    // context_ MUST be declared before stream_: destruction order is reverse
    // of declaration, so the stream dies first and never outlives its context.
    std::unique_ptr<net::ssl::context> context_;
    std::unique_ptr<net::ssl::stream<net::ip::tcp::socket>> stream_;
    bool as_client_;
};

std::unique_ptr<Transport> make_tls_transport(
    net::ip::tcp::socket&& socket, std::unique_ptr<net::ssl::context> context,
    bool as_client) {
    return std::make_unique<TlsTransport>(std::move(socket), std::move(context),
                                          as_client);
}
#endif // NETFW_HAS_TLS

} // namespace detail
} // namespace netfw