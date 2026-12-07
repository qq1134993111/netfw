// netfw/detail/transport.cpp - 内部 socket/TLS 抽象实现
#include "netfw/detail/transport.hpp"

#include <atomic>

#ifdef NETFW_HAS_TLS
#include <openssl/ssl.h> // SSL_shutdown：单向 close_notify，不等待对端
#endif

namespace netfw {
namespace detail {

namespace {

// 把用户 matcher 包装成 asio 的 match-condition 函数对象。
// is_match_condition<> 接受暴露 result_type 的函数对象。
struct matcher_adapter {
    matcher_fn fn_;
    using result_type = std::pair<streambuf_const_iter, bool>;
    result_type operator()(streambuf_const_iter begin,
                           streambuf_const_iter end) const {
        return fn_ ? fn_(begin, end) : std::make_pair(begin, false);
    }
};

template <typename Stream>
void invoke_read_until(Stream& stream, streambuf& buf, const matcher_fn& matcher,
                       Transport::read_handler handler) {
    net::async_read_until(
        stream, buf, matcher_adapter{matcher},
        [handler](const error_code& ec, std::size_t n) { handler(ec, n); });
}

// 把外部可设置的值收敛到 [kMinReadChunk, kMaxReadChunk]（实现在头文件里，
// Session 侧也要用它做同样的夹紧）。

} // namespace

class PlainTransport final : public Transport {
public:
    explicit PlainTransport(net::ip::tcp::socket&& socket)
        : socket_(std::move(socket)) {}

    net::ip::tcp::socket& socket() override { return socket_; }
    bool is_tls() const override { return false; }

    void set_read_chunk(std::size_t bytes) override {
        read_chunk_.store(clamp_read_chunk(bytes), std::memory_order_relaxed);
    }

    void async_read_some(streambuf& buf, read_handler handler) override {
        // 注意：basic_stream_socket::async_read_some 不会自动 commit 到
        // streambuf；由会话级 handler 负责 commit 返回的字节数。
        socket_.async_read_some(
            buf.prepare(read_chunk_.load(std::memory_order_relaxed)),
            [handler](const error_code& ec, std::size_t n) { handler(ec, n); });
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
    std::atomic<std::size_t> read_chunk_{kDefaultReadChunk};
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

    void set_read_chunk(std::size_t bytes) override {
        read_chunk_.store(clamp_read_chunk(bytes), std::memory_order_relaxed);
    }

    void async_read_some(streambuf& buf, read_handler handler) override {
        // ssl::stream 只接受可变缓冲区序列；commit 到 streambuf 由
        // 会话级 handler 完成。
        stream_->async_read_some(
            buf.prepare(read_chunk_.load(std::memory_order_relaxed)),
            [handler](const error_code& ec, std::size_t n) { handler(ec, n); });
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
        // 不能用 stream_->shutdown(ec)：asio 的同步 shutdown 在阻塞 socket
        // 上会 poll() 等待对端 close_notify，对端不发就永久挂起。关闭路径
        // 运行在 io 线程，一旦挂起会让 io_context_pool::stop() 的 join
        // 永久阻塞（TLS 测试中实测复现）。
        // 原生 SSL_shutdown() 单次调用只尝试发出本地 close_notify，
        // 不等待对端回应——正符合"尽力而为"的语义。
        if (stream_) {
            SSL_shutdown(stream_->native_handle()); // 返回值忽略：1/0/-1 均可接受
        }
        stream_->next_layer().close(ec);
    }

private:
    // context_ 必须在 stream_ 之前声明：析构顺序与声明顺序相反，因此
    // stream 先销毁，绝不会比它的 context 活得久。
    std::unique_ptr<net::ssl::context> context_;
    std::unique_ptr<net::ssl::stream<net::ip::tcp::socket>> stream_;
    std::atomic<std::size_t> read_chunk_{kDefaultReadChunk};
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