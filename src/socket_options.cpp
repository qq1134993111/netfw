// netfw/socket_options.cpp - socket 选项与 TLS 配置实现
#include "netfw/socket_options.hpp"
#include "netfw/log.hpp"

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <mstcpip.h>
#else
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#endif

namespace netfw {

namespace {

void set_or_warn(net::ip::tcp::socket& socket, const net::socket_base::receive_buffer_size& so) {
    net::error_code ec;
    socket.set_option(so, ec);
    if (ec)
        NETFW_LOG(LogLevel::Warn, "set SO_RCVBUF failed: " << ec.message());
}

void set_or_warn(net::ip::tcp::socket& socket, const net::socket_base::send_buffer_size& so) {
    net::error_code ec;
    socket.set_option(so, ec);
    if (ec)
        NETFW_LOG(LogLevel::Warn, "set SO_SNDBUF failed: " << ec.message());
}

} // namespace

bool socket_options::apply(net::ip::tcp::socket& socket, const socket_options& opts) {
    using net::socket_base;
    bool ok = true;

    if (opts.recv_buffer_size > 0)
        set_or_warn(socket, socket_base::receive_buffer_size(opts.recv_buffer_size));
    if (opts.send_buffer_size > 0)
        set_or_warn(socket, socket_base::send_buffer_size(opts.send_buffer_size));

    if (opts.tcp_nodelay) {
        net::error_code ec;
        socket.set_option(net::ip::tcp::no_delay(true), ec);
        if (ec) {
            NETFW_LOG(LogLevel::Warn, "set TCP_NODELAY failed: " << ec.message());
            ok = false;
        }
    }

    if (opts.keep_alive) {
        net::error_code ec;
        socket.set_option(socket_base::keep_alive(true), ec);
        if (ec) {
            NETFW_LOG(LogLevel::Warn, "set SO_KEEPALIVE failed: " << ec.message());
            ok = false;
        }
    }

#ifdef _WIN32
    if (opts.keepalive_idle_ms > 0 || opts.keepalive_interval_ms > 0) {
        tcp_keepalive vals{};
        vals.onoff = opts.keep_alive ? 1 : 0;
        vals.keepalivetime = opts.keepalive_idle_ms;
        vals.keepaliveinterval = opts.keepalive_interval_ms;
        DWORD bytes_returned = 0;
        (void)bytes_returned;
        SOCKET raw = static_cast<SOCKET>(socket.native_handle());
        if (::ioctlsocket(raw, SIO_KEEPALIVE_VALS,
                          reinterpret_cast<u_long*>(&vals)) == SOCKET_ERROR) {
            NETFW_LOG(LogLevel::Warn, "set keepalive values failed: "
                << ::WSAGetLastError());
            ok = false;
        }
    }
#else
    // 修复 P2-3 / 第二轮评审（MINOR）：断言消息现在解释了约束存在的
    // 原因——setsockopt() 接收 int 描述符，将来 Asio 若改变
    // native_handle() 的返回类型，绝不能悄悄截断。
    static_assert(sizeof(decltype(socket.native_handle())) <= sizeof(int),
                  "asio socket native_handle must fit in int: "
                  "setsockopt() takes an int descriptor");

    int raw = static_cast<int>(socket.native_handle());
    auto set_int = [&](int level, int optname, std::uint32_t value, const char* name) {
        if (value == 0) return;
        int v = static_cast<int>(value);
        if (::setsockopt(raw, level, optname, &v, sizeof(v)) != 0) {
            NETFW_LOG(LogLevel::Warn, "set " << name << " failed");
            ok = false;
        }
    };
    set_int(IPPROTO_TCP, TCP_KEEPIDLE, opts.keepalive_idle_ms / 1000, "TCP_KEEPIDLE");
    set_int(IPPROTO_TCP, TCP_KEEPINTVL, opts.keepalive_interval_ms / 1000, "TCP_KEEPINTVL");
    set_int(IPPROTO_TCP, TCP_KEEPCNT, opts.keepalive_count, "TCP_KEEPCNT");
#endif

    return ok;
}

#ifdef NETFW_HAS_TLS
std::unique_ptr<net::ssl::context> tls_config::make_context(
    net::ssl::context::method side) const {
    auto ctx = std::make_unique<net::ssl::context>(side);
    net::error_code ec;
    try {
        if (verify_peer)
            ctx->set_verify_mode(net::ssl::verify_peer, ec);
        else
            ctx->set_verify_mode(net::ssl::verify_none, ec);
        if (ec) {
            NETFW_LOG(LogLevel::Error, "ssl set_verify_mode failed: " << ec.message());
            return nullptr;
        }
        if (!ca_file.empty()) {
            ctx->load_verify_file(ca_file, ec);
            if (ec) {
                NETFW_LOG(LogLevel::Error, "load_verify_file(" << ca_file
                    << ") failed: " << ec.message());
                return nullptr;
            }
        }
        if (!cert_file.empty() || !key_file.empty()) {
            ctx->use_certificate_chain_file(cert_file, ec);
            if (ec) {
                NETFW_LOG(LogLevel::Error, "use_certificate_chain_file(" << cert_file
                    << ") failed: " << ec.message());
                return nullptr;
            }
            ctx->use_private_key_file(key_file, net::ssl::context::pem, ec);
            if (ec) {
                NETFW_LOG(LogLevel::Error, "use_private_key_file(" << key_file
                    << ") failed: " << ec.message());
                return nullptr;
            }
        }
    } catch (const std::exception& e) {
        NETFW_LOG(LogLevel::Error, "tls context setup exception: " << e.what());
        return nullptr;
    }
    return ctx;
}
#endif

} // namespace netfw