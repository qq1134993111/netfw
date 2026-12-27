#pragma once

#include "asio_compat.hpp"
#include "component_socket_config.hpp"
#include "../log.hpp"

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <winsock2.h>
#  include <mstcpip.h>
#  include <ws2tcpip.h>
#elif defined(__linux__)
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#  include <sys/socket.h>
#endif

#include <algorithm>
#include <cstdint>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

namespace netfw
{
namespace detail
{

// keepalive 秒值到平台参数的安全转换：用 64 位中间值计算并夹到目标类型上限，
// 避免 uint32 乘法回绕和 uint32 -> int 的实现定义窄化。
inline std::uint64_t ClampKeepAliveSeconds(std::uint32_t seconds,
                                            std::uint64_t multiplier,
                                            std::uint64_t max_value) noexcept
{
    if (multiplier != 0 &&
        static_cast<std::uint64_t>(seconds) >
            (std::numeric_limits<std::uint64_t>::max)() / multiplier)
    {
        return max_value;
    }
    return (std::min)(static_cast<std::uint64_t>(seconds) * multiplier,
                      max_value);
}

// 连接的 socket/stream 所有权组件：统一管理 Plain socket 与 TLS stream 的
// stream 访问、底层句柄关闭及本地/远端 endpoint 查询。
template <typename StreamT>
class SocketComponent
{
public:
    template <typename SocketLike, typename Option>
    static void ApplySocketOptionImpl(SocketLike& socket,
                                      const Option& option, const char* name,
                                      const LogSink* log)
    {
        ErrorCode ec;
        socket.set_option(option, ec);
        if (ec)
        {
            NETFW_LOG_WARN(log, std::string("socket option ") + name +
                                    " failed: " + ec.message());
        }
    }

    template <typename SocketLike>
    static void ApplyKeepAliveTuning(SocketLike& socket,
                                     const SocketOptions& options, const LogSink* log)
    {
    #if defined(_WIN32)
        if (!options.keep_alive_idle_sec && !options.keep_alive_interval_sec)
        {
            return;
        }
        const std::uint64_t dword_max =
            static_cast<std::uint64_t>((std::numeric_limits<DWORD>::max)());
        const DWORD idle_ms = static_cast<DWORD>(ClampKeepAliveSeconds(
            options.keep_alive_idle_sec.value_or(2), 1000, dword_max));
        const DWORD interval_ms = static_cast<DWORD>(ClampKeepAliveSeconds(
            options.keep_alive_interval_sec.value_or(1), 1000, dword_max));
        tcp_keepalive settings{};
        settings.onoff = 1;
        settings.keepalivetime = idle_ms;
        settings.keepaliveinterval = interval_ms;
        DWORD bytes_returned = 0;
        if (::WSAIoctl(socket.native_handle(), SIO_KEEPALIVE_VALS, &settings,
                       sizeof(settings), nullptr, 0, &bytes_returned, nullptr,
                       nullptr) == SOCKET_ERROR)
        {
            NETFW_LOG_WARN(log, "socket option keepalive tuning failed");
        }
    #elif defined(TCP_KEEPIDLE) || defined(TCP_KEEPALIVE)
        const int fd = socket.native_handle();
        const std::uint64_t int_max =
            static_cast<std::uint64_t>((std::numeric_limits<int>::max)());
        if (options.keep_alive_idle_sec)
        {
    #  if defined(TCP_KEEPIDLE)
            const int idle = static_cast<int>(ClampKeepAliveSeconds(
                *options.keep_alive_idle_sec, 1, int_max));
            if (::setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle)) != 0)
            {
                NETFW_LOG_WARN(log, "socket option TCP_KEEPIDLE failed");
            }
    #  elif defined(TCP_KEEPALIVE)
            const int idle = static_cast<int>(ClampKeepAliveSeconds(
                *options.keep_alive_idle_sec, 1, int_max));
            if (::setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &idle, sizeof(idle)) != 0)
            {
                NETFW_LOG_WARN(log, "socket option TCP_KEEPALIVE failed");
            }
    #  endif
        }
    #  if defined(TCP_KEEPINTVL)
        if (options.keep_alive_interval_sec)
        {
            const int interval = static_cast<int>(ClampKeepAliveSeconds(
                *options.keep_alive_interval_sec, 1, int_max));
            if (::setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval,
                             sizeof(interval)) != 0)
            {
                NETFW_LOG_WARN(log, "socket option TCP_KEEPINTVL failed");
            }
        }
    #  endif
    #  if defined(TCP_KEEPCNT)
        if (options.keep_alive_count)
        {
            const int count = static_cast<int>(ClampKeepAliveSeconds(
                *options.keep_alive_count, 1, int_max));
            if (::setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof(count)) != 0)
            {
                NETFW_LOG_WARN(log, "socket option TCP_KEEPCNT failed");
            }
        }
    #  endif
    #else
        (void)socket;
        (void)options;
        (void)log;
    #endif
    }

    template <typename SocketLike>
    static void ApplyOptions(SocketLike& socket, const SocketOptions& options,
                             const LogSink* log)
    {
        if (options.recv_buf_size)
        {
            ApplySocketOptionImpl(
                socket, netfw::asio::socket_base::receive_buffer_size(*options.recv_buf_size),
                "SO_RCVBUF", log);
        }
        if (options.send_buf_size)
        {
            ApplySocketOptionImpl(
                socket, netfw::asio::socket_base::send_buffer_size(*options.send_buf_size),
                "SO_SNDBUF", log);
        }
        if (options.no_delay)
        {
            ApplySocketOptionImpl(socket, netfw::asio::ip::tcp::no_delay(*options.no_delay),
                                  "TCP_NODELAY", log);
        }
        if (options.keep_alive)
        {
            ApplySocketOptionImpl(socket,
                                  netfw::asio::socket_base::keep_alive(*options.keep_alive),
                                  "SO_KEEPALIVE", log);
            if (*options.keep_alive)
            {
                ApplyKeepAliveTuning(socket, options, log);
            }
        }
        if (options.reuse_addr)
        {
            ApplySocketOptionImpl(socket,
                                  netfw::asio::socket_base::reuse_address(*options.reuse_addr),
                                  "SO_REUSEADDR", log);
        }
        if (options.reuse_port)
        {
            const int enabled = *options.reuse_port ? 1 : 0;
            const auto native = socket.native_handle();
    #if defined(SO_REUSEPORT)
            if (::setsockopt(native, SOL_SOCKET, SO_REUSEPORT, &enabled,
                             static_cast<socklen_t>(sizeof(enabled))) != 0)
            {
                NETFW_LOG_WARN(log, "socket option SO_REUSEPORT failed");
            }
    #elif defined(SO_REUSE_UNICASTPORT)
            if (::setsockopt(native, SOL_SOCKET, SO_REUSE_UNICASTPORT,
                             reinterpret_cast<const char*>(&enabled),
                             static_cast<int>(sizeof(enabled))) != 0)
            {
                NETFW_LOG_WARN(log, "socket option SO_REUSE_UNICASTPORT failed");
            }
    #else
            (void)enabled;
            (void)native;
            NETFW_LOG_WARN(log, "SO_REUSEPORT is not supported on this platform");
    #endif
        }
    }

    static void ApplyAcceptorOptions(netfw::asio::ip::tcp::acceptor& acceptor,
                                     const SocketOptions& options,
                                     const LogSink* log)
    {
        if (options.reuse_addr)
        {
            ErrorCode ec;
            acceptor.set_option(
                netfw::asio::socket_base::reuse_address(*options.reuse_addr), ec);
            if (ec)
            {
                NETFW_LOG_WARN(log, "acceptor SO_REUSEADDR failed: " + ec.message());
            }
        }
        if (options.reuse_port)
        {
            const int enabled = *options.reuse_port ? 1 : 0;
            const auto native = acceptor.native_handle();
    #if defined(SO_REUSEPORT)
            if (::setsockopt(native, SOL_SOCKET, SO_REUSEPORT, &enabled,
                             static_cast<socklen_t>(sizeof(enabled))) != 0)
            {
                NETFW_LOG_WARN(log, "acceptor SO_REUSEPORT failed");
            }
    #elif defined(SO_REUSE_UNICASTPORT)
            if (::setsockopt(native, SOL_SOCKET, SO_REUSE_UNICASTPORT,
                             reinterpret_cast<const char*>(&enabled),
                             static_cast<int>(sizeof(enabled))) != 0)
            {
                NETFW_LOG_WARN(log, "acceptor SO_REUSE_UNICASTPORT failed");
            }
    #else
            (void)enabled;
            (void)native;
            NETFW_LOG_WARN(log, "SO_REUSEPORT is not supported on this platform");
    #endif
        }
    }

    explicit SocketComponent(std::unique_ptr<StreamT> stream)
        : stream_(std::move(stream))
    {
    }

    ~SocketComponent()
    {
        Close();
    }

    SocketComponent(const SocketComponent&) = delete;
    SocketComponent& operator=(const SocketComponent&) = delete;

    StreamT& Stream()
    {
        if (!stream_)
        {
            throw std::logic_error("SocketComponent: stream is null");
        }
        return *stream_;
    }

    const StreamT& Stream() const
    {
        if (!stream_)
        {
            throw std::logic_error("SocketComponent: stream is null");
        }
        return *stream_;
    }

    auto& LowestLayer()
    {
        return Stream().lowest_layer();
    }

    const auto& LowestLayer() const
    {
        return Stream().lowest_layer();
    }

    bool IsOpen() const noexcept
    {
        return stream_ && stream_->lowest_layer().is_open();
    }

    void ApplyOptions(const SocketOptions& options, const LogSink* log)
    {
        ApplyOptions(LowestLayer(), options, log);
    }

    template <typename SocketLike>
    static bool SetLinger(SocketLike& socket, bool enabled,
                          int timeout_seconds) noexcept
    {
        // SO_LINGER 的 l_linger 为无符号语义，负值在平台间含义不一；
        // 钳到 0（与 CloseWithRst 的 RST 用法一致）。
        if (timeout_seconds < 0)
        {
            timeout_seconds = 0;
        }
        ErrorCode ec;
        socket.set_option(
            netfw::asio::socket_base::linger(enabled, timeout_seconds), ec);
        return !ec;
    }

    bool SetLinger(bool enabled, int timeout_seconds) noexcept
    {
        return stream_ && SetLinger(LowestLayer(), enabled, timeout_seconds);
    }

    void ShutdownAndClose() noexcept
    {
        if (!stream_)
        {
            return;
        }
        ErrorCode ignored;
        LowestLayer().shutdown(netfw::asio::ip::tcp::socket::shutdown_both, ignored);
        ignored.clear();
        LowestLayer().close(ignored);
    }

    void Close() noexcept
    {
        if (!stream_)
        {
            return;
        }
        ErrorCode ignored;
        LowestLayer().close(ignored);
    }

    // SO_LINGER{on,0} + close：跳过正常 FIN 四次挥手，直接发送 RST 快速释放连接。
    void CloseWithRst() noexcept
    {
        if (!stream_)
        {
            return;
        }
        if (!SetLinger(LowestLayer(), true, 0))
        {
            // 设置失败时不能静默退化为优雅关闭：显式双工 shutdown 后再 close，
            // 避免对端只发 FIN 让本端长期停在半关闭状态占用连接槽。
            ShutdownAndClose();
            return;
        }
        ErrorCode ignored;
        LowestLayer().close(ignored);
    }

    std::string GetRemoteAddress() const
    {
        if (!stream_)
        {
            return {};
        }
        ErrorCode ec;
        const auto endpoint = LowestLayer().remote_endpoint(ec);
        return ec ? std::string() : endpoint.address().to_string();
    }

    std::uint16_t GetRemotePort() const
    {
        if (!stream_)
        {
            return 0;
        }
        ErrorCode ec;
        const auto endpoint = LowestLayer().remote_endpoint(ec);
        return ec ? 0 : endpoint.port();
    }

    std::string GetLocalAddress() const
    {
        if (!stream_)
        {
            return {};
        }
        ErrorCode ec;
        const auto endpoint = LowestLayer().local_endpoint(ec);
        return ec ? std::string() : endpoint.address().to_string();
    }

    std::uint16_t GetLocalPort() const
    {
        if (!stream_)
        {
            return 0;
        }
        ErrorCode ec;
        const auto endpoint = LowestLayer().local_endpoint(ec);
        return ec ? 0 : endpoint.port();
    }

private:
    std::unique_ptr<StreamT> stream_;
};

} // namespace detail
} // namespace netfw
