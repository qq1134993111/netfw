// netfw/compat.hpp - Asio 兼容层（设计文档 1.2）
//
// 支持：
//   * standalone Asio        (asio::)         -> NETFW_USE_STANDALONE_ASIO
//   * Boost.Asio（新版）     (boost::asio::)  -> NETFW_USE_BOOST_ASIO
//   * Boost.Asio 1.62        (boost::asio::)  -> NETFW_USE_BOOST_ASIO + NETFW_BOOST_ASIO_162
//
// 注意：Boost 1.62 + OpenSSL 3 的 SSL 后端存在已知差异——服务端 mTLS 的
// 负向校验（客户端无证书/证书链不受信）不会按预期拒绝连接。纯 TCP 不受
// 影响；需要严格 mTLS 时请使用较新的 Boost。详见 socket_options.cpp 中
// MakeContext() 的说明与 README 的 Boost 1.62 章节。
//
// TLS 能力由能力宏 NETFW_HAS_TLS 控制（构建系统检测到 TLS 库时设置）。
// 它与纯 TCP 支持并不互斥：有 TLS 时两者一起编译；没有时 TLS API 在运行时
// 降级为"不支持"，用户代码无需任何改动。
#pragma once

#if defined(NETFW_USE_BOOST_ASIO)
#  include <boost/asio.hpp>
#  include <boost/asio/steady_timer.hpp>
#  ifdef NETFW_HAS_TLS
#    include <boost/asio/ssl.hpp>
#  endif
#  define NETFW_ASIO_ROOT ::boost::asio
#elif defined(NETFW_USE_STANDALONE_ASIO)
#  include <asio.hpp>
#  ifdef NETFW_HAS_TLS
#    include <asio/ssl.hpp>
#  endif
#  define NETFW_ASIO_ROOT ::asio
#else
#  error "netfw: no Asio backend selected (define NETFW_USE_STANDALONE_ASIO or NETFW_USE_BOOST_ASIO)"
#endif

#if defined(NETFW_USE_BOOST_ASIO)
#  include <boost/system/error_code.hpp>
#endif

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace netfw {

// 统一的命名空间别名，屏蔽底层差异
namespace net = NETFW_ASIO_ROOT;

// Boost.Asio 没有 asio::error_code：错误码类型是 boost::system::error_code；
// standalone Asio 则是 asio::error_code。这里统一成 netfw::error_code。
#if defined(NETFW_USE_BOOST_ASIO)
using error_code = boost::system::error_code;
#else
using error_code = net::error_code;
#endif
using streambuf  = net::streambuf;

// Boost.Asio 1.62 还没有 io_context（只有 io_service）；统一别名，其他代码
// 只使用 netfw::IoContext。
#if defined(NETFW_BOOST_ASIO_162)
using IoContext = net::io_service;
#else
using IoContext = net::io_context;
#endif

// Boost.Asio 1.62 的 resolver 没有 results_type；同步/异步 resolve 返回
// resolver::iterator。统一成 ResolveResults，并提供两个小工具。
#if defined(NETFW_BOOST_ASIO_162)
using ResolveResults = net::ip::tcp::resolver::iterator;
inline bool ResolveEmpty(const ResolveResults& r) {
    return r == ResolveResults();
}
inline net::ip::tcp::endpoint FirstEndpoint(const ResolveResults& r) {
    return r->endpoint();
}
inline int MaxListenConnections() {
    return net::socket_base::max_connections;
}
#else
using ResolveResults = net::ip::tcp::resolver::results_type;
inline bool ResolveEmpty(const ResolveResults& r) { return r.empty(); }
inline net::ip::tcp::endpoint FirstEndpoint(const ResolveResults& r) {
    return r.begin()->endpoint();
}
inline int MaxListenConnections() {
    return net::socket_base::max_listen_connections;
}
#endif

// 同步 resolve：1.62 只有 query 重载，新版用 host/service 重载。
inline ResolveResults Resolve(net::ip::tcp::resolver& resolver,
                              const std::string& host,
                              const std::string& service, error_code& ec) {
#if defined(NETFW_BOOST_ASIO_162)
    return resolver.resolve(net::ip::tcp::resolver::query(host, service), ec);
#else
    return resolver.resolve(host, service, ec);
#endif
}

// Boost.Asio 1.62 还没有 free function post/dispatch，用 io_service 成员。
template <class Handler>
inline void Post(IoContext& io, Handler&& handler) {
#if defined(NETFW_BOOST_ASIO_162)
    io.post(std::forward<Handler>(handler));
#else
    net::post(io, std::forward<Handler>(handler));
#endif
}

template <class Handler>
inline void Dispatch(IoContext& io, Handler&& handler) {
#if defined(NETFW_BOOST_ASIO_162)
    io.dispatch(std::forward<Handler>(handler));
#else
    net::dispatch(io, std::forward<Handler>(handler));
#endif
}

// Boost.Asio 1.62 的 basic_waitable_timer 只有 expires_from_now()。
template <class Handler>
inline void ArmTimer(net::steady_timer& timer, int millis, Handler&& handler) {
#if defined(NETFW_BOOST_ASIO_162)
    timer.expires_from_now(std::chrono::milliseconds(millis));
#else
    timer.expires_after(std::chrono::milliseconds(millis));
#endif
    timer.async_wait(std::forward<Handler>(handler));
}

// 1.62 的 streambuf::data() 是 const_buffers_1（buffer_cast 可用）；
// 新版是单段 const_buffer（用 data()）。
inline const std::uint8_t* BufferData(const net::streambuf& buf) {
#if defined(NETFW_BOOST_ASIO_162)
    return net::buffer_cast<const std::uint8_t*>(buf.data());
#else
    return static_cast<const std::uint8_t*>(buf.data().data());
#endif
}

inline std::size_t BufferCapacity(const net::streambuf& buf) {
#if defined(NETFW_BOOST_ASIO_162)
    return buf.max_size(); // 1.62 没有 capacity()，用 max_size 近似日志值
#else
    return buf.capacity();
#endif
}

namespace detail {

// 取消定时器：standalone Asio 有 cancel(error_code&) 重载；Boost.Asio 1.90
// 的 basic_waitable_timer 只剩抛异常版本，这里统一吞掉取消错误（关闭路径
// 不能因为取消失败而中断）。
inline void CancelTimer(net::steady_timer& timer) noexcept {
#if defined(NETFW_USE_BOOST_ASIO)
    try {
        timer.cancel();
    } catch (...) {
    }
#else
    error_code ec;
    timer.cancel(ec);
#endif
}

} // namespace detail

// 用户提供的匹配条件所使用的迭代器类型（设计文档 3.3）。
// 必须与 asio::async_read_until 的 match-condition 重载传给 matcher 的
// 类型完全一致：buffers_iterator<const_buffers_type>。
using streambuf_const_iter =
    net::buffers_iterator<net::streambuf::const_buffers_type>;

// 用户提供的包匹配器：
//   扫描 streambuf 内容区间 [begin, end)，成功时返回
//   {指向已匹配包末尾的迭代器, true}，
//   尚无完整包时返回 {begin, false}。
using matcher_fn = std::function<std::pair<streambuf_const_iter, bool>(
    streambuf_const_iter, streambuf_const_iter)>;

#ifdef NETFW_HAS_TLS
namespace ssl = NETFW_ASIO_ROOT::ssl;
#endif

} // namespace netfw