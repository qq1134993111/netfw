// netfw/compat.hpp - Asio 兼容层（设计文档 1.2）
//
// 支持：
//   * standalone Asio        (asio::)         -> NETFW_USE_STANDALONE_ASIO
//   * Boost.Asio（新版）     (boost::asio::)  -> NETFW_USE_BOOST_ASIO
//   * Boost.Asio 1.62        (boost::asio::)  -> NETFW_USE_BOOST_ASIO + NETFW_BOOST_ASIO_162
//
// TLS 能力由能力宏 NETFW_HAS_TLS 控制（构建系统检测到 TLS 库时设置）。
// 它与纯 TCP 支持并不互斥：有 TLS 时两者一起编译；没有时 TLS API 在运行时
// 降级为"不支持"，用户代码无需任何改动。
#pragma once

#if defined(NETFW_USE_BOOST_ASIO)
#  include <boost/asio.hpp>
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

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace netfw {

// 统一的命名空间别名，屏蔽底层差异
namespace net = NETFW_ASIO_ROOT;

using error_code = net::error_code;
using streambuf  = net::streambuf;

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