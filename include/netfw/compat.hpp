// netfw/compat.hpp - Asio compatibility layer (design doc 1.2)
//
// Supports:
//   * standalone Asio        (asio::)         -> NETFW_USE_STANDALONE_ASIO
//   * Boost.Asio (new)       (boost::asio::)  -> NETFW_USE_BOOST_ASIO
//   * Boost.Asio 1.62        (boost::asio::)  -> NETFW_USE_BOOST_ASIO + NETFW_BOOST_ASIO_162
//
// TLS capability is controlled by the capability macro NETFW_HAS_TLS (set by
// the build system when a TLS library was detected). It is NOT mutually
// exclusive with plain TCP support: both are compiled together when TLS is
// available; when it is not, TLS APIs degrade to "not supported" at runtime
// without any change to user code.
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

// Unified namespace aliases屏蔽底层差异
namespace net = NETFW_ASIO_ROOT;

using error_code = net::error_code;
using streambuf  = net::streambuf;

// Iterator type used by the user provided match condition (design doc 3.3).
// Must match exactly what asio::async_read_until's match-condition overload
// passes to the matcher: buffers_iterator<const_buffers_type>.
using streambuf_const_iter =
    net::buffers_iterator<net::streambuf::const_buffers_type>;

// User provided packet matcher:
//   scans [begin, end) of the streambuf contents and returns
//   {iterator to end of the matched packet, true} on success,
//   or {begin, false} when no complete packet is available yet.
using matcher_fn = std::function<std::pair<streambuf_const_iter, bool>(
    streambuf_const_iter, streambuf_const_iter)>;

#ifdef NETFW_HAS_TLS
namespace ssl = NETFW_ASIO_ROOT::ssl;
#endif

} // namespace netfw