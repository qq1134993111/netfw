// netfw/detail/session_bootstrap.hpp - 客户端会话装配（内部）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/session.hpp"
#include "netfw/socket_options.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>

namespace netfw {
namespace detail {

class send_queue;

// 客户端建会话时需要下发的配置。
struct client_session_config {
    socket_options opts;
    tls_config tls;
    void* user_data = nullptr;
    matcher_fn matcher;
    int recv_timeout_ms = 0;
    std::size_t shrink_threshold = 0;
    int shrink_below_count = 0;
};

using client_data_handler =
    std::function<std::int32_t(const std::uint8_t*, std::size_t)>;
using client_closed_handler = std::function<void(const error_code&)>;
using client_ready_handler = std::function<void(const session_ptr&)>;

// 创建并配置 Session（不 attach、不发布）。数据/关闭回调由调用方以
// 弱引用包装后传入，避免会话和 Client 形成引用环。
session_ptr make_client_session(net::io_context& io,
                                const client_session_config& config,
                                std::shared_ptr<send_queue> core,
                                client_data_handler on_data,
                                client_closed_handler on_closed);

// attach socket 并启动连接：TLS 先握手，纯 TCP 直接 ready。
// 失败时回调 on_failed（例如 TLS context 创建失败、握手错误）。
void start_client_session(session_ptr sess, net::ip::tcp::socket&& socket,
                          client_ready_handler on_ready,
                          client_closed_handler on_failed);

} // namespace detail
} // namespace netfw
