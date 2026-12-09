// netfw/detail/session_bootstrap.cpp - 客户端会话装配实现（内部）
#include "netfw/detail/session_bootstrap.hpp"

#include "netfw/detail/send_queue.hpp"

#include <utility>

namespace netfw {
namespace detail {

session_ptr make_client_session(net::io_context& io,
                                const client_session_config& config,
                                std::shared_ptr<send_queue> core,
                                client_data_handler on_data,
                                client_closed_handler on_closed) {
    auto sess = std::make_shared<Session>(io, nullptr, config.opts, config.tls,
                                          std::move(core));
    sess->set_tls_client_role(true);
    sess->set_user_data(config.user_data);
    if (config.matcher)
        sess->set_matcher(config.matcher);
    if (config.recv_timeout_ms > 0)
        sess->set_recv_timeout(config.recv_timeout_ms);
    // 0/0 代表关闭；无条件下发，保证配置语义与 Session 一致。
    sess->set_shrink_policy(config.shrink_threshold,
                            config.shrink_below_count);

    // 会话回调只持调用方给的弱引用（Client 在 lambda 里自行 weak.lock），
    // 这里再包一层 Session 参数，匹配 Session 的回调签名。
    sess->set_on_data(
        [handler = std::move(on_data)](const session_ptr&, const std::uint8_t* p,
                                       std::size_t n) -> std::int32_t {
            return handler(p, n);
        });
    sess->set_on_closed(std::move(on_closed));
    return sess;
}

void start_client_session(session_ptr sess, net::ip::tcp::socket&& socket,
                          client_ready_handler on_ready,
                          client_closed_handler on_failed) {
    sess->attach_socket(std::move(socket));

    // TLS context 创建失败会使会话没有 transport。
    if (!sess->is_open() && sess->state() != SessionState::Connecting) {
        if (on_failed)
            on_failed(net::error::operation_not_supported);
        return;
    }

    if (sess->is_tls()) {
        // 握手完成本来就派发在客户端自己的 io 线程上（socket 用客户端的
        // io_context 构造），不需要再 post。
        sess->async_handshake(
            [sess, on_ready = std::move(on_ready),
             on_failed = std::move(on_failed)](const error_code& ec) {
                if (ec) {
                    if (on_failed)
                        on_failed(ec);
                    return;
                }
                if (on_ready)
                    on_ready(sess);
            });
    } else if (on_ready) {
        on_ready(sess);
    }
}

} // namespace detail
} // namespace netfw
