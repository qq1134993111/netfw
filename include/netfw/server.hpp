// netfw/server.hpp - TCP/TLS 服务端（设计文档 5）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/session.hpp"
#include "netfw/session_manager.hpp"
#include "netfw/socket_options.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <string>

namespace netfw {

class io_context_pool;

class Server {
public:
    explicit Server(io_context_pool& pool);
    ~Server();

    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    // TCP accept 成功（TLS 模式下握手尚未开始）。
    void set_on_accept(std::function<void(const session_ptr&)> callback);
    // TLS 握手结果。仅在 TLS 模式下触发。
    void set_on_tls_handshake(
        std::function<void(const error_code&, const session_ptr&)> callback);
    // 连接最终可用：纯 TCP 在 accept 之后立即可用，TLS 在握手成功之后。
    void set_on_connect(std::function<void(const session_ptr&)> callback);
    // 连接完全关闭（任何原因）。
    void set_on_close(std::function<void(const error_code&, const session_ptr&)> callback);

    // 应用到每个已接受会话的全局 socket 选项。
    void set_socket_options(socket_options opts);
    // TLS 配置（服务端证书等）。必须在 listen() 之前设置；构建不支持
    // TLS 时忽略并记录警告。
    void set_tls_config(tls_config config);

    // 解析、绑定、监听并开始接受连接。stop() 之后可以再次调用
    // （重新绑定）。
    bool listen(const std::string& host, std::uint16_t port);
    // 关闭 acceptor 和所有会话；保留配置。
    void stop();

    bool is_listening() const;

    SessionManager& sessions();
    void close_session(std::uint64_t id);

private:
    struct Impl;
    std::shared_ptr<Impl> d_;
};

} // namespace netfw