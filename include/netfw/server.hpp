// netfw/server.hpp - TCP/TLS 服务端（设计文档 5）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/session.hpp"
#include "netfw/session_manager.hpp"
#include "netfw/socket_options.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

namespace netfw {

class io_context_pool;

// TCP/TLS 服务端。**必须由 std::shared_ptr 持有**：所有异步回调都只持
// weak_from_this()，最后一个 shared_ptr 释放时对象立即析构，acceptor、
// 退避定时器和 SessionManager 的清理会 post 到 accept 的 io_context 上
// 执行，保证这些对象始终在拥有它们的线程上销毁。
//
// 构造函数是私有的——统一用 Server::create() 创建。栈对象、unique_ptr 和
// 裸 new 都会在编译期被拒绝，因此运行期不需要再检查所有权。
class Server : public std::enable_shared_from_this<Server> {
public:
    // 创建服务端。返回的 shared_ptr 是唯一合法的持有方式（见类注释）。
    [[nodiscard]] static std::shared_ptr<Server> create(io_context_pool& pool);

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

    // 清除所有用户回调（on_accept / on_tls_handshake / on_connect / on_close），
    // 用于断开"回调里按值捕获了 server 自身 shared_ptr"形成的引用环——那种
    // 环会让 Server 永远不析构。
    //
    // 不新增锁：这里只复用已有的 mutex_（与 setter 相同的那把），回调调用
    // 路径不变——仍然是"在 mutex_ 下取副本、在锁外执行"，因此可以从任意
    // 线程调用；已经在执行的回调会正常跑完，之后不再产生新通知。
    void clear_callbacks();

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
    // 由 create() 调用；shared_ptr 是唯一合法的持有方式，因此不公开。
    explicit Server(io_context_pool& pool);

    // ---- 配置（mutex_ 保护：setter 可从任意线程调用，io 线程读取）----
    io_context_pool& pool_;
    // 由 Server 持有：会话只对管理器持弱引用，管理器随 Server 一起消亡，
    // 不会延长会话的生命周期。
    std::shared_ptr<SessionManager> mgr_;
    std::mutex mutex_;
    socket_options sock_opts_;
    tls_config tls_cfg_;

    std::function<void(const session_ptr&)> on_accept_;
    std::function<void(const error_code&, const session_ptr&)> on_tls_handshake_;
    std::function<void(const session_ptr&)> on_connect_;
    std::function<void(const error_code&, const session_ptr&)> on_close_;

    // ---- accept 状态（仅最近一次 listen 选中的 accept_io 线程访问）----
    std::atomic<bool> listening_{false};
    std::atomic<net::io_context*> accept_io_{nullptr};
    std::unique_ptr<net::ip::tcp::acceptor> acceptor_;
    std::unique_ptr<net::steady_timer> backoff_timer_;
    // 修复 P1-3：accept 错误退避的连续错误计数。只有 accept_io 线程读写，
    // 普通 int 即可。
    int consecutive_accept_errors_ = 0;
    static constexpr int s_kMaxConsecutiveErrors = 100;
    static constexpr int s_kBackoffDelayMs = 100;

    // ---- 内部实现（定义在 src/server.cpp）----
    // 在 accept_io 线程上同步执行解析/绑定/监听；由 listen() post 调用。
    bool do_listen(const std::string& host, std::uint16_t port);
    void do_accept();
    void setup_session(net::ip::tcp::socket&& socket, net::io_context& target_io);
    void finish_handshake(const session_ptr& sess, const error_code& ec);
    void session_gone(const session_ptr& sess, const error_code& ec);
    void teardown();
};

} // namespace netfw
