// netfw/client.hpp - 支持重连、心跳、超时的 TCP/TLS 客户端（设计文档 4）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/session.hpp"
#include "netfw/socket_options.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <string>

namespace netfw {

class io_context_pool;

class Client {
public:
    using reconnect_policy_fn =
        std::function<std::pair<bool, int>(int current, int max, int default_wait_ms)>;
    using heartbeat_content_fn = std::function<std::string(void*)>;

    explicit Client(io_context_pool& pool, std::string host, std::uint16_t port);
    ~Client();

    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    // ---- 回调（设计文档 4.3）---------------------------------------
    // TCP 已建立（启用 TLS 时握手也已成功）。
    void set_on_connected(std::function<void()> callback);
    // 连接尝试失败（超时 / 拒绝 / DNS / TLS 握手失败）。
    // will_reconnect：true = 已安排下一次尝试。
    void set_on_connect_failed(
        std::function<void(const error_code&, bool will_reconnect)> callback);
    // 曾经连接成功，之后链路断开（对端关闭、网络错误、接收超时、
    // 本地 stop()）。will_reconnect 语义同上。
    void set_on_disconnected(
        std::function<void(const error_code&, bool will_reconnect)> callback);
    // 收到数据；返回值遵循会话解码语义。
    // 约束同 Session::set_on_data：必须在 start() 之前设置一次，之后只读；
    // 不要在 on_data 回调内部替换（会销毁正在执行的回调对象）。因此数据
    // 热路径直接调用，不加锁、不拷贝 std::function。
    void set_on_data(client_data_callback callback);
    // 包模式 matcher（设计文档 3.3 模式 2）。为空 = 流模式。
    void set_matcher(matcher_fn matcher);

    // ---- 配置与回调（必须在 start() 之前设置一次，之后只读）----
    // io 线程直接读取这些字段、不加锁；因此上面的约束是正确性要求，
    // start() 之后调用 setter 会构成数据竞争。
    void set_reconnect(int max_attempts, int interval_ms,
                       reconnect_policy_fn fn = {});
    void set_heartbeat(int interval_ms, std::string content,
                       heartbeat_content_fn fn = {});
    void set_recv_timeout(int millis);          // 0 = 禁用
    void set_connect_timeout(int millis);       // 0 = 禁用
    void set_socket_options(socket_options opts);
    void set_tls_config(tls_config config);     // enabled 标志生效
    void set_user_data(void* data);             // 心跳回调可见

    // ---- 生命周期（设计文档 4.1，支持重复 start/stop）---------
    // 初始化资源，启动连接流程和定时器。
    void start();
    // 停止：关闭连接，取消重连/心跳/超时定时器，释放资源但保留配置，
    // 使 start() 可以再次工作。已连接时触发 on_disconnected(operation_aborted,
    // false)，且之后不再重连。
    void stop();

    bool is_running() const { return running_.load(); }
    bool is_connected() const;

    // 便捷方法：通过当前会话发送（未连接时丢弃）。std::string 重载按值
    // 接收负载，右值调用方（如 send(line + "\n")）直接 move 通过；
    // 左值调用方仍然拷贝，与之前行为完全一致。
    void send(std::string data);
    void send(const std::uint8_t* data, std::size_t len);

    session_ptr session() const;

private:
    struct Impl;
    std::shared_ptr<Impl> d_;

    std::string host_;
    std::uint16_t port_;
    io_context_pool& pool_;
    std::atomic<bool> running_{false};
};

} // namespace netfw