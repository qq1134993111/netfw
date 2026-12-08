// netfw/client.hpp - 支持重连、心跳、超时的 TCP/TLS 客户端（设计文档 4）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/session.hpp"
#include "netfw/socket_options.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace netfw {

class io_context_pool;

// TCP/TLS 客户端。**必须由 std::shared_ptr 持有**：所有异步回调都只持
// weak_from_this()，最后一个 shared_ptr 释放时对象立即析构，定时器、
// resolver、会话的清理会 post 到客户端自己的 io_context 上执行。
//
// 构造函数是私有的——统一用 Client::create() 创建。栈对象、unique_ptr 和
// 裸 new 都会在编译期被拒绝，因此运行期不需要再检查所有权。
class Client : public std::enable_shared_from_this<Client> {
public:
    using reconnect_policy_fn =
        std::function<std::pair<bool, int>(int current, int max, int default_wait_ms)>;
    using heartbeat_content_fn = std::function<std::string(void*)>;

    // 创建客户端。连接目标用 set_endpoint() 配置；返回的
    // shared_ptr 是唯一合法的持有方式（见类注释）。
    [[nodiscard]] static std::shared_ptr<Client> create(io_context_pool& pool);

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

    // 清除所有用户提供的回调/函数对象（on_connected、on_connect_failed、
    // on_disconnected、on_data、matcher、reconnect 策略、心跳内容函数），
    // 用于断开"回调里按值捕获了 client 自身 shared_ptr"形成的引用环——
    // 那种环会让 Client 永远不析构，直到回调被清空或替换。
    //
    // 实现是纯赋值、不加锁：因此必须遵守与 setter 相同的约束，只能在对象
    // 停止后、且没有回调正在执行时调用（最稳妥的时机是 pool.stop() 之后，
    // 或对象从未 start()）。不要在回调内部调用——那会销毁正在执行的回调
    // 对象。清除后对象回到未配置回调的初始状态（matcher 为空 = 流模式）。
    void clear_callbacks();

    // ---- 配置与回调（必须在 start() 之前设置一次，之后只读）----
    // io 线程直接读取这些字段、不加锁；因此上面的约束是正确性要求，
    // start() 之后调用 setter 会构成数据竞争。

    // 连接目标（远端 host + port）。必须在 start() 之前设置；host 为空
    // 或 port == 0 时 start() 记录一条错误日志并直接返回，不会发起连接。
    void set_endpoint(std::string host, std::uint16_t port);

    void set_reconnect(int max_attempts, int interval_ms,
                       reconnect_policy_fn fn = {});
    void set_heartbeat(int interval_ms, std::string content,
                       heartbeat_content_fn fn = {});
    void set_recv_timeout(int millis);          // 0 = 禁用
    void set_connect_timeout(int millis);       // 0 = 禁用

    // streambuf 收缩策略（语义同 Session::set_shrink_policy，设计文档 3.4）：
    // 交付过一条至少 threshold 字节的消息后，若连续 below_count 条消息都低于
    // 该阈值，则释放内部缓冲区。**默认关闭**，显式设置后对客户端建立的每个
    // 会话生效——包括断线重连后的新会话。
    // threshold == 0 或 below_count <= 0 表示不收缩。
    // 与其它配置一样：必须在 start() 之前设置，运行期由 io 线程无锁读取。
    void set_shrink_policy(std::size_t threshold, int below_count);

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
    // 由 create() 调用；shared_ptr 是唯一合法的持有方式，因此不公开。
    Client(io_context_pool& pool);

    io_context_pool& pool_;
    std::string host_;         // set_endpoint() 设置，start() 前固定
    std::uint16_t port_ = 0;   // set_endpoint() 设置，start() 前固定
    std::atomic<net::io_context*> io_{nullptr}; // 由 start() 设置，跨线程读取
    std::unique_ptr<net::ip::tcp::resolver> resolver_; // 仅 io 线程访问

    // ---- 生命周期状态 ----
    // started_/user_stop_/attempts_/ever_connected_/connecting_ 由用户线程
    // （start/stop/~Client）与 io 线程共同访问，全部用 std::atomic；读写
    // 两侧都不加锁。session_ 走 C++17 原子快照（见下）。
    // suppress_session_close_/last_wait_ms_ 仅 io 线程访问，普通类型即可。
    std::atomic<bool> started_{false};
    std::atomic<bool> user_stop_{false};
    // 由 atomic_load/store/exchange 自由函数访问（C++17）；用户线程读
    // （send/is_connected/session()）与 io 线程写并发，禁止普通赋值。
    session_ptr session_;
    std::atomic<bool> ever_connected_{false};
    std::atomic<bool> connecting_{false};
    bool suppress_session_close_ = false;
    std::atomic<int> attempts_{0};
    int last_wait_ms_ = -1;
    std::atomic<bool> running_{false};

    // ---- 配置（start() 前设置一次，之后只读）----
    int max_reconnect_ = 0; // 无策略函数时 <= 0 表示不限次数
    int reconnect_interval_ms_ = 3000;
    reconnect_policy_fn reconnect_fn_;
    int hb_interval_ms_ = 0;
    std::string hb_content_;
    heartbeat_content_fn hb_fn_;
    int recv_timeout_ms_ = 0;
    int connect_timeout_ms_ = 0;
    // streambuf 收缩策略：默认关闭（0/0），显式 set_shrink_policy 才启用。
    std::size_t shrink_threshold_ = 0;
    int shrink_below_count_ = 0;
    socket_options sock_opts_;
    tls_config tls_cfg_;
    void* user_data_ = nullptr;
    matcher_fn matcher_;

    // ---- 回调（start() 前设置一次，之后只读）----
    std::function<void()> on_connected_;
    std::function<void(const error_code&, bool)> on_connect_failed_;
    std::function<void(const error_code&, bool)> on_disconnected_;
    client_data_callback on_data_;

    // ---- 定时器（仅 io 线程访问）----
    std::unique_ptr<net::steady_timer> connect_timer_;
    std::unique_ptr<net::steady_timer> reconnect_timer_;
    std::unique_ptr<net::steady_timer> hb_timer_;

    // ---- 内部实现（定义在 src/client.cpp）----
    bool still_current(const session_ptr& sess);
    void connect_flow_start();
    void do_connect(const net::ip::tcp::resolver::results_type& results);
    void on_connected_success(const session_ptr& sess);
    void on_connect_timeout();
    void handle_error(const error_code& ec);
    void session_closed_on_io(const error_code& ec);
    void finish_attempt(const error_code& ec);
    bool decide_reconnect();
    void schedule_reconnect();
    void do_user_stop();
    void start_hb();
    void stop_hb();
    void hb_tick();
};

} // namespace netfw
