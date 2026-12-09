// netfw/session.hpp - 统一的 Session 模型（设计文档 2 与 3）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/socket_options.hpp"

#include <atomic>
#include <cstddef>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

namespace netfw {

class SessionManager;

namespace detail {
class Transport; // 定义在 netfw/detail/transport.hpp，不引入公共头
class send_core;
}

enum class SessionState {
    Disconnected, // 已创建，尚未建立连接
    Connecting,   // TCP 连接 / TLS 握手进行中
    Connected,    // 业务可用
    Closed        // 终态
};

class Session;
using session_ptr = std::shared_ptr<Session>;

// 服务端数据回调（设计文档 3.1）。返回值语义：
//   > 0 ：已处理 N 字节，框架从 streambuf 中消费 N 字节
//   == 0：数据不完整（半包），保留缓冲继续读
//   < 0 ：致命错误，框架关闭该会话
using session_data_callback =
    std::function<std::int32_t(const session_ptr&, const std::uint8_t*, std::size_t)>;

// 客户端数据回调（语义相同，无会话参数）。
using client_data_callback =
    std::function<std::int32_t(const std::uint8_t*, std::size_t)>;

// 同时表示客户端连接与服务端会话的统一对象。所有读/写/定时器都绑定在同一个
// io_context 上（socket 在创建时就绑定它，见设计文档 7.1）。io_context_pool
// 保证每个 io_context 只由一个线程 run，所以 asio 的 completion 派发已经串行
// 化了回调：不需要 strand，也不需要把 handler post 回自己。
// send()/start()/close() 及各个 setter 可以从任意线程调用：已在会话 io 线程
// 上时就地执行，否则投递。
class Session : public std::enable_shared_from_this<Session> {
public:
    // `tls` 选择传输方式；`mgr`（可选；客户端会话传空）把会话注册到管理器
    // 以便管理（服务端侧）。`send_core`（可选）是跨连接复用的发送队列：
    // Client 传入自己持有的实例，使 Client::send() 不必再查/持有会话；
    // 服务端会话传空，由 Session 自建。
    Session(net::io_context& io, const std::shared_ptr<SessionManager>& mgr,
            const socket_options& opts, const tls_config& tls,
            std::shared_ptr<detail::send_core> send_core = nullptr);
    ~Session();

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    // 挂接一个已 accept 的 socket（服务端侧）；客户端侧的打开+连接由
    // Client 负责。约束：socket 必须用本会话的 io_context 构造——asio 在
    // 构造时就把执行上下文固化进 executor，move 不会换绑，绑错上下文会
    // 破坏本会话"所有 I/O 在同一线程串行"的前提。
    void attach_socket(net::ip::tcp::socket&& socket);

    // 启动接收循环和定时器（接收超时 / 心跳）。
    void start();

    // 主动关闭连接；取消所有挂起的异步操作。
    // on-closed 通知恰好触发一次。
    void close();

    // TLS 握手（服务端侧在 on_accept 之后驱动；客户端侧在 TCP 连接
    // 之后驱动）。非 TLS 时为 no-op，直接以成功回调返回。
    void async_handshake(std::function<void(const error_code&)> callback);

    // 把会话标记为 TLS 客户端侧（context/握手角色）。
    // 启用 TLS 时必须在 attach_socket() 之前调用。服务端保持默认（false）。
    void set_tls_client_role(bool as_client);

    // ---- 数据 ------------------------------------------------------------
    // 按值接收负载：右值调用方（如 send(line + "\n")）直接 move 进队列，
    // 左值调用方退化为一次拷贝。
    // 返回 true = 已放入发送队列；false = 未连接/会话正在关闭/空负载，
    // 消息被丢弃。返回值不代表已送达对端。
    bool send(std::string data);
    bool send(const std::uint8_t* data, std::size_t len);
    // 解码回调（设计文档 3）。服务端签名带会话参数，客户端包装时忽略。
    // 约束：开始收发前设置一次，之后只读；不要在 on_data 内部替换（会
    // 销毁正在执行的回调对象）。on_data 每次读都走，因此不加锁、不拷贝。
    void set_on_data(session_data_callback callback);

    // 包模式：设置 matcher 后，框架只在 matcher 报告完整包时才交付数据
    // （设计文档 3.3 模式 2）。约束同 set_on_data。
    void set_matcher(matcher_fn matcher);

    // 会话最终关闭时恰好调用一次（属主钩子）。约束同 set_on_data：开始
    // 收发前设置一次、之后只读；不要在 on_closed 回调内部调用。
    void set_on_closed(std::function<void(const error_code&)> callback);

    // ---- 信息 ------------------------------------------------------------
    std::uint64_t id() const { return id_; }
    SessionState state() const;
    bool is_open() const;
    bool is_tls() const;

    std::string remote_ip() const;
    std::uint16_t remote_port() const;
    std::string local_ip() const;
    std::uint16_t local_port() const;

    void* user_data() const;
    void set_user_data(void* data);

    // ---- 单会话调优（设计文档 5.3）------------------------------
    // 流模式下单次异步读最多向内部 streambuf 准备多少字节（默认 64 KiB）。
    // 0 表示恢复默认；超出 [512 B, 1 MiB] 会被夹紧。
    // 注意：**不影响包模式**——matcher 路径走 asio::async_read_until，
    // 读取量由 asio 自己决定（至少 512、封顶 64 KiB）。
    // 可从任意线程调用；transport 已建立时立即生效，只影响之后发起的读。
    void set_read_chunk(std::size_t bytes);
    std::size_t read_chunk() const;

    // 接收超时（毫秒）；0 表示禁用。窗口内没有数据到达时以
    // net::error::timed_out 触发关闭。
    void set_recv_timeout(int millis);
    int  recv_timeout() const;

    // 心跳：每 `millis` 毫秒发送一次 `content`。0 表示禁用。
    // set_heartbeat 与 heartbeat_content() 均可在任意线程调用
    // （前者 post 到 io 线程写入，后者读受 mutex 保护的快照）。
    void set_heartbeat(int millis, std::string content);
    int  heartbeat_interval() const;
    std::string heartbeat_content() const;

    // streambuf 内存收缩策略（设计文档 3.4）：在交付过一条至少
    // `threshold` 字节的消息之后，若连续 `below_count` 条消息都低于
    // 该阈值，则释放内部缓冲区。
    // **默认关闭**（threshold == 0 或 below_count <= 0 时不收缩）；
    // 需要时显式调用启用。
    void set_shrink_policy(std::size_t threshold, int below_count);

    // SessionManager 使用的会话 id。
    static std::uint64_t next_id();

private:
    // ------------------------------------------------------------------
    // 绝大部分成员只由会话 io 线程访问（socket、定时器都绑定在该
    // io_context 上，且它只被一个线程 run）。切勿多线程 run 同一个
    // io_context，除非重新引入 strand 之类的串行化。需要跨线程访问的
    // 字段用原子量或 mutex，见各字段注释。
    // ------------------------------------------------------------------
    net::io_context& io_;
    std::weak_ptr<SessionManager> mgr_; // 未被管理时为空（客户端侧）
    socket_options opts_;
    tls_config tls_;
    bool tls_client_role_ = false; // 通过 Session::set_tls_client_role 设置

    // read_chunk_ 的初值来自 session.cpp 里的 detail::kDefaultReadChunk，
    // 因此在构造函数初始化列表里赋值，不把 detail 常量复制进公共头。
    std::atomic<std::size_t> read_chunk_; // 流模式单次读块大小，见 set_read_chunk
    // streambuf 收缩策略：默认关闭，显式 set_shrink_policy 才启用。
    std::size_t shrink_threshold_ = 0;
    int shrink_below_count_ = 0;

    std::uint64_t id_;

    std::unique_ptr<detail::Transport> transport_;
    std::unique_ptr<streambuf> buf_;

    std::atomic<SessionState> state_{SessionState::Disconnected};
    std::atomic<void*> user_data_{nullptr};
    std::atomic<bool> reading_{false};
    std::weak_ptr<Session> weak_self_; // 由 attach_socket()/start() 设置

    session_data_callback on_data_;
    matcher_fn matcher_;
    std::function<void(const error_code&)> on_closed_;
    // 原子 test-and-set，保证 on_closed 恰好触发一次（可能从非 io 线程关闭）。
    std::atomic<bool> closed_notified_{false};

    // ---- 异步发送队列 ----
    // 队列本身可以跨连接复用（Client 持有的 send_core）；Session 只在
    // attach 期间拥有排空权。write_buf_ 是当前在飞消息的缓冲区（io 线程
    // 独占）：地址稳定，asio 的 async_write 可以安全引用它直到完成回调。
    std::shared_ptr<detail::send_core> send_core_;
    std::string write_buf_;

    // ---- 定时器 ----
    std::unique_ptr<net::steady_timer> recv_timer_;
    std::unique_ptr<net::steady_timer> hb_timer_;
    std::atomic<int> recv_timeout_ms_{0};
    std::atomic<int> hb_interval_ms_{0};
    // hb_content_ 只在 io 线程读写（set_heartbeat 也 post 过去），无需加锁；
    // heartbeat_content() 可从任意线程调用，读的是下面的快照。
    std::string hb_content_;
    mutable std::mutex hb_snapshot_mutex_;
    std::string hb_content_snapshot_;

    // ---- streambuf 收缩策略（设计文档 3.4）----
    bool saw_big_message_ = false;
    int below_streak_ = 0;

    // ---- 内部实现（定义在 src/session.cpp）----
    void do_read();
    void on_read_some_done(const error_code& ec, std::size_t n);
    void on_read_until_done(const error_code& ec, std::size_t matched);
    void do_write();
    void close_internal(const error_code& ec);
    void notify_closed(const error_code& ec);
    void arm_recv_timer();
    void on_recv_timeout();
    void arm_hb_timer();
    void hb_fire();
    void maybe_shrink(std::size_t delivered);
};

} // namespace netfw