// netfw/session.hpp - 统一的 Session 模型（设计文档 2 与 3）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/socket_options.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <string>

namespace netfw {

class SessionManager;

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

// 同时表示客户端连接与服务端会话的统一对象。所有内部读/写/定时器工作
// 都绑定在同一个 io_context 上（设计文档 7.1）——socket 在创建时就与该
// io_context 绑定（服务端由 Server 在 accept 之前选定目标上下文，客户端
// 用自己的上下文）。由于 io_context_pool 每个 io_context 只由一个线程运行，
// asio 的 completion 派发已经串行化了回调——既不使用 strand，也不需要把
// handler post 回自己（见 src/session.cpp 中的串行化说明）。
// send()/start()/close() 及各个 setter 可以从任意线程调用：已在会话 io
// 线程上时就地执行，否则投递。数据入队到由 send_mutex 保护的异步发送队列。
class Session : public std::enable_shared_from_this<Session> {
public:
    // `tls` 选择传输方式；`mgr`（可选；客户端会话传空）把会话注册到管理器
    // 以便管理（服务端侧）。会话对 manager 持有弱引用，因此会话永远不会
    // 延长 manager 的生命周期，在服务端已消失后关闭会话也是安全的。
    Session(net::io_context& io, const std::shared_ptr<SessionManager>& mgr,
            const socket_options& opts, const tls_config& tls);
    ~Session();

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    // ---- 生命周期 -------------------------------------------------------
    // 挂接一个已 accept 的 socket（服务端侧）；客户端侧的打开+连接
    // 由 Client 负责。
    // 约束：socket 必须是用本会话的 io_context 构造的。asio 的 I/O 对象
    // 在构造时就把执行上下文固化进 executor，move 不会换绑；传进来一个
    // 绑在别的 io_context 上的 socket，会让它的反应堆注册和 completion
    // 派发都留在那个上下文里，会话的串行化前提（见类注释）随之失效。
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
    // send() 重载按值接收 `std::string`：当调用方持有右值时（例如
    // client.send(line + "\n") 本来就会构造临时对象），负载直接 move
    // 进发送队列而不再拷贝。传左值仍然可用，但会退化为一次拷贝，
    // 与之前行为完全一致。
    void send(std::string data);
    void send(const std::uint8_t* data, std::size_t len);

    // 解码回调（设计文档 3）。
    // 服务端签名接收会话参数；客户端包装时忽略会话参数。
    // 约束同 set_on_closed：开始收发之前设置一次，之后只读；不要在
    // on_data 回调内部替换（会销毁正在执行的回调对象）。on_data 是每次
    // 读都走的路径，因此这里刻意不加锁、不做拷贝。
    void set_on_data(session_data_callback callback);

    // 包模式：设置 matcher 后，框架只在 matcher 报告完整包时才交付数据
    // （设计文档 3.3 模式 2）。约束同 set_on_data。
    void set_matcher(matcher_fn matcher);

    // 会话最终关闭时恰好调用一次（属主钩子）。
    // 约束（这也是本 setter 不加锁的理由）：必须在会话开始收发之前设置
    // 一次，之后只读。框架侧（Server/Client）都在会话自己的 io 线程上设置，
    // 与 notify_closed 的读取天然串行；调用方若从其他线程设置，需自行保证
    // 读写之间有 happens-before（例如先 post 到会话 io 线程）。
    // 不要在 on_closed 回调内部调用本函数——那会销毁正在执行的回调对象。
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
    void set_shrink_policy(std::size_t threshold, int below_count);

    // SessionManager 使用的会话 id。
    static std::uint64_t next_id();

private:
    struct Impl;
    std::unique_ptr<Impl> d_;

    std::uint64_t id_;
};

} // namespace netfw