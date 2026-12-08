// netfw/session.hpp - 统一的 Session 模型（设计文档 2 与 3）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/socket_options.hpp"

#include <atomic>
#include <cstddef>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

namespace netfw {

class SessionManager;

namespace detail {
class Transport; // 定义在 netfw/detail/transport.hpp，不引入公共头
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

// 同时表示客户端连接与服务端会话的统一对象。所有内部读/写/定时器工作
// 都绑定在同一个 io_context 上（设计文档 7.1）——socket 在创建时就与该
// io_context 绑定（服务端由 Server 在 accept 之前选定目标上下文，客户端
// 用自己的上下文）。由于 io_context_pool 每个 io_context 只由一个线程运行，
// asio 的 completion 派发已经串行化了回调——既不使用 strand，也不需要把
// handler post 回自己（见下方"会话内部状态"注释）。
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
    // **默认关闭**（threshold == 0 或 below_count <= 0 时不收缩）；
    // 需要时显式调用启用。
    void set_shrink_policy(std::size_t threshold, int below_count);

    // SessionManager 使用的会话 id。
    static std::uint64_t next_id();

private:
    // ------------------------------------------------------------------
    // 会话内部状态（原 Session::Impl）。Session 只以 shared_ptr 存在，
    // 异步回调通过 weak_from_this()/shared_from_this() 保活，因此内部
    // 状态直接作为成员，不再套一层 pimpl。
    //
    // 绝大部分成员只由会话的 io 线程访问：socket 在创建时就绑定了本会话
    // 的 io_context，定时器也建在它上面，而 io_context_pool 保证每个
    // io_context 只由一个线程 run，completion handler 的派发天然串行。
    // 切勿在多个线程上 run 同一个 io_context，除非在这里重新引入 strand
    //（或等效的串行化机制）。需要跨线程访问的字段单独用原子量或 mutex
    // 保护，见各字段注释。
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
    // 修复 LOGIC-019：closed_notified 此前是普通 bool，notify_closed 的
    // check-then-set 在存在非 io 线程关闭路径时构成竞态（可能触发
    // on_closed 两次，违反 session.hpp 中"恰好一次"的契约）。改为 atomic
    // 并用 exchange 做原子 test-and-set。
    std::atomic<bool> closed_notified_{false};

    // ---- 异步发送队列（线程安全入口）----
    std::mutex send_mutex_;
    std::deque<std::string> send_queue_;
    // `writing` = "有一次排空在途"：已经 kick 出去但还没跑的 do_write，
    // 或者正在等 completion 的那次 async_write。用 atomic 是因为它也会被
    // 不持有 send_mutex 的路径清除（do_write 的提前返回、写错误）。
    //
    // 为什么不能用"队列是否为空"代替：从 do_write 直接把队首当缓冲区写
    // 之后，**飞行中的那条消息仍留在队首**，于是"队列非空"同时表示
    // "有一条正在写"和"有待写的消息"，两者无法区分。任何多出来的一次
    // do_write 都只会再次取到同一个队首、对同一块缓冲区发起第二次
    // async_write —— 对端收到重复字节，且两次写交错会撕裂消息。而"多出
    // 来的一次"是真实存在的：send() 的 kick 在跨线程调用时是 post，队首
    // 状态在它跑之前还会变化；启动失败的重试 post 也可能与 send() 的
    // kick 撞在一起。
    std::atomic<bool> writing_{false};

    // ---- 定时器 ----
    std::unique_ptr<net::steady_timer> recv_timer_;
    std::unique_ptr<net::steady_timer> hb_timer_;
    // 修复 STATEINV-002：半包（on_data 返回 0）后延迟重读用的 timer。
    // 必须是成员（不能是栈上局部），否则 async_wait 挂起后函数返回、
    // timer 析构会取消挂起的等待。
    std::unique_ptr<net::steady_timer> resume_timer_;
    std::atomic<int> recv_timeout_ms_{0};
    std::atomic<int> hb_interval_ms_{0};
    // 修复 RACE-001（方案 A）：hb_content 的写入（set_heartbeat）通过
    // post 到会话 io 线程完成，读取（hb_fire）也在 io 线程，二者串行，
    // 因此无需互斥。heartbeat_content() 作为任意线程可调的 public
    // getter，读的是下方受 mutex 保护的快照（修复 F3）。
    std::string hb_content_;
    // 修复 F3：getter 可从任意线程调用，不能无锁读 io 线程独占的
    // hb_content。写入方（io 线程）在更新 hb_content 后同步刷新此快照；
    // getter 只读快照，不阻塞 hb_fire 的无锁路径。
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