1. 1. 以下是结合您最新两点补充（**TLS 编译期自动检测** 和 **客户端 Start/Stop 生命周期**）后的**最终审核版设计文档**。

      该版本已完全覆盖所有需求，逻辑严密，接口定义清晰，可直接用于 AI 代码生成。

      ---

      # 需求：基于 C++ Asio 的高性能 TCP 客户端与服务端框架

      实现一个支持 Plain TCP 与 TLS 的异步网络通信框架，包含客户端与服务端。框架需具备 `io_context` 线程池、统一的 Session 智能指针模型、基于返回值控制的数据解码机制、自动重连、心跳、超时检测及完善的日志与回调系统。

      ---

      ## 1. 核心架构与基础设施

      ### 1.1 `io_context` 线程池
      - 实现一个 `io_context_pool`，内部维护多个线程，每个线程运行一个独立的 `asio::io_context`。
      - 客户端和服务端的网络 IO 任务均通过该池分配 `io_context` 执行，实现线程复用与负载均衡。
      - 提供启动 (`run`) 和停止 (`stop`) 接口。

      ### 1.2 Asio 兼容层与 TLS 能力检测
      - **多版本支持**：必须兼容 独立 Asio (`asio::`)、Boost.Asio 1.62 (`boost::asio::`) 以及 新版 Boost.Asio。通过统一的命名空间别名（如 `namespace net = ...`）和宏封装屏蔽底层 API 差异。
      - **TLS 编译期自动检测**：
        - 构建系统需自动检测是否存在 OpenSSL 或其他 TLS 库。
        - **若检测到 TLS 库**：同时编译 Plain TCP 和 TLS 支持，运行时可通过配置选择使用哪种模式（**非互斥宏**）。
        - **若未检测到 TLS 库**：仅编译 Plain TCP 支持，TLS 相关接口自动降级或忽略，用户代码无需修改（**用户无感知**）。
        - 使用能力宏（如 `NET_HAS_TLS`）控制编译，而非模式互斥宏。

      ### 1.3 日志系统
      - 提供全局或实例级别的日志回调接口：
        ```cpp
        enum class LogLevel { DEBUG, INFO, WARN, ERROR };
        void set_logger(std::function<void(LogLevel level, const std::string& msg,
                                           const char* filename, const char* func,
                                           uint32_t line)> logger);
        ```
      - 框架内部的连接状态、错误、心跳、超时、内存收缩等关键节点需输出日志。

      ---

      ## 2. 统一的 Session 模型

      将客户端连接和服务端会话统一抽象为 `Session` 对象，使用智能指针管理：
      ```cpp
      using session_ptr = std::shared_ptr<Session>;
      ```

      **`Session` 对象需具备以下能力：**
      - **数据发送**：`void send(const uint8_t* data, size_t len);` / `void send(const std::string& data);` (内部维护异步发送队列，保证线程安全)。
      - **连接控制**：`void close();` (主动关闭连接，取消所有未完成的异步操作)。
      - **信息获取**：获取远端 IP/Port、本地 IP/Port、是否 TLS、当前连接状态等。
      - **上下文绑定**：支持绑定用户自定义上下文 `void set_user_data(void*)` 和 `void* user_data()`。
      - 会话管理:服务端有专门的会话管理类
      
      ---
      
      ## 3. 数据接收与解码机制 (核心)
      
      统一使用 `on_data` 回调处理接收到的数据，摒弃复杂的解码器接口，通过**返回值**控制底层 `streambuf` 的消费行为。
      
      ### 3.1 回调签名
      - **服务端**：`std::function<int32_t(const session_ptr& session, const uint8_t* data, size_t len)>`
      - **客户端**：`std::function<int32_t(const uint8_t* data, size_t len)>` 
      
      ### 3.2 返回值语义 (至关重要)
      - **`> 0`**：表示成功处理了 `N` 个字节。框架底层会对 `streambuf` 执行 `consume(N)`。
      - **`0`**：表示当前数据不足（半包），需要继续读取。框架底层**不执行** `consume`，保留数据等待下次读取。
      - **`< 0`**：表示解码或处理发生严重错误。框架底层将主动关闭该连接。
      
      ### 3.3 两种接收模式
      1. **未设置解码器（流模式 / `async_read_some`）**：
         - 底层读到任意数据即触发 `on_data`。用户通过返回值自行处理粘包/半包逻辑。
         
      2. **设置了解码器（包模式 / `async_read_until`）**：
         
         - 底层使用用户提供的 `match_condition` 签名为
         
           ```c++
           using streambuf_const_iter = asio::buffers_iterator<asio::streambuf::const_buffers_type>;
           std::pair<streambuf_const_iter, bool>(streambuf_const_iter begin, streambuf_const_iter end)
           参考 https://www.boost.org/doc/libs/latest/doc/html/boost_asio/reference/async_read_until/overload8.html
           ```
         
            匹配完整包。匹配成功后触发 `on_data`，传入的即为**完整包**。返回值主要用于错误控制（`<0` 断开，`>0` 消费整包）。
      
      ### 3.4 `streambuf` 内存收缩优化
      - 当接收到超大消息导致 `streambuf` 内存剧增后，如果后续收到消息较小，就应该收缩内存。
      - 比如收到的消息大小达到阈值后，后续连续N条消息都没有再达到阈值就收缩。这个阈值和消息数目都可以从外部设置。
      - **默认关闭**：不显式设置收缩策略时不会收缩；需要时用 `Session::set_shrink_policy()` / `Client::set_shrink_policy()` / `SessionManager::set_default_shrink_policy()` 启用。
      
      ---
      
      ## 4. 客户端设计与回调
      
      ### 4.1 客户端生命周期管理
      - 提供 `start()` 和 `stop()` 接口，支持**多次启停**。
      - **`start()`**：
        - 初始化客户端资源。
        - 启动连接流程（若配置了自动连接）。
        - 启动心跳、超时等定时器。
      - **`stop()`**：
        - 停止客户端，关闭当前连接。
        - 取消重连、心跳、超时定时器。
        - 释放资源，但保留配置，允许再次调用 `start()`。
      - **主动停止行为**：调用 `stop()` 后，触发 `on_disconnected(ec=operation_aborted, will_reconnect=false)`，且不再自动重连。
      
      ### 4.2 连接与重连机制
      - 支持域名解析、IPv4/IPv6 直连，支持连接超时设置。
      - **重连接口**：
        ```cpp
        void set_reconnect(
            int max_reconnect_attempts, 
            int reconnect_interval_ms,
            std::function<std::pair<bool, int>(int current, int max, int default_wait_ms)> fn = {}
        );
        ```
        - 若 `fn` 为空：按固定间隔和最大次数重连。
        - 若 `fn` 存在：每次重连前调用。返回 `<bool, int>`，`bool` 决定是否继续重连，`int` 决定本次实际等待的毫秒数（支持动态退避）。
        - **注意**：若是外部主动调用 `stop()` 或 `close()`，则**禁止**触发自动重连。
      
      ### 4.3 客户端状态回调 (3 个核心回调)
      1. **`on_connected` (连接成功)**
         - **触发时机**：TCP 连接建立成功（若是 TLS，则包含 TLS 握手成功）。
         - **签名**：`std::function<void()>`
      2. **`on_connect_failed` (连接失败)**
         - **触发时机**：尝试连接时发生错误（超时、拒绝、DNS失败、**TLS握手失败**）。
         - **签名**：`std::function<void(const error_code& ec, bool will_reconnect)>`
         - **语义**：`will_reconnect == true` 表示还会继续重连；`false` 表示彻底放弃。
      3. **`on_disconnected` (连接后断开)**
         - **触发时机**：**曾经连接成功**，但后来链路断开（对端关闭、网络异常、接收超时、本地主动 `stop()`）。
         - **签名**：`std::function<void(const error_code& ec, bool will_reconnect)>`
         - **语义**：`will_reconnect == true` 表示准备重连；`false` 表示不再重连（如主动停止或重连耗尽）。
      
      ### 4.4 心跳机制
      - **心跳接口**：
        ```cpp
        void set_heartbeat(
            int heartbeat_interval_ms, 
            std::string heartbeat_content, 
            std::function<std::string(void*)> fn = {}
        );
        ```
        - `interval_ms > 0` 时启用定时器。优先调用 `fn(user_data)` 获取动态心跳内容；若 `fn` 为空，则发送固定的 `heartbeat_content`。
      
      ---
      
      ## 5. 服务端设计与回调
      
      ### 5.1 监听与多线程
      - 支持监听指定地址/端口（IPv4/IPv6）。新连接 Accept 后，将其分配到 `io_context_pool` 中的某个 `io_context` 运行其 `Session`。
      
      ### 5.2 服务端生命周期回调 (4 个核心回调)
      1. **`on_accept` (连接到来)**
         - **触发时机**：TCP Accept 成功。对 TLS 而言，此时尚未握手。
         - **签名**：`std::function<void(const session_ptr& session)>`
      2. **`on_tls_handshake` (TLS 握手结果)**
         - **触发时机**：仅 TLS 模式触发。`ec == success` 表示成功，否则表示失败。
         - **签名**：`std::function<void(const error_code& ec, const session_ptr& session)>`
      3. **`on_connect` (最终连接成功)**
         - **触发时机**：普通 TCP 在 `on_accept` 后触发；TLS 在 `on_tls_handshake` 成功后触发。触发后连接进入业务可用状态。
         - **签名**：`std::function<void(const session_ptr& session)>`
      4. **`on_close` (连接关闭)**
         - **触发时机**：连接彻底关闭（主动关闭、超时、对端断开、TLS握手失败、解码错误等）。
         - **签名**：`std::function<void(const error_code& ec, const session_ptr& session)>`
      
      ### 5.3 会话管理
      - 支持全局配置默认的心跳、超时、Socket 选项，也支持针对单个 `session_ptr` 进行覆盖设置。支持主动关闭指定 `session_ptr`。
      
      ---
      
      ## 6. 通用配置与 Socket 选项
      
      客户端和服务端均支持以下配置：
      1. **接收超时**：一段时间内未收到任何数据则触发超时关闭（`ec = timed_out`）。
      2. **Socket 选项**：支持设置 `SO_RCVBUF`, `SO_SNDBUF`, `TCP_NODELAY`, `SO_KEEPALIVE` 及平台相关的 Keepalive 参数。
      3. **TLS 配置**：支持加载证书、设置验证模式等（仅在编译期检测到 TLS 库时生效）。
      
      ---
      
      ## 7. 线程安全与生命周期约束
      
      1. **异步串行化**：同一个 `Session` 内部的读、写、定时器操作必须绑定到同一个 `io_context`（或使用 `strand`），避免并发竞争。
      2. **生命周期管理**：使用 `shared_ptr` 和 `weak_ptr` 结合 Asio 的异步回调机制，确保在 `Session` 销毁后，不会触发悬空回调。`Server` / `Client` 本身也必须由 `std::shared_ptr` 持有，只能通过 `Server::create()` / `Client::create()` 工厂创建（构造函数私有），客户端的目标地址用 `set_endpoint(host, port)` 在 `start()` 前配置：它们的异步回调只持 `weak_ptr`，最后一个 `shared_ptr` 释放时对象析构，并把 acceptor、定时器、resolver、会话的清理 post 回各自所属的 `io_context`。
      3. **安全关闭**：调用 `close()` 或 `stop()` 时，必须取消所有关联的 `async_read`, `async_write`, `timer` 操作。
      4. **回调引用环**：用户回调保存在 `Client` / `Server` / `Session` 对象内部；按值捕获对象自身的 `shared_ptr` 会形成引用环，使对象永不析构（`stop()` 也不能打破）。推荐用 `weak_ptr` 捕获；已经形成环的，可以在对象停止后用 `clear_callbacks()` 断开（该方法不新增锁）。
      
      ---
      
      ## 8. 错误码规范
      
      所有回调中的 `error_code` **必须使用 Asio 原生错误码**，禁止自定义错误码体系。
      
      | 场景                    | 推荐错误码                                                   |
      | ----------------------- | ------------------------------------------------------------ |
      | 本地主动关闭 / 取消操作 | `asio::error::operation_aborted`                             |
      | 连接 / 接收超时         | `asio::error::timed_out`                                     |
      | 对端正常关闭            | `asio::error::eof`                                           |
      | 网络异常 / 连接重置     | `asio::error::connection_reset` / `connection_refused`       |
      | TLS 握手失败            | `asio::ssl::error::handshake_failed` / `certificate_verify_failed` |
      
      ---
      
      **审核说明**：
      此版本已完全吸收您关于“**TLS 编译期自动检测与用户无感知降级**”以及“**客户端 Start/Stop 多次启停**”的要求。逻辑闭环完整，可直接用于指导代码生成。