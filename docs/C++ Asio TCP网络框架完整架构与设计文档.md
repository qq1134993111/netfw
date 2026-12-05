# C++ Asio TCP/TLS 网络框架完整架构与设计文档

> 本文档将 **v2.0 终稿** 与 **v2.1 分模块补丁** 全量合并为一篇可直接用于工程落地、代码评审与 WSL/CI 门禁验收的完整规格书。参考 `asio2` 的 CRTP 组件化与门面拆分风格，完整覆盖多版本 Asio 兼容、非互斥 TLS 编译、少锁/无锁配置、防死锁同步启停、自定义内存分配器、`streambuf` 消费与收缩控制、发送背压及 Sanitizers 验证。

## 目录

1. [架构总览与设计原则](https://www.google.com/search?q=%231-架构总览与设计原则)
2. [目录结构与 CRTP 门面设计](https://www.google.com/search?q=%232-目录结构与-crtp-门面设计)
3. [编程规范与注释约定](https://www.google.com/search?q=%233-编程规范与注释约定)
4. [多版本 Asio 兼容层与 TLS 非互斥编译](https://www.google.com/search?q=%234-多版本-asio-兼容层与-tls-非互斥编译)
5. [日志系统与 `IoContextPool`](https://www.google.com/search?q=%235-日志系统与-iocontextpool)
6. [核心状态机、回调契约与错误码边界](https://www.google.com/search?q=%236-核心状态机回调契约与错误码边界)
7. [分模块详细设计（CRTP 组件化）](https://www.google.com/search?q=%237-分模块详细设计crtp-组件化)
8. [模块组合关系与跨模块联动规则](https://www.google.com/search?q=%238-模块组合关系与跨模块联动规则)
9. [并发安全、生命周期与防死锁启停](https://www.google.com/search?q=%239-并发安全生命周期与防死锁启停)
10. [CMake 构建、vcpkg 代理与 WSL 验证门禁](https://www.google.com/search?q=%2310-cmake-构建vcpkg-代理与-wsl-验证门禁)
11. [最小使用示例](https://www.google.com/search?q=%2311-最小使用示例)

## 1. 架构总览与设计原则

- **门面拆分（对齐 `asio2`）**：Plain TCP 与 TLS 分离为独立门面类（`TcpServer` / `TcpClient` / `TcpSession` 与 `TcpsServer` / `TcpsClient` / `TcpsSession`），避免单类拆散到零碎文件中，同时将共性能力下沉到 CRTP 组件。
- **错误码边界**：
  - **所有回调与生命周期接口**：严格使用 Asio 原生 `error_code`（禁止自定义错误码体系）。
  - **主动发送接口 `Send`**：允许使用独立的发送结果码（区分入队成功、队列超限、未连接/已关闭、参数非法等）。
- **少锁/无锁原则**：静态配置在 `Start()` 前写入、运行期只读；状态跃迁优先使用原子变量或 `strand` 串行化；仅在全局日志替换、会话表跨线程查询/广播等确有必要处加锁。
- **异步串行化**：单连接的读、写、心跳、超时、重连与关闭均绑定到同一 `io_context`（或显式 `strand`）。

## 2. 目录结构与 CRTP 门面设计

```
netfw/
├── CMakeLists.txt
├── include/netfw/
│   ├── config.hpp                      # 能力宏、命名空间别名（namespace netfw = ...）
│   ├── log.hpp                         # LogLevel、SetLogger、宏短路封装
│   ├── error.hpp                       # 发送结果码（SendResult）与 Asio error_code 别名
│   ├── io_context_pool.hpp             # IoContextPool 声明与内联实现
│   ├── detail/
│   │   ├── asio_compat.hpp             # 独立 Asio / 新旧 Boost.Asio (含 1.62) 兼容
│   │   ├── allocator.hpp               # 自定义内存分配器与 Handler 适配
│   │   ├── component_read.hpp          # CRTP 读组件（流模式/包模式/streambuf 收缩）
│   │   ├── component_write.hpp         # CRTP 写组件（deque 队列/背压上限/串行发送）
│   │   ├── component_heartbeat.hpp     # CRTP 心跳组件
│   │   ├── component_timeout.hpp       # CRTP 接收超时组件
│   │   ├── component_reconnect.hpp     # CRTP 重连与动态退避组件
│   │   ├── component_socket.hpp        # Socket/Stream 所有权与 endpoint/关闭操作
│   │   ├── component_socket_config.hpp # CRTP Socket 选项配置组件（逐项独立设置）
│   │   └── component_tls.hpp           # CRTP TLS 组件（NET_HAS_TLS 启用时编译）
│   ├── tcp_session.hpp                 # TcpSession
│   ├── tcp_server.hpp                  # TcpServer + 会话管理
│   ├── tcp_client.hpp                  # TcpClient + 启停/重连
│   ├── tcps_session.hpp                # TcpsSession（NET_HAS_TLS）
│   ├── tcps_server.hpp                 # TcpsServer（NET_HAS_TLS）
│   └── tcps_client.hpp                 # TcpsClient（NET_HAS_TLS）
└── tests/
    ├── test_pool_and_compat.cpp
    ├── test_tcp_echo.cpp
    ├── test_tcps_mtls.cpp
    └── test_lifecycle_deadlock.cpp
```

## 3. 编程规范与注释约定

| **类别**                  | **规范**                                          | **示例**                                     |
| ------------------------- | ------------------------------------------------- | -------------------------------------------- |
| 类 / 结构体 / 枚举 / 函数 | 大驼峰（PascalCase）                              | `IoContextPool`, `TcpClient`, `SetLogger`    |
| 变量 / 参数 / 局部变量    | 蛇形命名（snake_case）                            | `recv_buf`, `max_send_bytes`                 |
| 类成员变量                | 后缀 `_`                                          | `io_context_pool_`, `send_queue_`, `strand_` |
| 全局变量 / 静态变量       | 前缀 `g_` / `s_`                                  | `g_logger`, `s_instance`                     |
| 注释                      | 以中文为主，Asio/TLS/CRTP/RAII 等专业术语保留英文 | `// 在 strand 上串行化发送队列`              |

## 4. 多版本 Asio 兼容层与 TLS 非互斥编译

### 4.1 多版本 Asio 兼容层（`detail/asio_compat.hpp`）

屏蔽三类后端差异：

1. **独立 Asio**（`NETFW_USE_STANDALONE_ASIO` -> `::asio`）
2. **新版 Boost.Asio**（`BOOST_VERSION >= 106600` -> `boost::asio`）
3. **老版 Boost.Asio 1.62**（`io_service`、`io_service::work`、`io_service::strand`）

关键封装点：

- `IoContextType`、`StrandType`、`WorkGuardType`、`ErrorCode`、`SystemError`
- `BuffersConstIter = netfw::asio::buffers_iterator<netfw::asio::streambuf::const_buffers_type>`
- `PostToStrand` / `DispatchToStrand` 与 `AsyncReadUntilMatch` 签名统一

### 4.2 TLS 编译期检测与非互斥编译

- 构建期探测 OpenSSL（或兼容 TLS 库），定义能力宏 `NET_HAS_TLS`（`1` 或未定义/降级）。
- **`NET_HAS_TLS` 开启时**：**同时编译** Plain TCP（`TcpServer`/`TcpClient`）与 TLS（`TcpsServer`/`TcpsClient`），运行时由业务按门面类/配置选择。
- **`NET_HAS_TLS` 关闭时**：仅编译 Plain TCP；不声明 `TcpsServer`/`TcpsClient`/`TcpsSession` 及相关连接类型，引用这些名称会产生编译错误。

## 5. 日志系统与 `IoContextPool`

### 5.1 日志接口

C++

```cpp
enum class LogLevel { Trace, Debug, Info, Warn, Error };

using LoggerCallback = std::function<void(
    LogLevel level,
    const std::string& msg,
    const char* filename,
    const char* func,
    uint32_t line)>;

void SetLogger(LoggerCallback logger);
```

- 支持全局默认回调与实例级覆盖；传入空回调关闭日志。
- 日志宏先做 `level` 短路，避免高频热路径格式化开销。

### 5.2 `IoContextPool`

- 维护 $N$ 个线程，每线程驱动独立的 `io_context`（配合 work guard 防止提前退出）。
- 客户端与服务端均通过池分配 `io_context`（轮询 / 最少会话数）。
- 接口：`Start()` / `Run()`、`Stop()`、`Join()`。
- **异常兜底**：每个工作线程的 `Run()` 内部包裹 `try/catch (const std::exception&)` 与 `catch (...)`，记录日志后继续或按策略隔离，防止单连接异常击穿线程池。

## 6. 核心状态机、回调契约与错误码边界

### 6.1 服务端（`using SessionPtr = std::shared_ptr<Session>;`）

- 支持 IPv4 / IPv6 监听与会话管理（按 ID/键检索、遍历、踢除、广播）。
- **4 个核心回调**（`error_code` 均为 Asio 原生）：
  1. `OnAccept(const SessionPtr& session)`：TCP Accept 成功（TLS 此时尚未握手）。
  2. `OnTlsHandshake(const SessionPtr& session, const error_code& ec)`：仅 TLS 模式触发。
  3. `OnConnect(const SessionPtr& session)`：TCP 在 `OnAccept` 后；TLS 在 `OnTlsHandshake` 成功后。
  4. `OnClose(const SessionPtr& session, const error_code& ec)`：彻底关闭时触发，**每个 Session 保证至多触发一次**。

### 6.2 客户端

- **3 个核心回调**（`error_code` 均为 Asio 原生）：
  1. `OnConnected()`：TCP 建立成功（TLS 含握手成功）。
  2. `OnConnectFailed(const error_code& ec, bool will_reconnect)`：建连阶段失败。
  3. `OnDisconnected(const error_code& ec, bool will_reconnect)`：建连后断开；主动 `Stop()` 触发 `operation_aborted` 且 `will_reconnect = false`。

### 6.3 主动发送结果码（独立于回调 `error_code`）

C++

```cpp
enum class SendResult : int32_t {
    Ok = 0,               // 已成功入队或投递
    NotConnected = -1,    // 未连接或已关闭
    QueueFull = -2,       // 超过发送字节上限，拒绝入队（不断连）
    InvalidArg = -3,      // 空指针或长度为 0
    InternalError = -4    // 调度/分配失败
};
```

提供 `int Send(const uint8_t* data, size_t len)` 与 `int Send(std::string data)`。

## 7. 分模块详细设计（CRTP 组件化）

设计原则：**门面按传输类型拆分**（`TcpServer` / `TcpClient` / `TcpsServer` / `TcpsClient`），不把单个门面类拆成零碎文件；**能力按正交模块沉淀**为 CRTP 组件，通过模板参数组合复用。

| **模块**            | **对应头文件**                   | **核心职责**                                                 | **线程与并发约束**                            | **对外/内部关键接口**                                        |
| ------------------- | -------------------------------- | ------------------------------------------------------------ | --------------------------------------------- | ------------------------------------------------------------ |
| **兼容层模块**      | `detail/asio_compat.hpp`         | 屏蔽独立 Asio、新版 Boost.Asio、Boost.Asio 1.62 的 `io_context`/`io_service`、`strand`、`work_guard`、`async_read_until` 差异 | 纯编译期定义，无运行时状态                    | `IoContextType`、`StrandType`、`ErrorCode`、`AsyncReadUntilMatch` |
| **分配器模块**      | `detail/allocator.hpp`           | 为读写缓冲与异步 Handler 提供自定义内存分配器（对齐 `asio2`） | 优先线程局部/无锁池，跨线程释放需安全         | `PoolAllocator<T>`、`HandlerAllocator`、`MakeAllocHandler`   |
| **网络读模块**      | `detail/component_read.hpp`      | 封装 `async_read_some`（流模式）与 `async_read_until`（包模式）、`streambuf` 消费（`>0`/`==0`/`<0`）及连续低水位收缩 | 绑定连接 `strand` / `io_context`              | `SetMatchCondition(...)`、`SetShrinkPolicy(threshold, streak)`、`StartRead()` |
| **网络写模块**      | `detail/component_write.hpp`     | 维护 `std::deque<std::string>` 串行发送队列、发送字节上限背压（超限拒入队不断连）、写完成回调 | 队列操作与 `async_write` 串行化               | `Send(const uint8_t*, size_t)`、`Send(std::string)`、`SetMaxSendBytes(size_t)` |
| **心跳模块**        | `detail/component_heartbeat.hpp` | 周期性触发心跳定时器，优先调用 `fn(user_data)` 生成动态载荷，否则发送固定内容 | 定时器绑定连接 `strand`，用 `weak_ptr` 防悬空 | `SetHeartbeat(interval_ms, content, fn)`、`StartHeartbeat()`、`StopHeartbeat()` |
| **超时模块**        | `detail/component_timeout.hpp`   | 检测接收空闲超时，超时后取消挂起读操作并触发关闭（`asio::error::timed_out`） | 每次收到有效数据重置，绑定连接 `strand`       | `SetReadTimeout(timeout_ms)`、`ResetReadTimeout()`、`CancelReadTimeout()` |
| **重连模块**        | `detail/component_reconnect.hpp` | 管理客户端断线/建连失败后的重试计数、固定间隔或动态退避 `fn`；主动 `Stop()`/`Close()` 禁用 | 仅客户端组合；状态跃迁受控防重入              | `SetReconnect(max_attempts, interval_ms, fn)`、`ScheduleReconnect()`、`CancelReconnect()` |
| **Socket 持有模块** | `detail/component_socket.hpp`    | 持有连接唯一的 `tcp::socket` 或 `ssl::stream`；提供 `Stream()`/`LowestLayer()`、安全关闭、endpoint 查询及静态 `ApplyOptions`/`ApplyAcceptorOptions` 实际选项应用 | 连接对象生命周期内独占 stream；静态函数不持有状态 | `Stream()`、`LowestLayer()`、`ShutdownAndClose()`、`CloseWithRst()`、`ApplyOptions(...)`、`ApplyAcceptorOptions(...)` |
| **Socket 配置模块** | `detail/component_socket_config.hpp` | 保存 `SO_RCVBUF`、`SO_SNDBUF`、`TCP_NODELAY`、`SO_KEEPALIVE`、平台 Keepalive 参数及地址/端口复用的 staged 快照 | 配置可预存，建连/Accept 时由 SocketComponent 应用 | `SocketConfigComponent`、`SetSocketRecvBufSize(...)`、`SetSocketSendBufSize(...)`、`SetSocketNoDelay(...)`、`SetSocketKeepAlive(...)`、`SetSocketReuseAddr(...)` |
| **TLS 模块**        | `detail/component_tls.hpp`       | `NET_HAS_TLS` 启用时封装 `SSL_CTX`、证书/私钥/CA 加载、单向/双向校验、SNI/ALPN 与握手；关闭时不定义 TLS 组件与门面 | `SSL_CTX` 构造后只读共享，单连接 stream 串行  | `LoadCerts(...)`、`SetVerifyMode(...)`、`AsyncHandshake(...)` |

### 7.1 `OnData` 消费语义与双模式（读模块细则）

- 回调签名：
  - 服务端：`int32_t(const SessionPtr& session, const uint8_t* data, size_t len)`
  - 客户端：`int32_t(const uint8_t* data, size_t len)`
- 返回值契约：`> 0` 消费 `N` 字节；`== 0` 半包保留；`< 0` 严重错误并主动关闭。
- **流模式**（未设 `match_condition`）：`async_read_some` 读到即触发 `OnData`。
- **包模式**（已设 `match_condition`）：`async_read_until` 使用 `buffers_iterator` 匹配整包后触发 `OnData`。
- **内存收缩**：可配置 `shrink_threshold_bytes` 与 `shrink_streak_count`；达到阈值后若连续 $N$ 次未再达到阈值，则收缩 `streambuf`。

### 7.2 写队列与背压（写模块细则）

- 内部使用 `std::deque<std::string>` 串行发送，每次仅投递队首元素，回调完成后再出队并继续。
- 支持配置 `max_send_bytes`（未设置时不限制）；达到上限时**拒绝本次入队、不关闭连接**，返回 `SendResult::QueueFull`。

## 8. 模块组合关系与跨模块联动规则

### 8.1 组合关系

- **服务端会话**
  - `TcpSession` ← `ReadComponent` + `WriteComponent` + `HeartbeatComponent` + `TimeoutComponent` + `SocketConfigComponent`
  - `TcpsSession` ← 上述全部 + `TlsComponent`
- **客户端门面**
  - `TcpClient` ← `ReadComponent` + `WriteComponent` + `HeartbeatComponent` + `TimeoutComponent` + `ReconnectComponent` + `SocketConfigComponent`
  - `TcpsClient` ← 上述全部 + `TlsComponent`
- **服务端门面**
  - `TcpServer` / `TcpsServer` ← `IoContextPool` 引用 + `SocketConfigComponent` +（TLS 时）`TlsComponent` + 会话表管理（ID 索引、遍历、踢除、广播）

### 8.2 跨模块联动规则

1. **读 ↔ 超时 & 心跳**：`ReadComponent` 收到数据后通知 `TimeoutComponent` 重置计时；连接关闭时由统一出口同时 `Cancel` 读、写、心跳、超时、重连定时器。
2. **写 ↔ 生命周期**：`WriteComponent` 在未连接/已关闭时直接返回发送错误码；队列超限时仅返回超限码并记日志，不调用关闭流程。
3. **重连 ↔ 启停防死锁**：外部 `Stop()` 先置位“主动停止”标志并取消 `ReconnectComponent`，再按是否在回调线程决定同步等待或降级返回 `in_progress`。

## 9. 并发安全、生命周期与防死锁启停

- **防悬空**：异步回调优先使用 `weak_ptr` 校验存活（或受控 `shared_from_this()`），关闭时显式 `cancel()` 所有读/写/定时器操作。
- **同步启停与防死锁降级（服务端 & 客户端）**：
  - 维护 `thread_local` 标记记录当前是否处于本实例回调/所属 `io_context` 执行上下文。
  - **非回调线程**：`Start(wait=true)` / `Stop(wait=true)` 同步等待完成并返回结果。
  - **回调线程内**：禁止阻塞等待，自动降级为异步收尾/启动，返回 `in_progress` 语义；**约定实际完成状态以后续状态回调及日志为准**。

## 10. CMake 构建、vcpkg 代理与 WSL 验证门禁

### 10.1 CMake 关键逻辑

CMake

```cmake
find_package(OpenSSL QUIET)
if(OpenSSL_FOUND)
    target_compile_definitions(netfw PRIVATE NET_HAS_TLS=1)
    target_link_libraries(netfw PUBLIC OpenSSL::SSL OpenSSL::Crypto)
endif()
```

### 10.2 依赖与代理参考

- 本地依赖包管理参考 `D:\DEV\vcpkg`；下载受限时可使用代理 `127.0.0.1:10808` 或 `127.0.0.1:7897`。

### 10.3 WSL Sanitizers 验证矩阵

1. **多版本 Asio**：独立 Asio、新版 Boost.Asio、Boost.Asio 1.62 编译与回声测试。
2. **TLS 开关**：`NET_HAS_TLS=ON`（Plain + 单向/双向 TLS 共存）与 `NET_HAS_TLS=OFF`（降级编译）。
3. **内存与并发门禁**：
   - ASan + LSan（泄漏检测）
   - UBSan（未定义行为）
   - TSan（并发 `Send`、重连、定时器取消、回调内 `Stop` 数据竞争检测）

## 11. 最小使用示例

C++

```cpp
netfw::IoContextPool pool(4);
pool.Start();

netfw::TcpServer server(pool);
server.SetOnConnect([](const netfw::TcpServer::SessionPtr& session) {
    session->Send("welcome\n");
});
server.SetOnData([](const netfw::TcpServer::SessionPtr& session, const uint8_t* data, size_t len) -> int32_t {
    session->Send(data, len);
    return static_cast<int32_t>(len);
});
server.Start("0.0.0.0", 9000, /*wait=*/true);

netfw::TcpClient client(pool);
client.SetReconnect(5, 1000);
client.SetHeartbeat(5000, "ping");
client.SetOnConnected([&]() { client.Send("hello\n"); });
client.SetOnData([](const uint8_t* data, size_t len) -> int32_t {
    return static_cast<int32_t>(len);
});
client.Start("127.0.0.1", 9000, /*wait=*/true);
```
