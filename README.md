# netfw —— C++17 Asio TCP/TLS 网络框架

`netfw` 按 [架构与设计文档](<./C++ Asio TCPTLS 网络框架完整架构与设计文档.md>)（v2.2）实现，是一套 **header-only、C++17、CRTP 组件化** 的网络框架。Plain TCP 与 TLS 使用独立门面，同时通过模板组件复用读写、心跳、超时、重连和 Socket 选项能力。

核心特性：

- 独立门面：`TcpServer` / `TcpClient` / `TcpSession` 与 `TcpsServer` / `TcpsClient` / `TcpsSession`。
- 多后端：Boost.Asio 1.62–1.90 与独立 Asio；`NET_HAS_TLS=0` 时不声明 TLS 门面类型，Plain TCP 照常可用。
- 单连接全异步串行：服务端每个 Session 使用独立 strand，客户端连接尝试共享所属 `ClientCore` 的 strand；所有读、写、心跳、超时、关闭链都在同一 strand 执行。
- 完整写队列：任意线程并发 `Send`，内部 `std::deque<std::string>` 串行化，任何时刻至多一个 `async_write`，字节不交错。
- 发送背压：`SetMaxSendBytes` 超限返回 `SendResult::QueueFull`，**不断开连接**。
- 读语义：流模式 `async_read_some`、包模式 `async_read_until`、固定长度头模式（用 `asio::async_read` 精确读取固定 header 和指定长度 body）；`OnData` 的消费契约、`streambuf` 收缩策略。
- 心跳、接收空闲超时、动态退避重连、逐项 Socket 选项。
- TLS 单向/双向校验、SNI、ALPN、证书与私钥加载。
- 少锁状态机、回调线程内同步启停自动降级、防悬空回调、防重入。
- 自定义线程局部小对象分配器、Asio handler 分配适配。

完整验证结果见 [验证记录](<./docs/verification.md>)。

## 目录

```text
netfw/
├── CMakeLists.txt
├── include/netfw/
│   ├── config.hpp / log.hpp / error.hpp / io_context_pool.hpp
│   ├── netfw.hpp
│   ├── tcp_session.hpp / tcp_server.hpp / tcp_client.hpp
│   ├── tcps_session.hpp / tcps_server.hpp / tcps_client.hpp
│   └── detail/
│       ├── asio_compat.hpp
│       ├── allocator.hpp
│       ├── component_read.hpp / component_read_shrink.hpp / component_write.hpp
│       ├── length_prefixed_codec.hpp
│       ├── component_heartbeat.hpp / component_timeout.hpp
│       ├── component_acceptor.hpp / component_reconnect.hpp / component_session_manager.hpp
│       ├── component_connect.hpp
│       ├── component_socket.hpp / component_socket_config.hpp / component_lifecycle.hpp
│       ├── component_tls.hpp
│       ├── connection_base.hpp
│       └── client_core.hpp / server_core.hpp
├── tests/
├── scripts/run_stress_sanitizers.sh
└── examples/
    ├── minimal_example.cpp
    └── stress_demo.cpp
```

根目录的 `CMakeLists.txt` 会 `add_subdirectory(netfw)`；也可以直接把 `netfw/include` 加入 include 路径使用。

## 依赖与构建

要求：

- C++17 编译器。
- 二选一 Asio 后端：
  - Boost.Asio：Boost ≥ 1.62。注意 vcpkg 的 `boost-headers` 不包含 Asio，需安装 `boost-asio:x64-windows`。
  - 独立 Asio：`NETFW_USE_STANDALONE_ASIO=ON`，需要 `asio.hpp`（验证版本 1.30.2）。
- 可选：OpenSSL（CMake 找到时自动打开 TLS）。
- CMake ≥ 3.16。

CMake 选项：

| 选项 | 默认 | 说明 |
|---|---|---|
| `NETFW_USE_STANDALONE_ASIO` | `OFF` | 选择独立 Asio；否则使用 Boost.Asio |
| `NETFW_ENABLE_TLS` | `ON` | 找到 OpenSSL 时定义 `NET_HAS_TLS=1` |
| `NETFW_BUILD_TESTS` | `ON` | 构建回归测试 |
| `NETFW_BUILD_EXAMPLES` | `ON` | 构建最小示例 |
| `NETFW_SANITIZE` | 空 | GCC/Clang sanitizer 列表，如 `address,undefined` 或 `thread` |
| `NETFW_BOOST_INCLUDE_DIR` | 空 | 显式指定 Boost 头文件目录，用于旧版本兼容测试 |

### WSL / Linux（Boost.Asio）

```bash
cmake -S . -B build/wsl-boost -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build/wsl-boost -j 4
ctest --test-dir build/wsl-boost --output-on-failure
./build/wsl-boost/netfw/examples/netfw_minimal_example
```

### WSL / Linux（独立 Asio）

```bash
cmake -S . -B build/wsl-standalone -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug -DNETFW_USE_STANDALONE_ASIO=ON
cmake --build build/wsl-standalone -j 4
ctest --test-dir build/wsl-standalone --output-on-failure
```

### Windows（MSVC + vcpkg）

本次验证环境使用：

```powershell
& D:\DEV\vcpkg\vcpkg.exe install boost-asio:x64-windows
cmake -S . -B build\windows-vcpkg -G "Visual Studio 18 2026" -A x64 `
  -DCMAKE_TOOLCHAIN_FILE=D:/DEV/vcpkg/scripts/buildsystems/vcpkg.cmake `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build build\windows-vcpkg --config Debug --parallel 4
ctest --test-dir build\windows-vcpkg -C Debug --output-on-failure
.\build\windows-vcpkg\netfw\examples\Debug\netfw_minimal_example.exe
```

CMake 在 Windows 下会把 OpenSSL 运行时 DLL 拷贝到可执行文件旁，并给 `ctest` 补充 `PATH`；`netfw_minimal_example.exe` 可直接运行。其它生成器只需将 `build\windows-vcpkg` 换成对应构建目录。

### TLS 关闭

```bash
cmake -S . -B build/wsl-notls -G Ninja -DNETFW_ENABLE_TLS=OFF
cmake --build build/wsl-notls -j 4
ctest --test-dir build/wsl-notls --output-on-failure
```

关闭后不会定义 `TcpsServer` / `TcpsClient` / `TcpsSession` 及 TLS 连接类型，源码中引用这些名称会直接编译失败，不存在可实例化的空壳；Plain TCP 全部功能正常。

### Sanitizers（WSL）

```bash
cmake -S . -B build/wsl-asan-ubsan -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DNETFW_SANITIZE=address,undefined
cmake --build build/wsl-asan-ubsan -j 4
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  ctest --test-dir build/wsl-asan-ubsan --output-on-failure -j 1

cmake -S . -B build/wsl-tsan -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DNETFW_SANITIZE=thread
cmake --build build/wsl-tsan -j 4
TSAN_OPTIONS=halt_on_error=1 ctest --test-dir build/wsl-tsan --output-on-failure -j 1
```

专门的泄漏/数据竞争压力验证脚本（会分别构建 ASan+LSan+UBSan 与 TSan，再运行四组合压力 Demo）：

```bash
scripts/run_stress_sanitizers.sh
# 也可以传入自定义压力参数
scripts/run_stress_sanitizers.sh --connections 8 --messages 5000 \
  --producers 3 --rounds 2 --threads 8 --payload 128
```

### Boost.Asio 1.62 兼容编译

`NETFW_BOOST_INCLUDE_DIR` 可绕过系统 Boost；Plain TCP 和 TLS 都可编译：

```bash
cmake -S . -B build/wsl-boost162-tls -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DNETFW_ENABLE_TLS=ON \
  -DNETFW_BOOST_INCLUDE_DIR=/path/to/boost_1_62_0
cmake --build build/wsl-boost162-tls -j 4
ctest --test-dir build/wsl-boost162-tls --output-on-failure
```

Boost 1.62 使用 `io_service` / `io_service::strand` / `io_service::work`。服务端在 `DoAccept` 创建 peer socket 前就通过池轮询选定目标 `io_context`，直接让 acceptor 把连接接收到目标上下文的 socket；Boost 1.62 也支持把一个 `io_service` 的 acceptor 接受到另一个 `io_service` 的 peer socket，因此不需要 `release/assign` 句柄迁移。每次 accept 都从池轮询取目标上下文，不使用 `accept_io_` 作为会话回退。

TLS 部分按 `NETFW_LEGACY_BOOST_ASIO` 宏分开处理（仅 Boost < 1.66），不改变新版本路径：

- Boost 1.62 没有 `ssl::context::tls_server` / `tls_client`，兼容分支使用 `tlsv12_server` / `tlsv12_client`；在 OpenSSL 1.1+ 中该旧枚举内部映射到 `TLS_method`，下面的 `no_tlsv1` / `no_tlsv1_1` 选项仍会禁用旧协议。
- 没有 `host_name_verification.hpp`，兼容分支使用同义的旧接口 `rfc2818_verification` 做主机名校验。
- 1.62 的 `ssl::stream` 构造函数只接受左值；客户端从 `io_context` 直接构造流，服务端先把已 accept 的 socket `move` 给 `next_layer()`。
- Windows/VS 下通过 `BOOST_ALL_NO_LIB` 关闭 Boost 1.62 的 Boost.System 自动链接，保持 header-only 使用。

TLS/ALPN/mTLS/主机名校验等现有测试在 Boost 1.62 TLS 构建下全部通过，没有删除 TLS 场景。

## 最小使用

```cpp
#include <netfw/netfw.hpp>

netfw::IoContextPool pool;
if (!pool.Start(4)) {
    return 1; // 启动线程失败；Start 内部已捕获并记录异常
}

netfw::TcpServer server(pool);
server.SetOnConnect([](const netfw::TcpServer::SessionPtr& session) {
    session->Send("welcome\n");
});
server.SetOnData([](const netfw::TcpServer::SessionPtr& session,
                    const std::uint8_t* data, size_t len) -> int32_t {
    session->Send(data, len);
    return static_cast<int32_t>(len);
});
server.Start("127.0.0.1", 9000, /*wait=*/true);

netfw::TcpClient client(pool);
client.SetReconnect(5, 1000);
client.SetHeartbeat(5000, "ping");
client.SetOnConnected([&] { client.Send("hello\n"); });
client.SetOnData([](const uint8_t* data, size_t len) -> int32_t {
    return static_cast<int32_t>(len);
});
client.Start("127.0.0.1", 9000, /*wait=*/true);
```

可直接运行的版本见 [最小示例](<./netfw/examples/minimal_example.cpp>)。

## API 速览

### IoContextPool

```cpp
netfw::IoContextPool pool;             // 构造时不再固定线程数
if (!pool.Start(4)) {                  // 工作线程数在这里指定；返回是否成功
    // Start 内的异常已转换为 false
}
// 必须先成功 Start，再构造 TcpServer/TcpClient/TcpsServer/TcpsClient
pool.Stop();
pool.Join();
```

- `Start(thread_count = 0)` 创建 `thread_count` 个独立的 `io_context` 和对应工作线程；`0` 使用 `hardware_concurrency()`，检测为 0 时回退为 1。
- 启动阶段 `std::exception` 与未知异常都在 `Start` 内捕获，停止已创建的 context、回收 work guard、join/detach 已创建线程并清理，然后返回 `false`，不会让异常逃出 `Start`。
- 已运行时再次 `Start(0)` 或 `Start` 相同线程数视为幂等并返回 `true`；传入不同线程数返回 `false` 且不改变运行中的池。`Stop()` 后不能重启，`Start(...)` 返回 `false`。
- `GetNextIoContext()` 轮询返回下一个 `io_context`，必须在一次成功的 `Start` 后使用；启动前调用抛出 `std::logic_error`，不会隐式创建线程或 context。`GetIoContext(index)` 仍可按索引取指定上下文。
- `Stop()` / `Join()` 仍为幂等无返回值接口；重复的 `Run()` 已删除，统一使用 `Start`。

### 生命周期

```cpp
enum class LifecycleResult : int32_t { Failed = -1, Ok = 0, InProgress = 1, Timeout = 2 };
enum class LifecycleState { Stopped, Starting, Running, Stopping };
```

- 非回调线程：`Start(..., wait=true)` / `Stop(true)` 同步等待首轮结果并返回 `Ok` 或 `Failed`；极端等待超时返回 `Timeout`。
- 本池工作线程（服务器/客户端回调内）：禁止阻塞等待，立即返回 `InProgress`，实际结果由后续回调、`GetState()` 与日志体现。
- 客户端首次尝试失败但重连仍激活时，`Start(wait=true)` 返回 `Failed`，`OnConnectFailed(ec, true)` 与 `GetState()==Running` 表明正在等待重试。
- 客户端 `OnConnected` 回调中调用 `Stop(true)` 时返回 `InProgress`；随后异步触发 `OnDisconnected(operation_aborted, false)`。
- `server.Stop(true)` 会等待 acceptor 关闭、会话表清空且用户 `OnClose` 回调返回；`client.Stop(true)` 等待终止回调返回后完成。

### 服务端

```cpp
netfw::TcpServer server(pool);          // 或 TcpsServer
server.SetLogger([](netfw::LogLevel, const std::string&, const char*, const char*, uint32_t) {});
server.SetOnAccept([](const auto& session) {});
server.SetOnTlsHandshake([](const auto& session, const netfw::ErrorCode& ec) {});
server.SetOnConnect([](const auto& session) {});
server.SetOnClose([](const auto& session, const netfw::ErrorCode& ec) {});
server.SetOnData([](const auto& session, const uint8_t* data, size_t len) -> int32_t {
    return static_cast<int32_t>(len);
});
server.Start("127.0.0.1", 9000, true);  // port=0 时系统分配
uint16_t port = server.GetPort();
```

回调顺序：

- Plain：`OnAccept` → `OnConnect` → `OnData...` → `OnClose`。
- TLS：`OnAccept` → `OnTlsHandshake(session, ec)` → 成功时 `OnConnect` → `OnData...` → `OnClose`。
- `OnClose` 每个 Session 至多一次。主动踢除/停止通常为 `operation_aborted`；接收超时为 `timed_out`；`OnData` 返回负值或回调抛出异常为 `fault`。

会话级回调覆盖：

```cpp
server.SetOnConnect([](const netfw::TcpServer::SessionPtr& session) {
    session->SetOnData([](const netfw::TcpSession::Ptr& self,
                          const std::uint8_t* data, std::size_t len) -> std::int32_t {
        return self->Send(data, len) == static_cast<int>(netfw::SendResult::Ok)
                   ? static_cast<std::int32_t>(len)
                   : -1;
    });
    session->SetOnClose([](const netfw::TcpSession::Ptr&,
                           const netfw::ErrorCode&) {});
});
```

- `TcpSession` / `TcpsSession` 提供 `SetOnData`、`SetOnClose`，签名与对应服务端回调一致；`OnAccept` 与 `OnConnected` 都在当前 Session 的 strand 上执行，可在其中、开始读之前设置。
- 设置后仅覆盖该 Session；未设置或传入空回调时回退到 Server 在创建会话时提供的默认回调。
- `OnClose` 覆盖回调在 ServerCore 移除会话之后、`Stop(wait=true)` 完成之前调用；会话清理和停止状态推进始终由 ServerCore 执行。
- 读取循环开始后不要再并发修改 Session 回调，避免数据竞争。
- `OnData` 的 `data` 直接指向内部 `streambuf` 中连续的一段，仅在本次回调期间有效；需要跨回调保留数据时必须自行复制。

会话管理：

```cpp
server.GetSession(id);               // 或 FindSession(id)
server.FindSession("user-key");      // session->SetKey("user-key") 后可按键查
server.GetAllSessions();
server.ForEachSession([](const auto& session) {});
server.GetSessionCount();
server.KickSession(id);              // 返回是否找到并提交关闭
server.Broadcast("notice");          // 返回 SendResult::Ok 的会话数
```

`SessionPtr` 的常用方法：`Send`、`Close([ec])`、`Id()`、`SetKey/GetKey`、`IsConnected()`、`GetRemoteAddress/GetRemotePort`、`GetNegotiatedProtocol()`（TLS）。`SetKey` 会串行化更新 key 字段与会话表索引；遇到重复 key 或会话已移除时拒绝本次变更并保留旧 key。

Session 不依赖 Server 类型，也没有虚基类观察者。`ServerCore` 在创建会话时注入一个轻量的 `Session::Hooks` 内部回调集合；各 Hook 只捕获 `weak_ptr<ServerCore>`，用于转发连接、TLS 握手、数据、关闭和 key 变化通知，避免引用环。

会话表由独立组件 [SessionManager\<Session\>](<./netfw/include/netfw/detail/component_session_manager.hpp>) 管理：ID 分配、会话集合、ID/键索引、快照遍历、踢除、广播、关闭移除与换键更新都在组件内部完成。`ServerCore` 只负责把生命周期事件接入组件，并通过 `session_manager_` 转发公开门面查询；锁只在组件内保护表结构，踢除/广播/遍历均在锁外调用会话。

客户端连接同样不继承虚观察者接口。`ClientCore` 在创建连接尝试时注入具体的 `detail::ClientConnectionHooks<Connection>` 回调集合（on_connected / on_connect_failed / on_disconnected / on_data），各回调只捕获 `weak_ptr<ClientCore>`，旧连接的回调不会污染新连接状态。

生命周期控制平面集中在 [LifecycleControl\<State\>](<./netfw/include/netfw/detail/component_lifecycle.hpp>)：控制互斥量、条件变量、状态原子量、generation、stop_requested、last_error 及启动/停止等待原语由 `ServerCore` 与 `ClientCore` 共用；两边只保留各自的状态枚举和状态流转规则。

服务端 acceptor 管理集中在 [AcceptorComponent\<Derived\>](<./netfw/include/netfw/detail/component_acceptor.hpp>)：它拥有 acceptor 所在的 `io_context`/strand、`acceptor_`、accept generation、绑定端口和 accepting 状态，负责解析/绑定/监听、异步 accept 循环、池内目标 `io_context` 轮询和关闭。`ServerCore` 只实现 `OnSocketAccepted`，在收到已接受的 socket 后创建 Session。

客户端连接尝试的地址解析和 TCP 连接统一在 [ConnectComponent\<Derived\>](<./netfw/include/netfw/detail/component_connect.hpp>)：组件拥有 `tcp::resolver`，`ResolveAsync` 负责异步解析、`CancelResolve` 取消解析，`ConnectAsync` 对底层 socket 发起 `async_connect`，完成回调均绑定到连接 strand。客户端连接在构造时复制 `ClientCore` 的 strand，因此连接回调、重连状态和 Core 生命周期操作共享同一串行队列。`ResolveHandler` 签名为 `void(const ErrorCode&, ResolveResults)`（Boost 1.62 的 `ResolveResults` 是 `tcp::resolver::iterator`，现代 Boost/standalone 是 `tcp::resolver::results_type`）；`ConnectHandler` 签名为 `void(const ErrorCode&, const Endpoint&)`（Boost 1.62 的 `Endpoint` 是 `tcp::resolver::iterator`，其他为 `tcp::endpoint`）。Plain/TLS 客户端连接共用该组件，TLS 握手及连接成功后的状态处理仍各自保留。

### 客户端

```cpp
netfw::TcpClient client(pool);         // 或 TcpsClient
client.SetOnConnected([] {});
client.SetOnConnectFailed([](const netfw::ErrorCode& ec, bool will_reconnect) {});
client.SetOnDisconnected([](const netfw::ErrorCode& ec, bool will_reconnect) {});
client.SetOnData([](const uint8_t* data, size_t len) -> int32_t { return (int32_t)len; });
client.SetReconnect(5, 1000);          // 首次失败后最多 5 次重试，默认等待 1s
client.SetReconnect(
    5, 200,
    [](int retry_number, int max_retries, uint32_t default_delay_ms)
        -> netfw::BackoffDecision {
        // retry_number 从 1 开始；可动态计算等待时间，也可返回 false 提前停止
        return {retry_number <= max_retries, 100u * static_cast<uint32_t>(retry_number)};
    });
client.SetHeartbeat(5000, "ping");
client.Start("127.0.0.1", 9000, true);
client.Stop(true);
```

- `OnConnected`：TCP（TLS 时含 TLS 握手）成功。
- `OnConnectFailed`：建连/DNS/TCP/TLS 握手失败；`will_reconnect` 表示是否已安排下次重试。
- `OnDisconnected`：已建立后断开；`will_reconnect=false` 不会自动重连。主动 `Stop(true)` 的终止回调固定为 `operation_aborted`。
- `SetReconnect(int max_retries, uint32_t default_delay_ms, BackoffFn fn = {})` 中，`max_retries` 是首次尝试之后的最大重连次数，`default_delay_ms` 是默认等待间隔；连接成功后重试计数清零。
- `BackoffFn` 签名为 `BackoffDecision(int retry_number, int max_retries, uint32_t default_delay_ms)`：`retry_number` 是即将安排的第几次重连（从 1 开始），`max_retries` 是配置的最大重连次数，`default_delay_ms` 是默认等待间隔。
- `netfw::BackoffDecision { bool should_reconnect; uint32_t delay_ms; }`：`should_reconnect=false` 表示立即停止重连（不再安排定时器，`OnConnectFailed`/`OnDisconnected` 的 `will_reconnect` 为 false）；否则等待 `delay_ms` 毫秒后发起本次重连。未提供 `fn` 时固定使用 `default_delay_ms`。
- `OnConnected` 内可 `Send`；`OnDisconnected` 内可再次 `Start`（自动降级为 `InProgress`）。
- `GetState()==Running` 包括 `Connected` 与 `WaitingReconnect` 两种内部状态；判断实际连通请用 `IsConnected()`。

### 发送结果与背压

```cpp
enum class SendResult : int32_t {
    Ok = 0, NotConnected = -1, QueueFull = -2, InvalidArg = -3, InternalError = -4
};

int rc = client.Send(data, len);       // 或 session->Send(...)
rc = client.Send(std::string("hello"));
```

- `InvalidArg`：空指针或 `len==0`。
- `NotConnected`：未连接/已关闭（或 `Send` 与关闭并发竞态时已拒绝）。
- `QueueFull`：加上本次负载会超过 `SetMaxSendBytes`，不改变连接状态，可稍后重试。
- `InternalError`：分配/调度失败。
- 仅主动发送接口使用 `SendResult`；全部生命周期与数据回调使用原生 `netfw::ErrorCode`（Asio `error_code`）。
- 字节上限统计已预占的发送字节（等待 strand 入队的任务 + 排队字节 + 正在 async_write 的字节）；`0` 表示不限制。
- 并发 `Send` 线程安全；同一连接按入队顺序发送，每个 payload 不会被其它 payload 拆散。
- 写路径完全在连接 strand 上串行，不再使用 `queue_mutex_`：`Send` 只检查连接状态、用原子 CAS 预占字节额度，然后 `PostToStrand` 一个 `EnqueueOnStrand` 任务。任务在 strand 上确认连接仍可写后 `queue_.push_back`；若队列原本为空，就直接 `async_write(queue_.front())`。队首直接作为活跃缓冲，队列非空代表写循环正在运行；写完成回调 `pop_front` 并在队列仍有下一项时直接续写，不再有 `active_write_` 或 in-flight 标记。每项完成、取消或入队前连接已关闭时都会原子归还预占；`post` 失败则立即归还预占并由 `Send` 返回 `InternalError`。`GetPendingSendBytes()` 包含已投递但尚未入队的任务。关闭时不提前清空队列，由完成回调或后续 strand 任务处理，避免释放仍被 `async_write` 引用的队首缓冲。

### 读模式、半包与收缩

```cpp
session->SetDelimiter("\r\n");          // 或 client.SetDelimiter("...")
session->SetMatchCondition([](netfw::BuffersConstIter begin,
                              netfw::BuffersConstIter end) {
    // 返回 std::pair<iterator,bool>，与 Asio async_read_until 匹配器契约一致
});
session->ClearMatchCondition();         // 回到流模式
session->SetShrinkPolicy(64 * 1024, 3); // 阈值 64KiB，连续 3 次未达阈值后收缩
```

- 流模式：每次 socket 读取完成后最多调用一次 `OnData`，由业务侧自行累积/解包；返回 `N>0` 消耗前 N 字节，未消费尾部留在 `recv_buf_`，等下一次 socket 读取后与新字节一起交付；返回 `0` 保留全部数据等更多字节；返回 `<0` 关闭（`fault`）。
- 包模式：`async_read_until` 匹配完整包后只交付匹配部分；Handler 的 `bytes` 本身就是匹配条件消费到的长度（从当前 streambuf 输入序列开头算起），实现直接使用它作为首包长度，不再重新执行匹配条件；`recv_buf_->size()` 可能还包含本次读入的后续包，不能当作首包长度。每次交付的就是完整匹配包，`OnData` 必须返回正数消费；包模式返回 `0` 视为非法消费并按 `fault` 关闭（流模式返回 `0` 仍保留数据等待更多字节）。
- `SetShrinkPolicy` 由 CRTP 基类 [ReadBufferShrinkPolicy\<Derived\>](<./netfw/include/netfw/detail/component_read_shrink.hpp>) 管理阈值、连续低水位计数和收缩计数，并负责重建 streambuf、保留尚未消费字节；三种读模式（流 / 包 / 固定长度头）的 `OnData` 返回后都会调用 `Track`，在消费完本次数据后由 `ShrinkBufferIfNeeded` 按策略重建 streambuf（流模式可能还留有未消费尾字节，重建时会被保留）。`ReadComponent` 继承该策略，只在收缩成功后刷新缓冲字节快照。成功收缩会输出 `DEBUG` 日志（高频，默认 `Info` 级别下不输出），包含 `session_id`（客户端连接为 `0`）、`threshold_bytes`、`streak_count`、`old_capacity`、`new_size`、`new_capacity`；Boost 1.62 没有 `streambuf::capacity()`，其容量字段记录为 `n/a`。阈值或次数为 `0` 时关闭收缩；收缩在无挂起读且回调返回后进行；服务端可通过 `session->GetReadShrinkCount()` 观察收缩次数。
- `TcpClient`/`TcpsClient` 和 `TcpSession`/`TcpsSession` 提供 `SetReadChunk(bytes)`（`GetReadChunk()` 可读取当前值），设置流模式 `async_read_some` 每次 `streambuf::prepare` 的字节数，默认 `8192`；传 `0` 会被忽略。客户端门面的值走 staged 配置并在下一轮 `Start` 时快照到连接；Session 应在 `OnAccept`/`OnConnect` 中、启动读循环之前设置。

#### 固定长度消息头 + 可变消息体模式

这是与流模式、包模式互斥的第三种读模式：

```cpp
struct MyHeader
{
    // 业务字段（HeaderT 需可默认构造）
};

auto parse_header = [](const char* raw, MyHeader& h) -> std::int32_t {
    // raw 指向已收齐的 header_size 字节；这里解析一次并填 h
    h.body_size = ...;
    return h.body_size; // 还需要接收的字节数（不含 header）；<0 按协议错误关闭，0 表示无 body
};

client.SetLengthPrefixed<MyHeader>(4, parse_header); // staged，下一次 Start 生效
server.SetLengthPrefixed<MyHeader>(4, parse_header); // Start 时快照，对新会话生效
// 也可在 OnAccept/OnConnect 中按会话设置：session->SetLengthPrefixed<MyHeader>(4, parse_header);

client.SetOnData([&client](const std::uint8_t* frame, std::size_t len) -> std::int32_t {
    const MyHeader* h = netfw::GetCurrentFrameHeader<MyHeader>(); // 只在 OnData 回调内有效
    if (h == nullptr) return -1;
    // frame/len 仍是整包（header + body），len == 4 + h->body_size
    return static_cast<std::int32_t>(len); // 固定头模式必须整包消费
});
```

- `SetLengthPrefixed<HeaderT>(header_size, parser)` 直接保存具体 `HeaderParser` 模板类型（lambda、函数指针或 `std::function` 均可），不要求 `std::function`；codec 不使用虚函数，只用静态 thunk 函数指针做类型擦除。`LengthPrefixedCodec`、`MakeLengthPrefixedCodec`、HeaderT 类型令牌与回调上下文已拆到独立的 `detail/length_prefixed_codec.hpp`。codec 描述符与具体 `HeaderParser` 存储合并为同一次 shared 分配（alias `shared_ptr`，不再嵌套 `shared_ptr<const void>`）；每条连接的 `HeaderT` 状态由 codec 的 make/delete thunk 配合 `std::unique_ptr<void, void(*)(void*)>` 独占管理，省去逐连接的控制块。外层 `LengthPrefixedCodecPtr` 仍为 `shared_ptr`，因为配置快照和多个 Session 确实共享同一个不可变 codec；每帧热路径只读普通字段，不做引用计数操作。parser 必须是 const 可调用且结果可转换为 `std::int32_t`，签名为 `(const char*, HeaderT&)`。框架只在完整 header 到齐时调用它一次：parser 填连接私有的 `HeaderT` 并返回“后续还需要接收的字节数”。返回 `<0`、抛异常、`header_size + 返回值 > INT32_MAX` 或超过 `SetMaxReadBufferBytes` 都以 `fault` 关闭连接，且不调用 `OnData`；返回 `0` 表示无 body，头部即完整帧，不再接收 body 部分，直接以 `header_size` 字节交付 `OnData`。
- header 和 body 分别通过 `asio::async_read(..., asio::transfer_exactly(header_size))` 和 `asio::async_read(..., asio::transfer_exactly(body_size))` 精确读取，支持分片到达且不会越过帧边界多读；body 收齐后才调用一次 `OnData(frame, len)`，`frame` 从 header 起、`len = header_size + 返回值`，并须返回等长的消费计数。读流程为 `DoLengthPrefixedHeaderRead()` → `HandleHeaderRead` 解析 header 得到 body_size（`== 0` 时不读 body，直接交付头部并 `ContinueReading()`）→ `DoLengthPrefixedBodyRead(body_size)` → `HandleBodyRead` → 整帧 `OnData` → `ContinueReading()`；不额外保存整帧长度状态。
- 在 `OnData` 回调内通过 `netfw::GetCurrentFrameHeader<HeaderT>()` 取得解析好的连接私有 `HeaderT`，不依赖 session/client 对象：它读取当前线程正在执行的 `OnData` 回调上下文。只有固定头模式、处于 `OnData` 回调期间且模板类型与 `SetLengthPrefixed<HeaderT>` 一致时返回指针（同一份解析结果，没有二次解析）；流模式、包模式、回调外或类型不匹配一律返回 `nullptr`。指针是借用，仅本次回调有效；嵌套回调时返回最内层当前帧的 HeaderT。 流/包模式不使用该上下文：`DeliverBuffered` 保持原签名，回调投递时不构造 Header 作用域、不写线程局部。
- 固定头模式的 `SetReadTimeout` 只在完整一帧交付后重置一次：有 body 时在 `HandleBodyRead` 成功收到完整 body 后重置，无 body（返回 `0`）时头部本身即完整帧，在 `HandleHeaderRead` 交付后重置；从该时刻起计时下一帧的 header + body。`asio::transfer_exactly` 只在整段完成后回调，分片到达不会逐块重置；首次完整帧完成前不会启动该计时，之后每帧需在 timeout 内完整到达。流/包模式仍按每次读到有效字节重置。`SetMaxReadBufferBytes` 同时作为整帧上限；`SetShrinkPolicy` 在流、包、固定头三种模式都生效。
- 三种读模式互斥：`SetDelimiter` / `SetMatchCondition` / `ClearMatchCondition` 会退出固定头模式，`SetLengthPrefixed` 会清除 delimiter/match 条件；`ClearLengthPrefixed` 或 `header_size <= 0` 回退到流模式（要清除已配置的 parser 请调用 `ClearLengthPrefixed`）。读循环一旦启动（`StartRead`，发生在 `OnConnect` 之后），读模式配置即冻结：此后再调用 `SetDelimiter` / `SetMatchCondition` / `ClearMatchCondition` / `SetLengthPrefixed` / `ClearLengthPrefixed` 会被拒绝（读模式保持不变）并记录一条 WARN 日志。请在 `Start` 前的 staged 配置或 `OnAccept` / `OnConnect` 回调内完成读模式设置。
- `ReadComponent` 内部用 `std::atomic<ReadMode>` 表示三种状态，`netfw::ReadMode { Stream, Packet, LengthPrefixed }`，不再使用 `packet_mode_` 布尔值。Session 可调用 `GetReadMode()`；`IsPacketMode()` 仅对 `Packet` 为真，`IsLengthPrefixedMode()` 仅对 `LengthPrefixed` 为真。
- 跨模式示例 [length_prefixed_packet_demo.cpp](<./examples/length_prefixed_packet_demo.cpp>)：客户端使用固定头模式，服务端使用自定义 `SetMatchCondition` 的包模式（match condition 在 `MatchDemoFrame` 内把 `BuffersConstIter` 转为 `const char* + size` 直接处理边界），同一个 `[type:1][flags:1][body_size:2 BE] + body` 协议两端都能按完整帧交付。它覆盖头拆分、两帧粘包、body 内含换行/NUL 和回显验证；构建目标是 `netfw_length_prefixed_packet_demo`，也作为同名 CTest 运行。

### 回调与配置快照（热路径无锁）

`OnData` 等数据热路径不再加锁复制 `std::function`：

- 服务端在 `BeginStart` 将回调集合与 Socket 选项从 staged 配置复制一份 `active_callbacks_` / `active_socket_options_`；`OnData`、`OnConnect`、`OnTlsHandshake`、`OnClose`、`OnAccept` 以及 Accept 时的 Socket 选项都直接读取 active 快照，不再持有 `config_mutex_`。
- 客户端在每次运行的 `BeginStart` 复制 `active_callbacks_` 与 `active_connection_config_`；`OnConnectionData` 直接调用 active 的 `on_data`，移除了逐包的 `config_mutex_` 和 `current_mutex_` 检查。旧连接因 `terminal_notified_`、关闭标志与 strand 串行化不会再把数据投递到已切换的新连接。
- 客户端自动重连的每次尝试复用本次运行的 active 配置，不再为每个重连尝试重新加锁读取 staged 配置。
- 回调与连接配置的 setter 仍加锁，仅写 staged 数据。运行期调用 setter 不会产生数据竞争，也不会影响当前正在运行的连接；修改在完全 `Stop()` 后下一次 `Start()` 时生效。包括 `SetOnData`、`SetDelimiter`、`SetLengthPrefixed`、`SetShrinkPolicy`、`SetHeartbeat`、`SetReadTimeout`、`SetReadChunk`、`SetMaxSendBytes`、`SetSocketOptions` 与 TLS 配置。
- `SetReconnect`（退避策略）与 `SetLogger` 仍是可运行期更新的线程安全配置，不走上述快照。会话级的 `SetMatchCondition/SetDelimiter/SetLengthPrefixed/SetHeartbeat/SetReadTimeout/SetReadChunk/SetShrinkPolicy` 仍应在连接启动前（例如 `OnAccept` 或 `OnConnect` 内）设置。
- 服务端回调可能被多个会话所在的不同工作线程并发调用，用户回调捕获的可变状态必须自行使用原子量、互斥量或只在单个 strand 上访问；这也是原设计对多会话回调的要求。
- 锁仍保留在真正需要保护共享可变状态的地方：会话表、发送队列、生命周期状态机、日志输出、staged 配置 setter、重连配置及跨线程 `Send` 的当前连接查找。

### 心跳、超时、Socket 选项

```cpp
client.SetHeartbeat(5000, "ping");
client.SetHeartbeat(5000, {}, [] { return make_payload(); }); // 动态生成优先于固定内容
client.SetReadTimeout(30000);          // 毫秒；0 关闭；流/包模式逐块重置，固定头模式按精确读阶段
client.SetSocketNoDelay(true).SetSocketKeepAlive(true, 30, 5, 3)
      .SetSocketRecvBufSize(256 * 1024).SetSocketSendBufSize(256 * 1024)
      .SetSocketReuseAddr(true).SetSocketReusePort(false);
```

- `SetHeartbeat` 的 interval 为 0 或未设置时不启动；空内容跳过发送但仍按周期运行；动态回调抛异常会记录日志。
- 超时触发统一关闭，回调原生 `asio::error::timed_out`。
- Socket 选项逐项独立应用；单项失败只记 `Warn`，不阻断其它项，也不默认断连。
- `SocketConfigComponent` 的所有配置 setter 使用 `SetSocket...` 前缀：`SetSocketRecvBufSize`、`SetSocketSendBufSize`、`SetSocketNoDelay`、`SetSocketKeepAlive`、`SetSocketKeepAliveIdle`、`SetSocketKeepAliveInterval`、`SetSocketKeepAliveCount`、`SetSocketReuseAddr`、`SetSocketReusePort`。
- 客户端/服务端/会话均继承 `SocketConfigComponent`；门面的 Socket 选项在 `Start` 前写入并随运行快照生效。
- 每条连接通过 [SocketComponent\<StreamT\>](<./netfw/include/netfw/detail/component_socket.hpp>) 持有 Plain `tcp::socket` 或 TLS `ssl::stream`，统一提供 `Stream()`、`LowestLayer()`、关闭及本地/远端 endpoint 查询。实际 `set_option`、Keepalive 调优和 acceptor 选项应用由 `SocketComponent` 的静态 `ApplyOptions` / `ApplyAcceptorOptions` 完成；[SocketConfigComponent](<./netfw/include/netfw/detail/component_socket_config.hpp>) 只负责配置快照。
- `SocketComponent::SetLinger(enabled, seconds)` 设置 `SO_LINGER`；`CloseWithRst()` 在 `SO_LINGER{on,0}` 后直接关闭底层 socket，发送 RST 跳过正常 FIN 流程。Session 上的 `CloseWithRst([ec])` 会投递到该 Session 的 strand，仍按“至多一次 `OnClose`”完成通知；普通 `Close()`/`Stop()` 仍是优雅关闭。
- 客户端 `TcpClient`/`TcpsClient` 的 Socket 选项 setter 会同步到 `ClientCore`。在 `OnConnected` 回调内调用 `client.SetSocketNoDelay(true)` 等会在当前连接启动读循环前应用到 socket，并更新后续自动重连使用的快照；运行期其他时刻设置会在下一次成功连接时应用，不改变当前已连接 socket。除 Socket 选项外的配置仍按下一次 `Start()` 的快照生效。
- 服务端 Session 的 `SetSocketNoDelay` / `SetSocketKeepAlive` / `SetSocketRecvBufSize` 等选项可在 `OnAccept` 或 `OnConnect` 中设置：`OnAccept` 中的设置在 `OnConnect` 前应用（TLS 则在握手前），`OnConnect` 返回后会再次应用，然后才启动读循环。未设置的项不会清除 Server 默认已应用的值。
- 读循环开始后不要再修改 Session 的 Socket 选项；这些 setter 只更新 Session 的配置快照，不会在运行中自动重应用。

### TLS / mTLS

```cpp
netfw::TcpsServer server(pool);
server.LoadCerts("server.crt", "server.key", "ca.crt");
server.SetVerifyMode(netfw::TlsVerifyMode::PeerFailIfNoCert);
server.SetAlpnProtocols({"h2", "netfw-test/1"});
server.Start("127.0.0.1", 9443, true);

netfw::TcpsClient client(pool);
client.LoadCerts("client.crt", "client.key", "ca.crt"); // 单向 TLS 时前两个参数可传空串
client.SetVerifyMode(netfw::TlsVerifyMode::Peer);       // 客户端默认即 Peer
client.SetServerName("localhost");                      // 默认用连接 host 做 SNI/主机名校验
client.SetAlpnProtocols({"h2", "netfw-test/1"});
client.Start("127.0.0.1", 9443, true);
std::string negotiated = client.GetNegotiatedProtocol();
```

- `TlsVerifyMode::None / Peer / PeerFailIfNoCert`；`PeerFailIfNoCert` 在服务端会同时设置 `verify_fail_if_no_peer_cert`，用于强制 mTLS。
- 客户端默认 `Peer`，必须提供可信 CA（测试中为 `ca.crt`）才能连接自签证书测试服务；不要在生产使用 `None`。
- 服务端默认 `PeerFailIfNoCert`（强制 mTLS：对端必须出示经 CA 校验的证书）；单向 TLS 时显式 `SetVerifyMode(TlsVerifyMode::None)`。未调用 `LoadCerts` 直接 `Start` 会失败并返回 `Failed`。
- `LoadCerts(cert, key, ca_files)` 支持传入 `std::vector<std::string>` 加载多个 CA 文件（例如 `{"ca-a.crt", "ca-b.crt"}`）；服务端会把所有 CA 加入信任库并合并到 CertificateRequest 的 CA 名单。原有单个 `std::string` 和两参数用法保持兼容。
- SNI 与主机名校验使用 `SetServerName`（为空时使用连接 host）；ALPN 由服务端偏好优先选择，没有交集时按 OpenSSL `NOACK` 完成握手，`GetNegotiatedProtocol()` 为空。协商结果在握手成功时于 strand 上缓存，getter 可跨线程安全调用。
- `TLS 1.3` 注意：若服务端因缺少客户端证书拒绝 mTLS，客户端可能在发送完自己的 Finished 后就回调 `OnConnected`，随后收到 alert 并回调 `OnDisconnected`；服务端绝不会对该连接触发 `OnTlsHandshake(成功)` 或 `OnConnect`。要求客户端在服务端拒绝后绝不能先报告成功时，应在应用协议层增加服务端确认。
- 测试证书由 [generate_certs.sh](<./netfw/tests/generate_certs.sh>) 生成，仅用于本地测试；不要用于生产。
- 从零开始配置证书、生成证书、单向 TLS / mTLS 操作步骤和测试方法见 [TLS 证书认证入门指南](<./netfw/docs/tls_authentication_guide.md>)。

### 日志、分配器

```cpp
netfw::SetLogLevel(netfw::LogLevel::Info);
netfw::SetLogger([](netfw::LogLevel level, const std::string& msg,
                    const char*, const char*, uint32_t) { /* ... */ });
server.SetLogger(...);   // 实例级覆盖：空回调只关闭本实例，不回退全局
```

- 日志宏先按全局最低级别原子短路；达到级别后只捕获一次当前生效 logger 的 `LoggerSnapshot`，用同一次快照完成启用判断和调用，未启用时不求值格式化表达式。一次启用的日志在 C++17 下最多只有一次快照互斥锁；没有有效 logger（未设置、无 override 且无全局 logger、或实例 override 为空）时只走原子快速路径，不进入锁。
- logger callback 在释放所有框架锁之后才调用，因此 callback 内再次 `SetLogger` 或递归写日志不会死锁；日志输出的串行化仍由 callback / 用户 logger 自己负责。
- C++17 默认使用 mutex + atomic fast flag 的快照路径；如果以 C++20 编译且标准库提供 `__cpp_lib_atomic_shared_ptr`，全局和实例 logger 快照自动改用 `std::atomic<std::shared_ptr<...>>`，不提高 C++17 最低要求。使用 `-DCMAKE_CXX_STANDARD=20` 可启用该路径。
- 高频的 streambuf 收缩诊断日志为 `Debug`，默认 `Info` 下不输出；生产可设 `SetLogLevel(Warn/Error)`，用原子级别短路避免无谓的格式化。
- `ReadComponent` 在调用 `HandleReadError` 前先用 `Warn` 记录失败原因：传输读错误携带 `ec.message()`（`ReadComponent stream/packet read error: ...`），协议/消费错误在调用点以 `ReadComponent protocol error: ...` 输出具体原因（如缓冲区上限、匹配长度、OnData 消费值、零长度包）。读错误与协议错误统一经 `FailReadOnProtocolError(const ErrorCode& ec)` 出口停止读循环并调用 `HandleReadError(ec)`（协议错误默认 `fault`，异步读错误直接传 `ec`）；该函数自身不写日志。
- `PoolAllocator<T>` 为小块提供线程局部缓存，支持跨线程释放，超对齐对象回退到对齐的全局 `operator new`。
- `HandlerAllocator<T>` / `MakeAllocHandler` 已实际用于读、写、心跳、超时、接收入口等异步 handler；read view 也使用 `PoolAllocator`。

## 压力测试 Demo（`netfw_stress_demo`）

可执行文件位于 `build/<配置>/netfw/examples/netfw_stress_demo`（Windows 在 `Debug/` 子目录），默认使用 Boost.Asio + TLS 开启构建。它强制覆盖四种组合：

| 场景 | 传输 | 读模式 | 默认并发连接数 |
|---|---|---|---:|
| `plain/stream` | Plain TCP | `async_read_some` 流模式 | 4 |
| `plain/packet` | Plain TCP | `SetDelimiter("\n")` 包模式 | 4 |
| `tls/stream` | TLS 1.3 | `async_read_some` 流模式 | 4 |
| `tls/packet` | TLS 1.3 | `SetDelimiter("\n")` 包模式 | 4 |

`--connections` 最小值为 **2**，每种场景的每一轮都会校验 Server 的 accepts / connects / closes 数量都等于该值。`NET_HAS_TLS=0` 的构建仍会编译并运行 Demo，但会明确把两个 TLS 场景标记为 `SKIP`。

每个连接默认使用 2 个 producer 线程并发调用同一个 `TcpClient/TcpsClient::Send`。每帧格式为 `<connection>:<sequence>:<128-byte deterministic payload>\n`，帧序号在每个连接内唯一；客户端逐帧校验序号不重复、不丢失、payload 逐字节一致。每轮压力流程包括：

1. 新建 `IoContextPool`、Server 及 `--connections` 个独立客户端；TLS 场景执行单向 TLS 并验证协商 ALPN 为 `netfw-stress/1`。
2. 等待所有连接建立；服务端为每个会话启用固定心跳 `PING\n`。客户端校验器识别并无害忽略心跳帧。
3. 每个连接多个 producer 并发发送，客户端发送队列上限为 `--max-queued`（默认 8 KiB）；遇到 `SendResult::QueueFull` 时退让重试并计数，验证背压不会断连或破坏帧序。
4. **流模式服务端在应用层重组完整换行帧后再回显**。框架流模式的一次 `OnData` 只保证交付任意字节块；心跳与数据共享同一字节流，如果服务端直接回显任意分块，心跳帧可能合法地出现在一个应用帧中间。Demo 的重组用于建立确定的应用层帧边界；这也意味着用户自定义流协议必须自行分帧，或不要把裸心跳插入该协议。
5. 每次 `Send` 的负载全部回显并通过校验后，并发 `Stop()` 所有客户端，等待服务端会话关闭并验证 OnClose 次数，再 `Stop()` 服务端。
6. Demo 的客户端回调只持有 `weak_ptr` 状态，不形成 `Client -> Core -> callback -> state -> Client` 引用环，便于 LSan 验证真实生命周期。

常用选项：

| 选项 | 默认 | 说明 |
|---|---:|---|
| `--connections N` | 4 | 每个场景的并发连接数（≥2） |
| `--messages N` | 2000 | 每个连接、每轮发送的总帧数（由 producer 轮流分摊） |
| `--producers N` | 2 | 每连接并发发送线程数 |
| `--threads N` | 6 | `IoContextPool` 工作线程数 |
| `--payload N` | 96 | 每帧随机字母 payload 字节数 |
| `--rounds N` | 2 | 每场景重新创建池/服务端/客户端的轮数 |
| `--max-queued N` | 8192 | 客户端发送队列字节上限；0=不限制 |
| `--heartbeat-ms N` | 50 | 服务端心跳间隔；0=关闭 |
| `--read-timeout-ms N` | 5000 | 客户端接收空闲超时 |
| `--timeout-ms N` | 60000 | 每轮等待数据完成的上限 |
| `--cert-dir PATH` | 仓库测试证书目录 | `server.crt/server.key/ca.crt` 所在目录 |

运行示例：

```bash
./build/wsl-boost/examples/netfw_stress_demo
./build/wsl-boost/examples/netfw_stress_demo \
  --connections 6 --messages 4000 --producers 3 --rounds 2 --threads 8 \
  --payload 128 --heartbeat-ms 25 --max-queued 8192 --timeout-ms 120000
```

验证内存泄漏与数据竞争时使用脚本（默认即上述 6 连接、每场景 48,000 帧的压力参数）：

```bash
scripts/run_stress_sanitizers.sh
```

脚本会依次执行：

- **ASan + LSan + UBSan**：`ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:strict_init_order=1`，`LSAN_OPTIONS=exitcode=23`；用于发现堆越界、use-after-free、泄漏及未定义行为。
- **TSan**：`TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1:report_signal_unsafe=0`；用于发现数据竞争、锁顺序反转和死锁风险。

两种构建都必须打印四个场景的 `[PASS]` 与 `ALL EXECUTED SCENARIOS PASSED`，且进程退出码为 0；Sanitizer 报告任何问题时测试进程会以非零状态退出。

### 按时间的长稳压力测试（`netfw_soak_demo`）

`netfw_soak_demo` 用于验证长时间运行下的内存泄漏和数据竞争。它不按固定消息数结束，而是在 `--duration-seconds`（默认 180 秒）内持续对每个场景施加负载；`--connections` 默认 4 且最小值为 3，`--producers` 默认每连接 2 个并发 `Send` 线程。

```bash
# 单个场景：四个模式分别为 plain-stream / plain-packet / tls-stream / tls-packet
./build/wsl-boost/examples/netfw_soak_demo \
  --scenario plain-stream --connections 4 --duration-seconds 180

# 一次跑完四个模式；每个场景独立进程，默认每个场景 180 秒、4 个连接
scripts/run_soak_wsl.sh --suite both --duration-seconds 180 --connections 4

# 独立 Asio 后端；--backend 默认 boost
scripts/run_soak_wsl.sh --backend standalone --suite both --duration-seconds 180 --connections 4
```

`scripts/run_soak_wsl.sh` 分别配置并构建 ASan+LSan+UBSan 和 TSan 两个构建目录（Boost 后端为 `build/soak-asan`、`build/soak-tsan`；`--backend standalone` 时为 `build/soak-standalone-asan`、`build/soak-standalone-tsan`），每个套件把四个场景作为独立进程并行执行，日志写入 `build/soak-logs/`。每个场景的主动流量阶段结束后，脚本会检查 `[PASS]`、`executed=1 skipped=0 failed=0` 以及进程退出码。

长度不固定的确定性 payload 在同一连接内循环出现，既拆开流模式的 `async_read_some` 读取，也触发包模式的 streambuf 扩张与收缩；同时覆盖双向心跳、读超时重置、客户端 `QueueFull` 背压重试、服务端会话快照/`Broadcast` 并发访问以及并发停止清理。每个 producer 使用独立 lane 的序号做 O(1) 校验（不会为整个长跑保留无限增长的 `seen_` 向量）；`--inflight-window`（默认 128）限制单连接端到端未完成帧数，避免 ASan/TSan 变慢时测试自身积压服务端回显队列。

## 测试覆盖

| 测试 | 覆盖 |
|---|---|
| `test_pool_and_compat` | IoContextPool 启停/异常隔离、日志级别短路/实例覆盖/单次快照/并发切换与重入、分配器跨线程释放/超对齐、Handler 分配器识别 |
| `test_tcp_echo` | Plain TCP 连接、二进制数据、会话 ID/键查询、正常停止回调、`SendResult` 参数边界、运行期 setter 仅更新 staged 配置并在下一轮 Start 生效、OnConnected 中设置 Session 级 OnData/OnClose 覆盖及未覆盖回退、Session 级 Socket 选项应用 |
| `test_protocol_and_timers` | 分隔符分帧、半包保留、部分消费、超时重置/过期、心跳固定与动态载荷、会话广播/踢除、streambuf 收缩、读取错误/协议错误 HandleReadError 前的 WARN 原因与时序 |
| `test_lifecycle_deadlock` | 同步启停、回调内 Stop/Start 降级、OnClose 至多一次、服务端重启后复用 |
| `test_reconnect_and_concurrency` | 断线重连、首次失败后重连、BackoffDecision 动态等待与提前停止、退避重试耗尽、退避中 Stop、QueueFull 背压不断连、并发 Send 不交错、并发启停/发送压力 |
| `test_tcps_mtls` | 单向 TLS、mTLS、SNI/主机名、ALPN、错误 CA/错误主机名/缺客户端证书失败路径、TLS 回调顺序 |
| `test_tls_disabled` | `NET_HAS_TLS=0` 时不声明 TLS 门面类型、仅 Plain TCP 可用 |
| `stress_demo`（CTest，同时有独立可执行文件） | Plain/TLS × 流/包四场景压力：每场景 ≥2 连接、多 producer 并发 Send、QueueFull 背压重试、心跳/超时、按帧完整性校验、并发启停、会话计数、Sanitizers |
| `netfw_soak_demo`（`scripts/run_soak_wsl.sh`） | Plain/TLS × 流/包四模式按时间的长稳：每场景 ≥3 连接、持续 180 秒、并发 producer Send、双向心跳、可变帧长/包模式缓冲收缩、QueueFull 背压、会话控制面并发访问、Sanitizer 泄漏/数据竞争检查 |

验证矩阵、编译器版本与实测结果见 [验证记录](<./docs/verification.md>)。

## 已知约束

- C++17 是硬性要求（`if constexpr`、`std::optional` 等 C++17 特性）。
- Boost 1.62 使用 `NETFW_LEGACY_BOOST_ASIO` 兼容分支支持 Plain TCP 与 TLS（TLS 1.2+；旧 `tlsv12_*` method 和 `rfc2818_verification`）；支持 `NET_HAS_TLS=0/1`。TLS 验证还覆盖 Boost 1.90 / 独立 Asio 1.30 + OpenSSL 3.5/3.6。
- `IoContextPool::Stop()` 后不可重启同一个池；请先停止由它驱动的 Server/Client，再停止池。`pool.Start(thread_count)` 必须成功后再构造/启动门面（`GetNextIoContext` 依赖已启动的池）。
- `OnData` 返回超过本次交付字节数的正值视为非法，连接以 `fault` 关闭。
- 接收侧没有隐式最大缓冲上限；如对端持续发送且 `OnData` 始终返回 `0`，缓冲会增长。生产环境应设置合理分帧/消费策略，或在业务层限制包长。
- 流模式是字节流：`OnData` 的每次交付只是若干任意字节。心跳等控制帧与数据共用写队列，不参与应用层分帧；自定义协议必须自行处理控制帧边界（参见压力 Demo 的流模式重组）。
- 回调/门面连接的静态配置采用“运行快照”语义：运行期 setter 调用线程安全，但只更新 staged 配置，当前运行不改变；下一次 `Start` 才使用新值。重连退避与日志是例外，可运行期动态更新。
- 重连等待期间 `IsRunning()` 为 true，但 `IsConnected()` 为 false。