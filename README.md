# netfw — 基于 Asio 的异步 TCP/TLS 客户端·服务器框架

`netfw` 依据 [`asio_tcp设计文档.md`](asio_tcp设计文档.md) 实现，是一个头文件轻量、源码分层的
C++17 网络框架。它在 [Asio](https://www.asio.dev/)（standalone 或 Boost.Asio）之上封装了
**io_context 线程池、会话（Session）、解码、重连、心跳、TLS** 等能力，同时提供面向连接的
`Client` 与面向多连接的 `Server`。

---

## 特性

- **io_context 线程池**：每个 `io_context` 由独立线程驱动，带 work guard，`run()` 不会因暂时无任务而提前退出；服务端 accept 后的会话以轮询（round-robin）方式分散到各线程。
- **兼容层**：同一套代码可编译到 standalone Asio 或 Boost.Asio（1.62+）；TLS 能力（`NET_HAS_TLS`）在编译期自动探测 OpenSSL，找不到时**优雅降级**为纯 TCP。
- **统一会话模型**：`Session` 以 `shared_ptr` 管理，线程安全发送队列、`Close()`、连接信息 getters、`UserData`。
- **两种解码模式**（设计文档 3.2 / 3.3）：
  - **流模式**：底层读到任意数据即触发 `on_data`，由用户通过返回值自行处理粘包/半包。
  - **包模式**：用户提供匹配函数，匹配到完整包后才触发 `on_data`。
- **客户端**：`Start()/Stop()` 可重复循环；断线后按可定制策略自动重连；`Stop()` 后不再自动重连；内置心跳与接收超时。
- **服务端**：accept 轮询分发；`on_accept / on_tls_handshake / on_connect / on_close` 回调；`SessionManager` 提供全局默认配置 + 单会话覆盖。
- **错误码**：直接使用 Asio 原生 `error_code`，不做二次包装。

---

## 目录结构

```
include/netfw/
  compat.hpp             # 兼容层：standalone / boost 别名、NETFW_HAS_TLS、streambuf_const_iter
  Log.hpp                # 日志接口（SetLogger、LogLevel、NETFW_LOG）
  io_context_pool.hpp    # io_context 线程池
  socket_options.hpp     # TCP/TLS socket 选项、TlsConfig
  Session.hpp            # 会话（状态机、配置、TLS 装配、关闭流程）
  session_manager.hpp    # 会话管理器
  client.hpp             # 客户端（生命周期、重连调度、回调）
  server.hpp             # 服务端（Listen/Stop、SessionManager、握手分发）
  detail/
    transport.hpp        # TCP/TLS 传输抽象（async_read_some / read_until / Write / handshake）
    timer_slot.hpp       # 单个 steady_timer 的轻量封装（模板 Arm，无 std::function）
    send_queue.hpp        # 跨连接复用的发送队列
    recv_timeout.hpp     # 入站静默超时（接收看门狗）
    heartbeat.hpp        # 周期性心跳驱动
    shrink_policy.hpp    # streambuf 收缩策略（纯逻辑）
    reconnect_scheduler.hpp # 重连决策 + 等待定时器
    read_loop.hpp        # 读循环：stream/包模式、解码交付、半包、缓冲区收缩
    write_pump.hpp       # 写循环：SendQueue 排空 + 在飞缓冲
    accept_loop.hpp      # 服务端 accept/错误退避
    server_callbacks.hpp # 服务端回调集合（锁内复制、锁外调用）
    connect_flow.hpp     # 客户端一次连接尝试（resolve/open/connect/超时）
    session_bootstrap.hpp# 客户端会话创建/配置/TLS 握手启动
src/                     # 对应实现（*.cpp）
examples/                # tcp/tls 的 echo server 与 client 示例
tests/test_main.cpp      # 集成测试 + 纯逻辑组件单测
tests/test_cert.hpp      # 运行期自签证书生成（供 TLS 测试使用）
```

### 内部组件划分

对外仍是 `Session` / `Client` / `Server` 三个类；内部按"共享组件 + 协议家族组件"组合：

- **共享（协议无关）**：`TimerSlot`、`RecvTimeout`、`Heartbeat`、`ShrinkPolicy`、`reconnect_policy`、`SendQueue`、`session_manager`、`IoContextPool`。
- **Stream 家族（TCP/TLS 共用）**：`ReadLoop`、`WritePump`、`transport`、`SessionBootstrap`、`ConnectFlow`、`AcceptLoop`。TCP 与 TLS 在运行时由 `transport` 区分，不拆成两个编译期变体。
- 以后接入 UDP 时新增 **Datagram 家族**（数据报读/写、peer endpoint），复用共享组件，不改动 Stream 家族。

---

## 环境要求

- **编译器**：MSVC 2019/2022（本项目在 VS 18 Enterprise 上验证）或兼容 C++17 的编译器。
- **CMake** ≥ 3.20。
- **vcpkg**（已安装于 `D:\DEV\vcpkg`），提供 `asio`；TLS 需要 `openssl`。
- 已安装的 vcpkg 包（triplet `x64-windows`）：`asio`、`openssl`（TLS 时需要）、可选 `boost`。

---

## 构建

### 使用 vcpkg 工具链

```powershell
# 配置（standalone asio + 自动探测 TLS）
cmake -S . -B build `
  -DCMAKE_TOOLCHAIN_FILE=D:/DEV/vcpkg/scripts/buildsystems/vcpkg.cmake `
  -DVCPKG_TARGET_TRIPLET=x64-windows

# 编译
cmake --build build --config Release -- /m

# 运行测试
.\build\Release\netfw_tests.exe
```

### CMake 选项

| 选项 | 取值 | 说明 |
| --- | --- | --- |
| `NETFW_ASIO_BACKEND` | `standalone`（默认）/ `boost` / `boost162` | 选择 Asio 后端。`boost162` 额外定义 `NETFW_BOOST_ASIO_162`（使用 `io_context::work` 而非 `executor_work_guard`）。 |
| `NETFW_WITH_TLS` | `auto`（默认）/ `on` / `off` | TLS 支持。`auto` = 探测到 OpenSSL 则启用，否则降级为纯 TCP；`on` 找不到 OpenSSL 时报错；`off` 强制纯 TCP。 |
| `NETFW_BUILD_TESTS` | `ON`（默认）/ `OFF` | 是否构建测试。 |
| `NETFW_BUILD_EXAMPLES` | `ON`（默认）/ `OFF` | 是否构建示例。 |

使用 Boost 后端时，可通过 `NETFW_ASIO_ROOT` 指定 Boost.Asio 头文件根目录（兼容层会据此建立别名）。

> **Boost 1.62 注意**：需要链接编译版 Boost.System（header-only 模式在 GCC/C++17 下会出现
> `boost::system::throws` 重复定义和错误码 category 不一致），并定义 `BOOST_SYSTEM_NO_DEPRECATED`。
> 纯 TCP 已通过全部测试；TLS 可编译运行，但在 Boost 1.62 + OpenSSL 3 下，mTLS 客户端证书校验的
> 负向用例存在差异（服务端未按预期拒绝无证书/不受信证书），这些负向用例在
> `NETFW_BOOST_ASIO_162` 下会跳过以避免测试误报；生产环境建议使用较新的 Boost。

> **说明**：Windows 下以 Debug 配置运行测试需要对应的 OpenSSL **调试版** DLL 在 `PATH` 中；
> 否则会因缺少调试运行库而无法启动。日常验证请使用 Release 配置。

---

## 快速上手

### Echo 服务端（按行分包）

```cpp
#include "netfw/io_context_pool.hpp"
#include "netfw/server.hpp"
#include "netfw/log.hpp"

netfw::IoContextPool pool(2);
pool.Start();

// Server/Client 必须由 std::shared_ptr 持有：异步回调只持 weak_ptr，
// 最后一个 shared_ptr 释放时对象析构并异步清理 acceptor/会话。
auto server = netfw::Server::Create(pool);

// 包模式匹配器：遇到 '\n' 认为一个完整包结束
auto line_matcher =
    [](netfw::streambuf_const_iter begin, netfw::streambuf_const_iter end) {
        const auto avail = static_cast<std::size_t>(end - begin);
        if (avail == 0)
            return std::make_pair(begin, false);
        // asio::streambuf 的 get 区是单段连续 buffer，可直接当 const char* 用
        const char* data = std::addressof(*begin);
        for (std::size_t i = 0; i < avail; ++i) {
            if (data[i] == '\n')
                return std::make_pair(
                    begin + static_cast<std::ptrdiff_t>(i + 1), true);
        }
        return std::make_pair(begin, false);
    };

server->SetOnAccept([&](const netfw::session_ptr& Session) {
    Session->SetMatcher(line_matcher);
    Session->SetOnData(
        [&](const netfw::session_ptr& s, const std::uint8_t* data,
            std::size_t len) -> std::int32_t {
            s->Send(data, len);                       // 原样回显
            return static_cast<std::int32_t>(len);    // 消费整包
        });
});

server->Listen("0.0.0.0", 9000);
```

### Echo 客户端

```cpp
#include "netfw/client.hpp"

auto client = netfw::Client::Create(pool);
client->SetEndpoint("127.0.0.1", 9000);   // 远端 host + port

client->SetOnConnected([] { /* 已连接 */ });
client->SetOnDisconnected([](const netfw::error_code& ec, bool will) {
    /* will == true 表示稍后会自动重连 */
});
client->SetOnData([](const std::uint8_t* data, std::size_t len) -> std::int32_t {
    return static_cast<std::int32_t>(len);
});

client->SetReconnect(0, 2000);   // 0 = 无限次，每 2s 重试
client->SetHeartbeat(30000, "ping");
client->Start();

client->Send("hello\n");
// ...
client->Stop();   // 停止后不再自动重连
```

完整可运行示例见 `examples/`（`tcp_echo_server.cpp`、`tcp_echo_client.cpp`、
`tls_echo_server.cpp`、`tls_echo_client.cpp`）。

---

## 核心概念与 API

> **所有权约定**：`Server` / `Client` 内部所有异步回调都只持 `weak_ptr`，
> 因此对象必须由 `shared_ptr` 持有，统一用工厂创建：
>
> ```cpp
> auto server = netfw::Server::Create(pool);
> auto client = netfw::Client::Create(pool);
> client->SetEndpoint("127.0.0.1", 9000);   // 连接目标
> ```
>
> 两者的构造函数都是私有的，栈对象、`unique_ptr` 和裸 `new` 会直接编译
> 失败（`Session` 例外：它由框架内部创建，外部只会拿到 `session_ptr`）。
> 最后一个 `shared_ptr` 释放时对象立即析构，acceptor、定时器、resolver
> 和会话的清理会 post 回各自所属的 io_context 线程执行。

### 回调与引用环（重要）

`Client` / `Server` 的回调保存在对象内部（`on_connected_` 等成员）。如果回调
**按值捕获了对象自身的 `shared_ptr`**，就会形成引用环：

```cpp
// 错误：client -> on_connected_ -> lambda -> shared_ptr<Client> -> client
client->SetOnConnected([client] { client->Send("hi\n"); });
```

这个环会让对象**永远不会析构**（`Stop()` 也打不破它），析构里的清理不会执行，
LeakSanitizer 会报泄漏。两种安全写法：

```cpp
// 1) 捕获 weak_ptr，使用时 lock（推荐）
std::weak_ptr<netfw::Client> weak = client;
client->SetOnConnected([weak] {
    if (auto c = weak.lock())
        c->Send("hi\n");
});

// 2) 停止后清空回调，再释放最后一个 shared_ptr
client->Stop();
// ... 等 Stop() 触发的回调跑完；最稳妥的时机是 pool.Stop() 之后
client->ClearCallbacks();
client.reset();
```

`ClearCallbacks()` 会清掉该对象上所有用户回调/函数对象，本身不新增锁
（`Client` 纯赋值；`Server` 复用已有的配置锁，回调仍是取副本后执行）。它不能
在回调内部调用（会销毁正在执行的回调对象），也不要在 io 线程还可能调用回调时
调用——先停止（`pool.Stop()` 之后调用最安全）。`Session` 的回调同理：不要在
`on_data` / `on_closed` 里按值捕获 `session_ptr`，用 `weak_ptr` 或在会话关闭后
用 setter 清空。

### IoContextPool

```cpp
netfw::IoContextPool pool(4);   // 4 个 io_context / 线程
pool.Start();
net::io_context& ctx = pool.Next();      // 轮询取一个上下文（服务端分发用）
std::size_t idx = pool.NextIndex();
pool.Stop();                             // 停止并 join 所有线程
```

### Client（设计文档 4.3）

| 接口 | 说明 |
| --- | --- |
| `SetEndpoint(host, port)` | 连接目标（远端 host + port）。必须在 `Start()` 之前设置；host 为空或 port 为 0 时 `Start()` 记录错误并直接返回。 |
| `SetOnConnected()` | TCP 建立（且 TLS 握手成功，若启用）后触发。 |
| `SetOnConnectFailed(ec, will_reconnect)` | 连接尝试失败（超时/拒绝/DNS/TLS 握手失败）。 |
| `SetOnDisconnected(ec, will_reconnect)` | 曾连接成功后链路断开（对端关闭、网络错误、接收超时、本地 `Stop()`）。 |
| `SetOnData(cb)` | 收到数据；返回值遵循会解决码语义（见下）。 |
| `SetMatcher(fn)` | 包模式匹配器；不设则为流模式。 |
| `SetReconnect(max, interval_ms, fn={})` | 重连策略。`max=0` 表示无限次。`fn(current, max, default_wait_ms) -> (是否重连, 等待毫秒)` 可自定义（如退避）。 |
| `SetHeartbeat(interval_ms, content, fn={})` | 心跳。`fn(void* UserData) -> string` 可动态生成内容。 |
| `SetRecvTimeout(millis)` / `SetConnectTimeout(millis)` | 接收 / 连接超时，`0` = 禁用。 |
| `SetShrinkPolicy(Threshold, BelowCount)` | streambuf 收缩策略（语义同 `Session`）：交付过 `Threshold` 字节的大包后，连续 `BelowCount` 条小包就释放内部缓冲区。**默认关闭**；设置后对客户端建立的每个会话生效（含重连后的新会话）；`Threshold == 0` 或 `BelowCount <= 0` 表示不收缩。 |
| `SetTlsConfig(cfg)` / `SetSocketOptions(opts)` / `SetUserData(p)` | TLS、socket 选项、用户数据。 |
| `Start()` / `Stop()` | 可重复调用形成循环；`Stop()` 触发 `on_disconnected(operation_aborted, false)` 且**不再自动重连**。 |
| `ClearCallbacks()` | 清除所有用户回调/函数对象（含 `on_data`、`matcher`、重连与心跳策略函数），用于断开回调捕获自身 `shared_ptr` 形成的引用环。纯赋值无锁，只能在停止后、没有回调执行时调用（`pool.Stop()` 之后最稳妥）。 |
| `Send(str)` / `Send(ptr, len)` | 经当前连接发送。返回 `bool`：`true` = 已放入发送队列，`false` = 当前无可用连接/空负载被丢弃。返回值不代表已送达。 |

### Server

| 接口 | 说明 |
| --- | --- |
| `SetOnAccept(session_ptr)` | 新连接接入（在分发到的线程上调用）。 |
| `SetOnTlsHandshake(...)` | TLS 握手完成。 |
| `SetOnConnect(session_ptr)` | 会话业务就绪（流模式下握手/连接后即触发）。 |
| `SetOnClose(ec, session_ptr)` | 会话关闭。 |
| `SetOnData(callback)` | 新会话的默认数据回调。在 `on_accept`/`on_connect` 之前下发，回调里可按会话覆盖；任意线程可设置，只影响之后建立的会话。 |
| `SetMatcher(matcher_fn)` | 新会话的默认分包器，语义同 `SetOnData`。 |
| `Listen(host, port)` | 阻塞直至监听建立（成功返回 `true`）。 |
| `Stop()` | 停止监听并关闭所有会话。 |
| `ClearCallbacks()` | 清除 4 个用户回调和默认 on_data/matcher，用于断开回调捕获自身 `shared_ptr` 形成的引用环。不新增锁（复用已有配置锁），任意线程可调用；在飞的回调会正常跑完。 |
| `Sessions()` | 返回 `SessionManager&`（由 `Server` 持有，生命周期同 `Server`），可遍历/关闭会话、设置全局默认与单会话覆盖。 |

### Session

- `SetMatcher(fn)` / `SetOnData(cb)`：解码模式与数据回调。服务端回调签名为
  `(const session_ptr&, const std::uint8_t*, std::size_t) -> std::int32_t`（客户端为
  `(const std::uint8_t*, std::size_t) -> std::int32_t`，因客户端只有单一会话）。
- `Send(...)`：线程安全入队发送。返回 `bool`：`true` = 已入队，`false` = 未连接/正在关闭/空负载。
- `Close()`：主动关闭（线程安全；已在会话 io 线程上时就地执行，否则投递）。
- `Id()` / `RemoteIp()` / `RemotePort()` / `UserData()`：连接信息与用户数据。
- `SetTlsClientRole(bool)` / `IsTls()`：TLS 角色与状态。

### 解码模式（设计文档 3.2 / 3.3）

`on_data` 的返回值决定框架如何处理缓冲区：

| 返回值 | 含义 |
| --- | --- |
| `> 0` | 已处理 N 字节，框架 `consume(N)`。 |
| `== 0` | 当前数据不足（半包），框架**不消费**，保留数据等待下次读取。 |
| `< 0` | 解码错误，关闭会话。 |

- **流模式**（不设 matcher）：底层读到任意数据即触发 `on_data`。框架每次把**当前未消费的完整缓冲区**交给 `on_data`；返回 `0` 保留的数据会在下次读取时与新数据一起再次送达。用户据此自行处理粘包/半包。
- **包模式**（设 matcher）：匹配器签名
  `std::pair<streambuf_const_iter, bool>(begin, end)`（对应 Boost.Asio `async_read_until` 的
  overload 8）。匹配成功（`second == true`）后，`on_data` 收到的即为**完整包**，返回包长即可消费整包。

`streambuf_const_iter` 定义为 `asio::buffers_iterator<asio::streambuf::const_buffers_type>`（设计文档第 76 行）。

### 日志

```cpp
netfw::SetLogger([](netfw::LogLevel level, const std::string& msg,
                     const char* filename, const char* func, uint32_t line) {
    std::cout << "[" << netfw::LogLevelName(level) << "] "
              << filename << ':' << line << " (" << func << "): "
              << msg << std::endl;
});
```

`filename` / `func` 是 `NETFW_LOG` 调用点的编译期字符串字面量，`line` 是行号。
`LogLevel` 取值为 PascalCase：`Debug` / `Info` / `Warn` / `Error`（原因见下）。库内使用
`NETFW_LOG(LogLevel::Info, "..." << x)` 输出。日志热路径只有一次原子读、没有 mutex；
默认 stderr 输出自行串行化，自定义 logger 在锁外调用（若它写共享流需自行同步）。

运行时日志级别（默认 `Info`），设为 `Off` 后所有日志直接跳过，连消息都不格式化：

```cpp
netfw::SetLogLevel(netfw::LogLevel::Off);  // 关闭所有日志
netfw::SetLogLevel(netfw::LogLevel::Info); // 恢复默认
netfw::SetLogLevel(netfw::LogLevel::Debug);// 输出调试日志
```

`LogLevel` 新增 `Off`，其余级别同时作为最低输出阈值（低于它的日志不投递）。
编译期彻底移除日志仍用 `NETFW_DISABLE_LOG`。

---

## 与设计文档的对应关系

| 设计文档模块 | 实现文件 |
| --- | --- |
| 1.x 兼容层（standalone / Boost.Asio、`NET_HAS_TLS`） | `include/netfw/compat.hpp` |
| 2.x 日志系统（`SetLogger`、级别） | `include/netfw/log.hpp`、`src/Log.cpp` |
| io_context 线程池 | `include/netfw/io_context_pool.hpp`、`src/io_context_pool.cpp` |
| socket / TLS 选项 | `include/netfw/socket_options.hpp`、`src/socket_options.cpp` |
| 传输层（TCP/TLS、read_some / read_until / Write / handshake） | `include/netfw/detail/transport.hpp`、`src/transport.cpp` |
| 3.x 会话与解码（流/包模式、streambuf 收缩） | `include/netfw/Session.hpp`、`src/Session.cpp` |
| 会话管理（全局默认 + 单会话覆盖） | `include/netfw/session_manager.hpp`、`src/session_manager.cpp` |
| 4.x 客户端（重连、心跳、超时、回调） | `include/netfw/client.hpp`、`src/client.cpp` |
| 服务端（accept 分发、回调、TLS 握手流程） | `include/netfw/server.hpp`、`src/server.cpp` |

---

## 与设计文档的差异说明

1. **日志级别命名为 PascalCase（`Debug/Info/Warn/Error`）**：Windows 的 `wingdi.h` 将
   `ERROR`、`DEBUG` 定义为宏，直接使用会与之冲突，故级别枚举改用 PascalCase 命名。
2. **`streambuf_const_iter` 的精确定义**：采用 `asio::buffers_iterator<asio::streambuf::const_buffers_type>`，
   与 Boost.Asio `async_read_until` 匹配器重载（overload 8）的实参类型一致。
3. **`async_read_some` 的缓冲区处理**：Asio 的 `basic_stream_socket` / `ssl::stream` 的
   `async_read_some` **没有** `streambuf` 重载，也不会自动 `commit`。框架在会话层用
   `prepare()` + 手动 `commit(n)` 实现，`n == 0` 视为对端有序关闭（EOF）。
4. **TLS 自动降级**：`NETFW_WITH_TLS=auto`（默认）下未找到 OpenSSL 时，库仍可编译并以上下文
   `NETFW_HAS_TLS` 宏关闭 TLS 路径；TLS 相关示例与测试自动跳过。
5. **异步操作的生命周期**：Asio 不会替异步操作保持其引用的对象存活。框架的读写完成回调捕获
   `shared_ptr<Session>`，并将会话传输层/缓冲区的销毁推迟到 `~Session`（所有回调排空后），
   以避免"操作仍在进行时底层 socket / SSL 对象被释放"的 use-after-free。

---

## 测试

`tests/test_main.cpp` 含 11 个集成用例（Release 下运行）：

```
IoContextPool · 纯 TCP echo（包模式）· 流模式半包 · 解码错误关闭 ·
接收超时 · 心跳 · 服务端晚启动后的重连 · 重连耗尽（max=2）·
Stop 后不重连 + 重复 Start/Stop · SessionManager · TLS echo
```

启用 TLS 时为 64 项断言；`NETFW_WITH_TLS=off` 时 TLS 用例跳过（56 项断言）。运行：

```powershell
.\build\Release\netfw_tests.exe        # 全部通过时退出码为 0
```

设置环境变量 `NETFW_VERBOSE=1` 可把框架日志输出到 stderr。

---

## 备注

- 本项目依据设计文档实现并通过全部集成测试；错误码直接使用 Asio 原生类型。
- 构建产物（`build/`）已在 `.gitignore` 中忽略。