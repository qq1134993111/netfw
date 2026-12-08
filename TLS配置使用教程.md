# netfw TLS 配置使用教程

本文说明如何在 `netfw` 中配置 TLS 客户端与服务端，覆盖单向 TLS、双向 TLS（mTLS）、
证书主机名校验、TLS 版本策略，以及常见排错方法。所有配置均以项目当前实现为准
（见 `include/netfw/socket_options.hpp`、`src/socket_options.cpp`、`src/session.cpp`
与 `examples/tls_*`）。

> 代码中的编译期宏是 **`NETFW_HAS_TLS`**；CMake 侧选项是 `NETFW_WITH_TLS`
> （`auto` / `on` / `off`，默认 `auto` 探测到 OpenSSL 即启用）。无 TLS 的构建中
> `tls_config` 仍可编译，设置后会被忽略并记警告，连接退化为纯 TCP。

---

## 1. `tls_config` 字段速查

| 字段 | 默认值 | 客户端含义 | 服务端含义 |
|---|---|---|---|
| `enabled` | `false` | 必须为 `true` 才启用 TLS | 同左 |
| `ca_file` | 空 | **信任锚**：用于校验证书链的 CA 证书（PEM） | mTLS 时用于校验客户端证书的 CA；留空则不要求客户端证书 |
| `ca_files` | 空 | 额外的信任锚列表（PEM），与 `ca_file` **累加** | 信任多把 CA 签发的客户端证书，见 §4.1 |
| `cert_file` | 空 | mTLS 时提供给服务端的客户端证书（链） | 服务端证书（可含中间链） |
| `key_file` | 空 | mTLS 时客户端证书对应的私钥 | 服务端证书对应的私钥 |
| `verify_peer` | `true` | 是否校验服务端证书链（并校验主机名，见 §5） | 是否要求并校验客户端证书链（见 §4 警告） |
| `server_name` | 空 | **证书主机名校验的期望值**，必须与证书 SAN/CN 匹配 | 一般留空；设置后也会校验客户端证书主机名 |
| `pin_tls12` | `false` | `true` 钉死 TLS 1.2；`false` 用库最高版本（含 1.3） | 同左 |

**关键点：`cert_file` 与 `key_file` 必须成对提供**（`LOGIC-023`：只设一个会
fail-closed，构建 context 返回 `nullptr`，会话被关闭）。

---

## 2. 证书准备

### 2.1 格式要求

- 全部使用 **PEM** 格式。
- `cert_file`：服务端/客户端证书，若有中间 CA 应拼接成完整链（叶证书在前）。
- `key_file`：对应私钥（不加密；加密私钥需先解密）。
- `ca_file`：信任锚，通常是根 CA 或自签证书本身。自签证书既是叶证书也是 CA 时，
  `ca_file` 与 `cert_file` 指向同一文件即可（测试即如此）。

### 2.2 测试用自签证书（OpenSSL 命令行）

```bash
# 1) 生成 CA（自签，同时可作为"服务端证书"用于闭环测试）
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout ca.key -out ca.crt -subj "/CN=MyTestCA"

# 2) 生成服务端私钥 + CSR，并签发带 SAN 的服务端证书
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
  -subj "/CN=localhost"
printf "subjectAltName=DNS:localhost\n" > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 365 -extfile server.ext
```

客户端用 `ca.crt` 作为 `ca_file`，并把 `server_name` 设为 `"localhost"`
（与 SAN 一致）。仓库的 `tests/test_cert.hpp` 提供了功能等价的运行时生成实现。

---

## 3. 单向 TLS：客户端校验服务端（最常见）

### 3.1 服务端

```cpp
netfw::io_context_pool pool(2);
pool.start();

auto server = netfw::Server::create(pool);

netfw::tls_config tls;
tls.enabled    = true;
tls.cert_file  = "server.crt";
tls.key_file   = "server.key";
tls.verify_peer = false;   // 不要求客户端证书（单向 TLS）
server->set_tls_config(tls);

server->set_on_tls_handshake([](const netfw::error_code& ec,
                               const netfw::session_ptr& s) {
    // 握手失败时 ec 非 0；此回调后失败会话不会进入 on_connect
});

server->set_on_connect([](const netfw::session_ptr& s) {
    s->set_on_data([](const netfw::session_ptr& sess,
                      const std::uint8_t* d, std::size_t n) -> std::int32_t {
        sess->send(d, n);              // 业务只在握手成功后开始
        return static_cast<std::int32_t>(n);
    });
});

server->listen("0.0.0.0", 9443);
```

> `set_tls_config` 必须在 `listen()` 之前调用。

### 3.2 客户端

```cpp
auto client = netfw::Client::create(pool);
client->set_endpoint("127.0.0.1", 9443);

netfw::tls_config tls;
tls.enabled     = true;
tls.ca_file     = "ca.crt";        // 信任锚：校验服务端证书链
tls.verify_peer = true;            // 强烈建议保持 true
tls.server_name = "localhost";     // 必须与证书 SAN/CN 匹配，不能填 IP（除非证书 SAN 含 IP）
client->set_tls_config(tls);

client->set_on_connected([] { /* TCP + TLS 握手均成功 */ });
client->set_on_connect_failed([](const netfw::error_code& ec, bool will_retry) {
    // 链校验失败、主机名不匹配、握手失败都走这里
});
client->set_on_data([](const std::uint8_t* d, std::size_t n) -> std::int32_t {
    // 收到业务数据
    return static_cast<std::int32_t>(n);
});

client->start();   // 配置必须在 start() 之前设置
```

> `set_tls_config` 必须在 `start()` 之前调用。`on_connected` 只在握手成功后触发。

---

## 4. 双向 TLS（mTLS）：服务端也校验客户端

```cpp
// 服务端：要求并校验客户端证书
netfw::tls_config st;
st.enabled     = true;
st.cert_file   = "server.crt";
st.key_file    = "server.key";
st.verify_peer = true;             // 服务端必须为 true
st.ca_file     = "client_ca.crt";  // 签发客户端证书的 CA（信任锚）
server->set_tls_config(st);

// 客户端：提供自己的证书
netfw::tls_config ct;
ct.enabled     = true;
ct.ca_file     = "server_ca.crt";  // 校验服务端
ct.verify_peer = true;
ct.server_name = "localhost";
ct.cert_file   = "client.crt";     // 与 key_file 成对
ct.key_file    = "client.key";
client->set_tls_config(ct);
```

> **⚠️ 服务端 `verify_peer=true` 的准确语义**
> 框架会同时设置 `SSL_VERIFY_PEER` 与 `SSL_VERIFY_FAIL_IF_NO_PEER_CERT`：
> **客户端不提供证书会被直接拒绝**，而不只是"提供了才校验"。因此：
> - 若只想做单向 TLS（不要求客户端证书），服务端必须设 `verify_peer = false`。
> - 若开启 mTLS，必须同时配好 `ca_file`，否则没有信任锚，任何客户端证书都会被拒绝。
> - `examples/tls_echo_server.cpp` 在无 `ca_file` 参数时仍设置 `verify_peer=true`，
>   与其注释"server does not verify client certificates"不符；按本节方式配置即可。

### 4.1 信任多把 CA（`ca_files`）

当客户端证书由多把不同 CA 签发时，用 `ca_files` 列出所有信任锚。
它与 `ca_file` 是**累加**关系（底层多次调用 `SSL_CTX_load_verify_locations`，
等价于把多个 PEM 拼成一个 bundle），两者可同时设置：

```cpp
netfw::tls_config st;
st.enabled     = true;
st.cert_file   = "server.crt";
st.key_file    = "server.key";
st.verify_peer = true;
st.ca_files    = {"ca-a.pem", "ca-b.pem", "ca-c.pem"};  // 三把 CA 都信任
// 也可以混用：st.ca_file = "ca-extra.pem";  // 同样会被加载
server->set_tls_config(st);
```

语义约定：

- **空字符串元素会被跳过**（不算错误），方便按条件拼列表；
- **任一文件加载失败**（路径不存在、格式错误）→ 构建 context 返回 `nullptr`，
  会话被关闭（fail-closed），错误日志带具体路径——不会静默缩小信任集；
- **重复文件幂等**（OpenSSL 的 `X509_STORE` 对同一证书去重）；
- `ca_files` 只回答"证书是否由可信 CA 签发"，**不区分具体客户端**。
  要按客户端限权，需在业务层依据对端证书的 CN/SAN 做授权。

详见 `tests/test_main.cpp` 的 `test_tls_multiple_ca_files()`：两把 CA 各自的客户端
都握手成功、第三把 CA 的客户端被拒绝、`ca_file` 与 `ca_files` 混用累加、
列表中含坏文件则 fail-closed。

---

## 5. 主机名校验规则（RFC 6125）

客户端 `verify_peer=true` 且 `server_name` 非空时，除证书链校验外，还会校验证书身份：

1. **SAN dNSName 优先**：证书有 dNSName 类型 SAN 时，只匹配 SAN。
2. **CN 回退**：仅当证书**完全没有** dNSName SAN 时才回退到 CN。
3. **大小写不敏感**。
4. **通配符**：仅匹配单级子域，`*.example.com` 匹配 `a.example.com`，
   不匹配 `a.b.example.com`；`*.com` 这类过宽形式被拒绝（要求 base 含点）。

`server_name` 为空时**不做主机名校验**（向后兼容，但会记 WARN 日志），
这意味着"证书链可信但不是给这个主机的"不会被发现——生产环境务必显式设置。

> **当前限制**：`server_name` 只用于**校验**证书主机名，框架**不发送 SNI 扩展**。
> 连接基于 SNI 虚拟主机的服务时，对方可能返回默认证书导致校验失败；这类场景
> 需要框架补充 SNI 支持（在 `async_handshake` 前调用 `SSL_set_tlsext_host_name`）。

---

## 6. TLS 版本策略

- 默认（`pin_tls12 = false`）使用 `tlsv1_client` / `tlsv1_server`，即**库支持的最高版本**
  （现代 OpenSSL 下含 TLS 1.3）。
- 设置为 `true` 则使用 `tlsv12_client` / `tlsv12_server`，**钉死 TLS 1.2**。
- 某些 OpenSSL 构建禁用了 TLS 1.0/1.1，此时 `tlsv1_*` 会报
  `no protocols available`——显式设置 `pin_tls12 = true` 即可（本仓库测试即如此）。

---

## 7. 回调顺序与生命周期

**服务端**：`on_accept`（TCP 已建立，TLS 握手未开始）→ `on_tls_handshake(ec, s)`
→ `on_connect`（握手成功，业务可用）→ `on_data` / `on_close`。

**客户端**：`on_connected`（TCP + 握手均成功）或 `on_connect_failed(ec, will_retry)`
（含握手失败）→ `on_data` / `on_disconnected`。

- `Client` 配置在 `start()` 前设置；`stop()` 保留配置，可再次 `start()`。
- `Server` 配置在 `listen()` 前设置；`stop()` 保留配置，可再次 `listen()`。
- 回调一律以 `weak_ptr` 捕获会话，不会延长会话生命周期；用户侧的捕获对象
  （如计数用的 `Events`）若被异步回调引用，请使用 `shared_ptr` 捕获，
  避免 `stop()` 后 io 线程访问已销毁对象。

---

## 8. 常见错误与排查

| 现象 | 可能原因 | 检查点 |
|---|---|---|
| 客户端 `on_connect_failed`，错误含 `certificate verify failed` | 信任锚不对 | `ca_file` 是否为签发服务端证书的那把 CA |
| 错误含 `hostname mismatch` / `hostname verification failed` | 主机名不匹配 | `server_name` 是否与证书 SAN dNSName 一致（填 IP 前确认 SAN 含 IP） |
| 错误含 `certificate has expired` | 证书过期 | 证书 `notAfter` |
| 服务端握手失败，错误含 `peer did not return a certificate` | 客户端未提供证书 | mTLS 时客户端是否设置成对的 `cert_file`/`key_file` |
| 服务端要求证书但客户端没配，且日志无信任锚 | 服务端 `verify_peer=true` 但 `ca_file` 为空 | 单向 TLS 改 `verify_peer=false`；mTLS 补齐 `ca_file` |
| `no protocols available` | 链接的 OpenSSL 禁用了旧版本 | 设置 `pin_tls12 = true` |
| 证书/私钥不匹配、`no private key` 等 | 配置错误 fail-closed | `make_context` 返回 `nullptr` 并记 Error 日志，会话被关闭 |

排查时建议注册日志输出：

```cpp
netfw::set_logger([](netfw::LogLevel lv, const std::string& msg,
                     const char* filename, const char* func, uint32_t line) {
    std::cerr << "[" << netfw::log_level_name(lv) << "] "
              << filename << ':' << line << " (" << func << "): "
              << msg << "\n";
});
```

注册 logger 后可以看到框架输出的三类诊断日志：

- **参数摘要（Debug）**：每次调用 `socket_options::apply` 输出一行 socket 选项
  （缓冲区大小、nodelay、keepalive 各参数）；每次调用 `tls_config::make_context`
  输出一行 TLS 配置（`verify_peer`、`pin_tls12`、`server_name`、`ca_file`、
  `ca_files`、`cert_file`、`key_file`）。默认不装 logger 时调试级别不输出，
  避免常规运行刷屏。
- **文件缺失（Warn）**：配置中任一证书/CA 路径非空但文件不存在时，输出
  `tls_config.<字段>: file does not exist: '<路径>' - <后果说明>`。例如
  `ca_file` 缺失会说明"校验对端时无信任锚"，`cert_file`/`key_file` 缺失会说明
  "握手将失败"。路径按进程工作目录解析，用相对路径时请注意启动目录。
- **加载失败（Error）**：具体的 `load_verify_file` / `use_certificate_chain_file`
  / `use_private_key_file` 错误，随后 `make_context` 返回 `nullptr`、会话关闭
  （fail-closed）。

仓库测试可用 `NETFW_VERBOSE=1 ./netfw_tests` 查看完整日志（含 Debug 摘要）。

证书链校验由 OpenSSL 完成，可用 `openssl verify -CAfile ca.crt server.crt`
独立验证信任链；主机名校验由框架实现，可用 `openssl x509 -in server.crt -noout -text`
查看 SAN 后与 `server_name` 对照。

---

## 9. 运行仓库示例

```bash
# 服务端（单向 TLS）：证书 + 私钥 + 端口
tls_echo_server server.crt server.key 9443

# 服务端（mTLS）：第 4 个参数为客户端 CA
tls_echo_server server.crt server.key 9443 client_ca.crt

# 客户端：CA + 主机 + 端口（server_name 固定为 localhost，见示例源码）
tls_echo_client ca.crt 127.0.0.1 9443
```

示例与测试代码见 `examples/tls_echo_{server,client}.cpp` 与
`tests/test_main.cpp`（`test_tls_certificate_verification` / `test_tls_mutual_auth`
等），后者给出了完整的证书验证矩阵，可作为配置参考。
