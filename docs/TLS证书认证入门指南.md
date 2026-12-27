# TLS 证书认证入门指南：单向 TLS 与双向 mTLS

这份文档面向第一次接触 TLS 证书的读者，按“概念 → 生成证书 → 写配置 → 运行测试 → 排查错误”的顺序，说明本项目的单向 TLS 和双向 mTLS（mTLS = mutual TLS）怎么使用。

文中命令默认在项目根目录执行。Linux/WSL 下需要已经安装 `openssl`、CMake、Ninja 和 C++ 编译器；Windows 下使用对应的 CMake/MSVC 命令即可，证书脚本可以在 WSL 或 Git Bash 中运行。

## 1. 先认识几个名词

TLS 握手时会同时完成两件事：

1. **协商加密**：之后通信内容不会被中间人直接看懂。
2. **证书认证**：确认“我正在连接的对端是谁”。

“开了 TLS”不等于“验证了对方身份”。如果关闭证书验证，通信仍然会加密，但客户端可能连到冒充的服务端。这就是所谓中间人攻击（MITM）。

本项目涉及以下文件：

| 文件 | 用途 | 谁能看到私钥 |
|---|---|---|
| `ca.crt` | CA 根证书，是信任起点 | 无（公开） |
| `ca.key` | CA 私钥，用来签发服务器/客户端证书 | 只能由 CA 持有 |
| `server.crt` | 服务端证书，服务端在握手时出示 | 无（公开） |
| `server.key` | 服务端私钥，必须保密 | 服务端 |
| `client.crt` | 客户端证书，mTLS 时客户端出示 | 无（公开） |
| `client.key` | 客户端私钥，必须保密 | 客户端 |
| `other_ca.crt` | 测试用的另一个无关 CA，只用于验证“错误 CA 会失败” | 无（公开） |

几个容易混淆的名字：

- **CA（Certificate Authority）**：证书颁发机构。本项目测试里用一个自签根证书充当 CA；生产环境通常使用受信任的公共 CA 或企业内部 CA。
- **自签名证书**：签发者和主体是同一张证书，例如 `ca.crt`。它不是“坏证书”，只是客户端必须显式信任它。
- **SAN（Subject Alternative Name）**：证书里记录的可用主机名或 IP，例如 `DNS:localhost, IP:127.0.0.1`。客户端验证主机名时看的是 SAN，不只是证书的 `CN`。
- **SNI（Server Name Indication）**：客户端在握手最开始告诉服务端“我想访问哪个域名”，用于虚拟主机选择。SNI 本身不是认证。
- **EKU（Extended Key Usage）**：证书用途限制。服务端证书是 `serverAuth`，客户端证书是 `clientAuth`。
- **验证模式**：本项目用 `TlsVerifyMode` 控制是否验证对端证书，细节见下一节。

## 2. 两种使用模式

### 单向 TLS：客户端验证服务端

最常见的 HTTPS 模式：

- 服务端有 `server.crt` + `server.key`；
- 客户端有服务端 CA 的 `ca.crt`；
- 客户端验证服务端证书和主机名；
- 服务端不要求客户端证书（服务端验证模式为 `None`）。

### 双向 TLS（mTLS）：双方互相验证

- 服务端有 `server.crt` + `server.key`，并加载用于验证客户端的 `ca.crt`；
- 服务端使用 `PeerFailIfNoCert`，要求客户端必须出示证书；
- 客户端有 `client.crt` + `client.key`，并加载用于验证服务端的 `ca.crt`；
- 客户端默认 `Peer` 验证服务端；
- 双方都验证通过，握手才成功。

### `TlsVerifyMode` 三档

定义在 [error.hpp](../include/netfw/error.hpp)：

```cpp
enum class TlsVerifyMode
{
    None,
    Peer,
    PeerFailIfNoCert,
};
```

| 模式 | 效果 | 典型使用 |
|---|---|---|
| `None` | 不验证对端证书 | 服务端默认值；本地临时实验 |
| `Peer` | 验证对端证书；服务端允许客户端不提供证书 | 客户端默认值；单向 TLS 的服务端也可以用 |
| `PeerFailIfNoCert` | 验证对端证书，且对端必须提供证书 | 强制 mTLS 的服务端 |

本项目的默认值：

- `TcpsServer` 默认 `None`。它必须通过 `LoadCerts` 配置服务端证书和私钥，否则 `Start` 会失败。
- `TcpsClient` 默认 `Peer`。要验证服务端证书，客户端必须加载正确的 CA，否则通常会在握手时验证失败。
- `PeerFailIfNoCert` 主要给服务端使用。客户端一般用 `Peer` 或（不推荐生产使用的）`None`。

### 多个 CA 文件

一个 `LoadCerts` 调用也可以一次加载多个 CA 文件：

```cpp
// 服务端：所有列出的 CA 都可签发被信任的客户端证书
server.LoadCerts("server.crt", "server.key",
                 std::vector<std::string>{"ca-a.crt", "ca-b.crt"});

// 客户端：所有列出的 CA 都可签发被信任的服务端证书
client.LoadCerts("", "",
                 std::vector<std::string>{"ca-a.crt", "ca-b.crt"});
```

每个文件仍可以是包含多张 CA 证书的 PEM bundle；所有文件都会加载到验证信任库，服务端还会把它们汇总进 CertificateRequest 的 CA 名单。原先的 `LoadCerts(cert, key, "ca.crt")` 单文件写法和两参数写法继续可用；两参数会清空 CA 配置。

## 3. 生成测试证书

项目已经有测试证书目录：`netfw/tests/certs/`。如果文件都在，可以直接跳到下一节；要重新生成，运行：

```bash
bash netfw/tests/generate_certs.sh
```

脚本会重新生成项目测试用证书并覆盖已有文件，最后把私钥权限设置为 `600`。**这些证书只用于本地测试，不能用于生产环境。**

### 3.1 脚本每一步在做什么

脚本的内容可以直接看 [generate_certs.sh](../tests/generate_certs.sh)。手工执行等价流程如下：

```bash
cd netfw/tests/certs
umask 077

# 1) 生成 CA 私钥，并创建自签名 CA 根证书
openssl genrsa -out ca.key 2048
openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 \
  -subj "/CN=netfw Test CA" -out ca.crt \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# 2) 生成服务端私钥和证书签名请求（CSR）
openssl genrsa -out server.key 2048
openssl req -new -key server.key -subj "/CN=localhost" -out server.csr

# 3) 服务端证书扩展：声明用途和 SAN
cat > server.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1
EOF

# 4) 用 CA 私钥签发服务端证书
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 3650 -sha256 -extfile server.ext
```

客户端证书和服务端证书的步骤类似，区别是用途为客户端认证：

```bash
# 5) 客户端私钥、CSR 和扩展
openssl genrsa -out client.key 2048
openssl req -new -key client.key -subj "/CN=netfw-test-client" -out client.csr
cat > client.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
EOF

# 6) 用同一个 CA 签发客户端证书
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out client.crt -days 3650 -sha256 -extfile client.ext

# 7) 生成一个无关 CA，用于测试“客户端不信任此 CA”时的失败场景
openssl genrsa -out other_ca.key 2048
openssl req -x509 -new -nodes -key other_ca.key -sha256 -days 3650 \
  -subj "/CN=netfw Unrelated Test CA" -out other_ca.crt \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# 8) 清理中间文件并保护私钥
rm -f server.csr client.csr server.ext client.ext ca.srl
chmod 600 ca.key server.key client.key other_ca.key
```

每条命令的作用：

- `openssl genrsa -out xxx.key 2048`：生成 2048 位 RSA 私钥。
- `openssl req -x509 -new -nodes ...`：创建自签名根证书；`-nodes` 表示不设置口令（只适合测试脚本）。
- `openssl req -new ... -out xxx.csr`：生成证书签名请求，CSR 由私钥签名。
- `openssl x509 -req ... -CA ... -CAkey ...`：用 CA 的私钥签发证书。
- `basicConstraints=CA:TRUE/FALSE`：标明是 CA 证书还是终端证书。
- `keyUsage` / `extendedKeyUsage`：限制证书用途（签名、加密、服务端认证、客户端认证）。
- `subjectAltName`：指定客户端验证主机名时使用的名称/IP。**证书里没有对应 SAN，主机名校验就会失败。**
- `other_ca.*`：是“不相关的另一套 CA”，用于做反例测试；它不是给客户端信任的。

`openssl req -x509` 和 `-addext` 需要 OpenSSL 1.1.1 或更新版本。如果系统较旧，优先使用项目脚本并检查 OpenSSL 版本。

### 3.2 检查生成的证书

```bash
cd netfw/tests/certs

# 查看服务端证书的主体、签发者、有效期和 SAN
openssl x509 -in server.crt -noout -subject -issuer -dates -ext subjectAltName

# 验证服务端证书确实由这个 CA 签发
openssl verify -CAfile ca.crt server.crt

# 验证客户端证书确实由这个 CA 签发
openssl verify -CAfile ca.crt client.crt

# 用另一个无关 CA 验证服务端证书，应失败
openssl verify -CAfile other_ca.crt server.crt
```

前两条 `openssl verify` 应输出 `OK`；最后一条应输出类似 `unable to get local issuer certificate` / `verification failed`。

## 4. 单向 TLS：配置步骤

表示流程：

```text
客户端                                      服务端
  |  信任 ca.crt                               |  server.crt + server.key
  |  SetVerifyMode::Peer                       |  SetVerifyMode::None
  |  SetServerName("localhost")                |
  | --------- TLS ClientHello (SNI=localhost) ->|
  | <--------- 服务端证书 server.crt ----------|
  |  验证 CA 签名、有效期、主机名                  |
  | --------- 握手继续、加密建立 -------------->|
```

### 4.1 服务端配置

```cpp
#include "netfw/netfw.hpp"

netfw::IoContextPool pool(4);
pool.Start();

netfw::TcpsServer server(pool);

// cert_file 与 key_file 必须同时提供；ca_file 留空，因为服务端不验证客户端。
// 服务端默认是 PeerFailIfNoCert（强制 mTLS），单向 TLS 必须显式改回 None。
server.LoadCerts("netfw/tests/certs/server.crt",
                 "netfw/tests/certs/server.key");
server.SetVerifyMode(netfw::TlsVerifyMode::None); // 显式关闭客户端证书校验

// 示例：简单回显
server.SetOnData([](const netfw::TcpsServer::SessionPtr& session,
                    const std::uint8_t* data, std::size_t len) -> std::int32_t {
    session->Send(data, len);
    return static_cast<std::int32_t>(len);
});

if (server.Start("127.0.0.1", 9443, true) != netfw::LifecycleResult::Ok)
{
    // 查看 server.GetLastError()、日志和文件路径
    return;
}
```

如果填 `9443` 时端口已被占用，可以填 `0` 让系统分配临时端口，然后用 `server.GetPort()` 得到实际端口。

### 4.2 客户端配置

```cpp
netfw::TcpsClient client(pool);

// 单向 TLS 客户端没有自己的客户端证书：前两个参数传空串
// 第三个参数是服务端证书的信任 CA
client.LoadCerts("", "", "netfw/tests/certs/ca.crt");

// 客户端默认就是 Peer；明确写出来便于阅读
client.SetVerifyMode(netfw::TlsVerifyMode::Peer);

// 用于 SNI 和主机名校验。为空时使用 Start 的 host。
// 本项目测试证书的 SAN 包含 localhost，所以这里推荐填 localhost。
client.SetServerName("localhost");

client.SetOnConnected([] {
    // 只有证书链和主机名校验都通过，TLS 握手成功，才会到这里
});

client.SetOnConnectFailed([](const netfw::ErrorCode& ec, bool will_reconnect) {
    // 证书不受信任、主机名不匹配、握手失败等会到这里
    // will_reconnect 表示是否已安排自动重连
});

if (client.Start("127.0.0.1", 9443, true) != netfw::LifecycleResult::Ok)
{
    // Start 只等第一次尝试的结果；若设置了重连，失败后仍可能后台重试
    // 详见 README 的 Start 重连说明
}
```

### 4.3 每一步对应什么

1. **服务端 `LoadCerts(server.crt, server.key)`**：加载服务端身份证书和私钥。服务端没有证书和私钥时，`Start` 会失败。
2. **服务端 `SetVerifyMode(None)`**：服务端不要求客户端证书。单向 TLS 就停在这里。
3. **客户端 `LoadCerts("", "", ca.crt)`**：客户端只加载信任的 CA，不加载客户端证书/私钥。
4. **客户端 `SetVerifyMode(Peer)`**：要求验证服务端证书。
5. **客户端 `SetServerName("localhost")`**：握手时发送 SNI=`localhost`，并用 `localhost` 检查服务端证书的 SAN。
6. **`client.Start(...)`**：触发 TCP 连接和 TLS 握手。成功后可检查 `client.GetNegotiatedProtocol()`（如果配置了 ALPN）。

注意：

- `SetServerName` 为空时，使用 `Start` 的 `host` 作为校验名。例如 `Start("127.0.0.1", ...)` 会要求证书 SAN 包含 IP `127.0.0.1`。
- 只设置 `SetVerifyMode(Peer)` 但不提供正确的 CA，通常会因为找不到信任根而握手失败。
- 客户端默认 `Peer`，服务端默认 `None`；但生产环境绝对不要让客户端停留在不验证服务端的状态。

## 5. 双向 mTLS：配置步骤

表示流程：

```text
客户端                                          服务端
  |  client.crt + client.key                      |  server.crt + server.key
  |  信任 ca.crt                                 |  信任 ca.crt
  |  VerifyMode::Peer                            |  VerifyMode::PeerFailIfNoCert
  | --------- ClientHello SNI=localhost -------->|
  | <-------- server.crt -----------------------|
  |  验证服务端证书                               |  发送 CertificateRequest（要求客户端证书）
  | --------- client.crt ---------------------->|
  |                                               |  验证客户端证书
  | <--------- 握手完成，双方均通过 -------------|
```

### 5.1 服务端配置

```cpp
netfw::TcpsServer server(pool);

// 服务端证书/私钥用于证明服务端身份；ca.crt 用于验证客户端证书
server.LoadCerts("netfw/tests/certs/server.crt",
                 "netfw/tests/certs/server.key",
                 "netfw/tests/certs/ca.crt");

// 必须验证客户端证书，并且客户端必须提供证书
server.SetVerifyMode(netfw::TlsVerifyMode::PeerFailIfNoCert);

server.SetOnTlsHandshake([](const netfw::TcpsServer::SessionPtr&,
                            const netfw::ErrorCode& ec) {
    // 服务端能在这里观察到客户端证书验证失败等 TLS 握手错误
    if (ec)
    {
        // 记录 ec.message()
    }
});

server.Start("127.0.0.1", 9443, true);
```

### 5.2 客户端配置

```cpp
netfw::TcpsClient client(pool);

// 客户端证书/私钥用于向服务端证明身份
// ca.crt 用于验证服务端证书
client.LoadCerts("netfw/tests/certs/client.crt",
                 "netfw/tests/certs/client.key",
                 "netfw/tests/certs/ca.crt");

client.SetVerifyMode(netfw::TlsVerifyMode::Peer);
client.SetServerName("localhost");

client.Start("127.0.0.1", 9443, true);
```

### 5.3 每一步对应什么

1. **服务端第三个参数 `ca.crt`**：告诉服务端“哪些 CA 签发的客户端证书可信”。不提供这个 CA，就无法验证客户端证书。
2. **服务端 `PeerFailIfNoCert`**：向客户端发起证书请求；客户端没有提供证书，或证书验证失败，服务端会在 TLS 握手阶段失败。
3. **客户端 `client.crt` / `client.key`**：客户端向服务端出示的身份。
4. **客户端 `ca.crt`**：客户端验证服务端证书的信任根。
5. **`client.SetVerifyMode(Peer)` + `SetServerName`**：客户端仍然验证服务端主机名。
6. **服务端 `OnTlsHandshake(session, ec)`**：服务端确认握手结果的回调；失败时 `ec` 非零，服务端不会进入 `OnConnect`。

### 5.4 mTLS 常见配置错误

| 现象 / 配置 | 原因与修正 |
|---|---|
| 服务端用 `Peer` 而不是 `PeerFailIfNoCert` | 没提供客户端证书的连接可能仍然成功；强制 mTLS 请使用 `PeerFailIfNoCert` |
| 客户端只加载 `ca.crt`，没有客户端证书 | 服务端证书请求无法满足，客户端证书验证失败；客户端 `LoadCerts` 前两个参数要填 `client.crt`、`client.key` |
| 服务端 `LoadCerts` 没传 `ca.crt` | 服务端没有验证客户端证书的 CA，无法完成 mTLS；请传第三个参数 |
| 客户端用 `other_ca.crt` 验证服务端 | 客户端不信任签发服务端证书的 CA；应改为 `ca.crt` |
| 连接地址是 `127.0.0.1`，但证书只有 `DNS:localhost` | 默认会用 `127.0.0.1` 验证主机名而失败；显式 `SetServerName("localhost")` 或把 IP 加入证书 SAN |

## 6. 本项目自带的 TLS 测试

测试源码：[test_tcps_mtls.cpp](../tests/test_tcps_mtls.cpp)。

构建并仅运行 TLS/mTLS 测试：

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DNETFW_ENABLE_TLS=ON
cmake --build build -j 4

ctest --test-dir build -R test_tcps_mtls --output-on-failure -V
```

成功时输出类似：

```text
6: [PASS] tcps_mtls
1/1 Test #6: test_tcps_mtls ... Passed
```

如果 `ctest -N` 里没有 `test_tcps_mtls`，先确认 CMake 确实找到了 OpenSSL（`NETFW_ENABLE_TLS` 的默认值虽然为 `ON`，但找不到 OpenSSL 时会以 `NET_HAS_TLS=0` 构建，此时测试列表不会包含 mTLS 测试）。

该测试覆盖以下场景：

| 场景 | 期望 |
|---|---|
| 单向 TLS，并协商 ALPN | 客户端通过 CA 和 `localhost` 验证服务端，连接成功，协商出 `netfw-test/1` |
| 完整 mTLS | 服务端验证客户端证书成功，客户端验证服务端成功，双方收发数据 |
| 服务端要求客户端证书，但客户端不提供 | 服务端 `OnTlsHandshake` 收到错误，不触发 `OnConnect`；客户端要么 `OnConnectFailed`，要么在 TLS 1.3 下短暂 `OnConnected` 后随服务端 alert `OnDisconnected` |
| 客户端使用另一个无关 CA 验证服务端 | 客户端握手失败，进入 `OnConnectFailed` |
| 客户端使用合法 CA，但 `SetServerName("wrong.example")` | 主机名校验失败，进入 `OnConnectFailed` |

TLS 1.3 的前两个失败场景有一个细节：服务端拒绝客户端证书时，客户端可能在发送完自己的 Finished 后就先回调 `OnConnected`，随后才收到服务端 alert 并回调 `OnDisconnected`。服务端始终不会对此连接触发 `OnConnect`。如果应用要求“客户端绝不能先报告成功”，应在应用协议层等待服务端确认，或检查服务端的握手结果/业务响应；框架测试同时接受客户端这两种表现。

### 6.1 用 OpenSSL 命令行手动观察

如果按前面的例子写了一个监听 `127.0.0.1:9443` 的 TLS 服务端程序，可以让 `openssl s_client` 从另一个终端连接它：

```bash
# 单向 TLS：只验证服务端证书
openssl s_client -connect 127.0.0.1:9443 \
  -servername localhost \
  -CAfile netfw/tests/certs/ca.crt \
  -brief
```

mTLS 时加上客户端证书和私钥：

```bash
openssl s_client -connect 127.0.0.1:9443 \
  -servername localhost \
  -CAfile netfw/tests/certs/ca.crt \
  -cert netfw/tests/certs/client.crt \
  -key netfw/tests/certs/client.key \
  -brief
```

观察输出中的 `Verify return code`：

- 单向 TLS 和 mTLS 成功应为 `0 (ok)`；
- 把 `-CAfile` 换成 `other_ca.crt`，应看到证书验证失败；
- mTLS 时去掉 `-cert` / `-key`，服务端应拒绝握手；
- 把 `-servername` 改成 `wrong.example`，应看到主机名不匹配。

`s_client` 连接成功后可能保持交互状态，按 `Ctrl+C` 退出即可。

## 7. 常见问题

1. **`Start` 直接返回 `Failed`（服务端）**
   - 是否调用了 `LoadCerts` 并同时提供证书和私钥？
   - 文件路径是否相对当前工作目录正确？
   - 证书和私钥是否匹配（`openssl x509` 与 `openssl rsa -noout -modulus` 或直接用 `openssl s_server` 检查）？
2. **客户端提示证书验证失败**
   - 客户端 `LoadCerts` 的第三个参数是否是签发服务端证书的 CA？
   - 是否把测试用的 `other_ca.crt` 当成了可信 CA？
3. **CA 正确，但提示主机名/证书名不匹配**
   - `Start` 的 host 或 `SetServerName` 是否匹配证书 SAN？
   - 例如服务端证书 SAN 只有 `localhost` 时，连接 `127.0.0.1` 应显式 `SetServerName("localhost")`，或者给证书补上 `IP:127.0.0.1`。
4. **mTLS 服务端提示没有客户端证书**
   - 客户端 `LoadCerts` 前两个参数是否传了 `client.crt` / `client.key`？
   - 服务端是否设置了 `PeerFailIfNoCert`？
5. **改了配置但当前连接行为没变**
   - TLS 配置在 `Start` 时生成运行快照；修改 `LoadCerts`、`SetVerifyMode`、`SetServerName` 后要重新 `Start`（或重启客户端）才生效。
   - `LoadCerts` 每次都会同时替换证书、私钥、CA 三个字段，未传的参数会变成空字符串。

## 8. 生产环境提醒

- `netfw/tests/certs/` 里的文件和 `generate_certs.sh` 生成的文件只适用于本地测试，**不要**把测试 CA 或测试私钥放到生产环境。
- 生产环境应使用真实的 CA，妥善保护私钥权限；不要使用 `TlsVerifyMode::None` 验证服务端。
- 不要把客户端私钥分发给所有用户；mTLS 的客户端证书应能单独吊销/轮换。
- 服务端证书的 SAN 必须包含客户端实际连接使用的主机名；客户端要正确设置 `SetServerName`。
- 本项目没有实现证书吊销列表（CRL/OCSP）等更高级功能，生产部署需要结合具体 OpenSSL 配置和运维体系补充。
