#include "netfw/netfw.hpp"
#include "test_support.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if !NET_HAS_TLS
#  error "test_tcps_mtls.cpp requires NET_HAS_TLS=1"
#endif

namespace
{

std::string CertPath(const char* name)
{
    return std::string(NETFW_TEST_CERT_DIR) + "/" + name;
}

void TestOneWayTlsAndAlpn()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());

    std::mutex events_mutex;
    std::vector<std::string> server_events;
    std::atomic<int> server_connect_calls{0};
    netfw::TcpsServer server(pool);
    server.LoadCerts(CertPath("server.crt"), CertPath("server.key"));
    server.SetVerifyMode(netfw::TlsVerifyMode::None);
    server.SetAlpnProtocols({"netfw-test/1", "h2"});
    server.SetOnAccept([&](const netfw::TcpsServer::SessionPtr&) {
        std::lock_guard<std::mutex> lock(events_mutex);
        server_events.push_back("accept");
    });
    server.SetOnTlsHandshake([&](const netfw::TcpsServer::SessionPtr&,
                                 const netfw::ErrorCode& ec) {
        std::lock_guard<std::mutex> lock(events_mutex);
        server_events.push_back(ec ? "tls-failed" : "tls-ok");
    });
    server.SetOnConnect([&](const netfw::TcpsServer::SessionPtr&) {
        ++server_connect_calls;
        std::lock_guard<std::mutex> lock(events_mutex);
        server_events.push_back("connect");
    });
    server.SetOnData([&](const netfw::TcpsServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    std::atomic<int> client_connected{0};
    std::atomic<int> client_disconnected{0};
    std::atomic<int> disconnect_error{0};
    std::atomic<int> connect_failed{0};
    std::mutex recv_mutex;
    std::string received;
    netfw::TcpsClient client(pool);
    client.LoadCerts("", "", CertPath("ca.crt"));
    client.SetVerifyMode(netfw::TlsVerifyMode::Peer);
    client.SetServerName("localhost");
    client.SetAlpnProtocols({"h2", "netfw-test/1"});
    client.SetOnConnected([&] { ++client_connected; });
    client.SetOnConnectFailed([&](const netfw::ErrorCode&, bool) { ++connect_failed; });
    client.SetOnDisconnected([&](const netfw::ErrorCode& ec, bool) {
        disconnect_error.store(ec.value());
        ++client_disconnected;
    });
    client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received.append(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });

    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(client.IsConnected());
    CHECK(WAIT_FOR(client_connected == 1 && server_connect_calls == 1, 2000));
    CHECK(client.GetNegotiatedProtocol() == "netfw-test/1");
    {
        std::lock_guard<std::mutex> lock(events_mutex);
        CHECK((server_events ==
               std::vector<std::string>{"accept", "tls-ok", "connect"}));
    }

    CHECK(client.Send("hello tls") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return received == "hello tls";
          })(), 3000));
    CHECK(server.GetSessionCount() == 1);
    CHECK(server.GetAllSessions().front()->GetNegotiatedProtocol() == "netfw-test/1");

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(client_disconnected == 1);
    CHECK(disconnect_error.load() == netfw::asio::error::operation_aborted);
    CHECK(client_connected == 1 && connect_failed == 0);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestMutualTlsAndVerificationFailures()
{
    netfw::IoContextPool pool(5);
    CHECK(pool.Start());

    std::atomic<int> handshake_ok{0};
    std::atomic<int> handshake_failed{0};
    std::atomic<int> server_connect_calls{0};
    std::atomic<int> server_close_calls{0};
    netfw::TcpsServer server(pool);
    // 同时加载两个 CA 文件：无关 CA 在前，真正的测试 CA 在后；
    // 成功握手可证明多个 CA 都被加入信任存储和客户端 CA 列表。
    server.LoadCerts(CertPath("server.crt"), CertPath("server.key"),
                     std::vector<std::string>{CertPath("other_ca.crt"),
                                              CertPath("ca.crt")});
    server.SetVerifyMode(netfw::TlsVerifyMode::PeerFailIfNoCert);
    server.SetOnTlsHandshake([&](const netfw::TcpsServer::SessionPtr&,
                                 const netfw::ErrorCode& ec) {
        if (ec)
        {
            ++handshake_failed;
        }
        else
        {
            ++handshake_ok;
        }
    });
    server.SetOnConnect([&](const netfw::TcpsServer::SessionPtr&) {
        ++server_connect_calls;
    });
    server.SetOnClose([&](const netfw::TcpsServer::SessionPtr&,
                          const netfw::ErrorCode&) { ++server_close_calls; });
    server.SetOnData([&](const netfw::TcpsServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);
    const auto port = server.GetPort();

    // 1) 双向 TLS：客户端证书由服务端 CA 校验，服务端证书由客户端 CA 和主机名校验。
    {
        std::mutex recv_mutex;
        std::string received;
        std::atomic<int> connected{0};
        netfw::TcpsClient client(pool);
        client.LoadCerts(CertPath("client.crt"), CertPath("client.key"),
                         std::vector<std::string>{CertPath("other_ca.crt"),
                                                  CertPath("ca.crt")});
        client.SetVerifyMode(netfw::TlsVerifyMode::Peer);
        client.SetServerName("localhost");
        client.SetOnConnected([&] { ++connected; });
        client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
            std::lock_guard<std::mutex> lock(recv_mutex);
            received.append(reinterpret_cast<const char*>(data), len);
            return static_cast<std::int32_t>(len);
        });
        CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);
        CHECK(WAIT_FOR(connected == 1 && handshake_ok == 1, 2000));
        CHECK(client.Send("mutual") == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(([&] {
                  std::lock_guard<std::mutex> lock(recv_mutex);
                  return received == "mutual";
              })(), 3000));
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));
    }

    const int connects_before_failures = server_connect_calls.load();
    const int failed_before_missing_cert = handshake_failed.load();
    // 2) 未提供客户端证书：服务端 verify_fail_if_no_peer_cert 拒绝握手。
    //    TLS 1.3 下客户端可能在发送完自己的 Finished 后就认为握手成功，
    //    服务端的拒绝表现为随后到达的 alert 读错误；但服务端绝不能触发
    //    OnConnect，且该连接无法完成任何应用层收发。
    {
        std::atomic<int> failed{0};
        std::atomic<int> failed_will_reconnect{1};
        std::atomic<int> failed_error{0};
        std::atomic<int> connected{0};
        std::atomic<int> disconnected{0};
        std::atomic<int> disconnected_error{0};
        netfw::TcpsClient client(pool);
        client.LoadCerts("", "", CertPath("ca.crt"));
        client.SetVerifyMode(netfw::TlsVerifyMode::Peer);
        client.SetServerName("localhost");
        client.SetOnConnectFailed([&](const netfw::ErrorCode& ec, bool will) {
            failed_error.store(ec.value());
            failed_will_reconnect.store(will);
            ++failed;
        });
        client.SetOnConnected([&] { ++connected; });
        client.SetOnDisconnected([&](const netfw::ErrorCode& ec, bool will) {
            disconnected_error.store(ec.value());
            CHECK(!will);
            ++disconnected;
        });
        client.SetOnData([](const std::uint8_t*, std::size_t len) -> std::int32_t {
            return static_cast<std::int32_t>(len);
        });
        const auto start_result = client.Start("127.0.0.1", port, true);
        CHECK(start_result == netfw::LifecycleResult::Failed ||
              start_result == netfw::LifecycleResult::Ok);
        if (start_result == netfw::LifecycleResult::Ok)
        {
            CHECK(WAIT_FOR(disconnected == 1, 2000));
            CHECK(disconnected_error.load() != 0);
        }
        else
        {
            CHECK(connected == 0);
            CHECK(failed == 1);
            CHECK(failed_error.load() != 0);
            CHECK(failed_error.load() != netfw::asio::error::operation_aborted);
            CHECK(!failed_will_reconnect.load());
        }
        CHECK(WAIT_FOR(client.GetState() == netfw::LifecycleState::Stopped, 1000));
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    }
    CHECK(WAIT_FOR(handshake_failed.load() > failed_before_missing_cert, 2000));
    CHECK(handshake_failed.load() == failed_before_missing_cert + 1);
    CHECK(server_connect_calls.load() == connects_before_failures);
    CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));

    // 3) 客户端不使用信任 CA，必须因证书校验失败而不能建立连接。
    {
        std::atomic<int> failed{0};
        std::atomic<int> connected{0};
        netfw::TcpsClient client(pool);
        client.LoadCerts(CertPath("client.crt"), CertPath("client.key"),
                         CertPath("other_ca.crt"));
        client.SetVerifyMode(netfw::TlsVerifyMode::Peer);
        client.SetServerName("localhost");
        client.SetOnConnectFailed([&](const netfw::ErrorCode&, bool) { ++failed; });
        client.SetOnConnected([&] { ++connected; });
        CHECK(client.Start("127.0.0.1", port, true) ==
              netfw::LifecycleResult::Failed);
        CHECK(failed == 1 && connected == 0);
        CHECK(WAIT_FOR(client.GetState() == netfw::LifecycleState::Stopped, 1000));
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    }

    // 4) CA 合法但主机名不匹配，也必须失败。
    {
        std::atomic<int> failed{0};
        std::atomic<int> connected{0};
        netfw::TcpsClient client(pool);
        client.LoadCerts(CertPath("client.crt"), CertPath("client.key"),
                         CertPath("ca.crt"));
        client.SetVerifyMode(netfw::TlsVerifyMode::Peer);
        client.SetServerName("wrong.example");
        client.SetOnConnectFailed([&](const netfw::ErrorCode&, bool) { ++failed; });
        client.SetOnConnected([&] { ++connected; });
        CHECK(client.Start("127.0.0.1", port, true) ==
              netfw::LifecycleResult::Failed);
        CHECK(failed == 1 && connected == 0);
        CHECK(WAIT_FOR(client.GetState() == netfw::LifecycleState::Stopped, 1000));
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    }

    // 失败握手的服务端通知与客户端失败返回是异步关系，等待计数收敛。
    CHECK(WAIT_FOR(handshake_failed.load() >= 3, 2000));
    CHECK(server_connect_calls == connects_before_failures);
    CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));
    // 会话会先移出会话表，再调用 OnClose；计数需要等待回调完成，不能即时读取。
    CHECK(WAIT_FOR(server_close_calls == 4, 2000));
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

// CRYPTO-001 回归：启用 verify_peer 却没有验证名时必须拒绝连接，
// 不能静默降级成"只校链、不校名"的握手。
void TestTlsPeerVerificationRequiresName()
{
    netfw::IoContextType io;
#if !NETFW_USE_ASIO_STANDALONE && NETFW_LEGACY_BOOST_ASIO
    // Boost.Asio 1.62 only exposes the tlsv12_* method enum (see component_tls).
    netfw::asio::ssl::context ctx(netfw::asio::ssl::context::tlsv12_client);
#else
    netfw::asio::ssl::context ctx(netfw::asio::ssl::context::tls_client);
#endif
    netfw::asio::ssl::stream<netfw::asio::ip::tcp::socket> stream(io, ctx);

    netfw::TlsConfig config;
    config.verify_mode = netfw::TlsVerifyMode::Peer;
    bool rejected = false;
    try
    {
        netfw::detail::ConfigureClientTlsStream(stream, config, "");
    }
    catch (const std::invalid_argument&)
    {
        rejected = true;
    }
    CHECK(rejected);
    CHECK(netfw::TlsConfig{}.handshake_timeout_ms ==
          netfw::kDefaultTlsHandshakeTimeoutMs);

    // verify_mode=None 时不做身份校验，仍允许不提供验证名。
    config.verify_mode = netfw::TlsVerifyMode::None;
    netfw::detail::ConfigureClientTlsStream(stream, config, "");
}

// DOS-003 回归：TCP 建连后对端一直不完成 TLS 握手，必须由握手超时关闭会话，
// 且完成回调拿到 timed_out，而不是永久挂起占用会话/SSL 资源。
void TestTlsHandshakeTimeout()
{
    netfw::IoContextPool pool(2);
    CHECK(pool.Start());

    netfw::TcpsServer server(pool);
    server.LoadCerts(CertPath("server.crt"), CertPath("server.key"));
    server.SetVerifyMode(netfw::TlsVerifyMode::None);
    server.SetTlsHandshakeTimeout(150);

    std::atomic<int> handshake_results{0};
    std::atomic<int> timed_out{0};
    std::atomic<int> connects{0};
    server.SetOnTlsHandshake([&](const netfw::TcpsServer::SessionPtr&,
                                const netfw::ErrorCode& ec) {
        ++handshake_results;
        if (ec == netfw::detail::TimedOut())
        {
            ++timed_out;
        }
    });
    server.SetOnConnect([&](const netfw::TcpsServer::SessionPtr&) { ++connects; });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    // 只建 TCP 连接、不发 ClientHello 的挂起对端。
    netfw::IoContextType raw_io;
    netfw::asio::ip::tcp::socket peer(raw_io);
    peer.connect(netfw::asio::ip::tcp::endpoint(netfw::asio::ip::address_v4::loopback(),
                                                server.GetPort()));
    CHECK(peer.is_open());

    CHECK(WAIT_FOR(handshake_results.load() == 1, 3000));
    CHECK(timed_out == 1);
    CHECK(connects == 0);
    CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));

    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

struct TlsLengthTestHeader
{
    std::uint8_t type = 0;
    std::uint16_t body_size = 0;
};

void TestTlsLengthPrefixedFraming()
{
    netfw::IoContextPool pool(3);
    CHECK(pool.Start());

    std::atomic<int> server_data_calls{0};
    std::atomic<int> client_data_calls{0};
    std::atomic<bool> accessors_ok{true};

    netfw::TcpsServer server(pool);
    server.LoadCerts(CertPath("server.crt"), CertPath("server.key"));
    server.SetVerifyMode(netfw::TlsVerifyMode::None);
    const auto parse_header = [](const char* raw, TlsLengthTestHeader& parsed) -> std::int32_t {
        const auto* p = reinterpret_cast<const std::uint8_t*>(raw);
        parsed.type = p[0];
        parsed.body_size = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(p[2]) << 8) | p[3]);
        return static_cast<std::int32_t>(parsed.body_size);
    };
    // 先验证服务端门面的默认配置，再在 OnAccept 中按会话覆盖（两者都走同一 codec）。
    server.SetLengthPrefixed<TlsLengthTestHeader>(4, parse_header);
    server.SetOnAccept([&](const netfw::TcpsServer::SessionPtr& session) {
        session->SetLengthPrefixed<TlsLengthTestHeader>(4, parse_header);
    });
    server.SetOnData([&](const netfw::TcpsServer::SessionPtr& session,
                         const std::uint8_t* frame, std::size_t len) -> std::int32_t {
        const TlsLengthTestHeader* h = netfw::GetCurrentFrameHeader<TlsLengthTestHeader>();
        if (h == nullptr || h->type != 0x77 || h->body_size != 6 || len != 10)
        {
            accessors_ok.store(false);
        }
        ++server_data_calls;
        session->Send(std::string(reinterpret_cast<const char*>(frame), len));
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    std::atomic<int> connected{0};
    netfw::TcpsClient client(pool);
    client.LoadCerts("", "", CertPath("ca.crt"));
    client.SetVerifyMode(netfw::TlsVerifyMode::Peer);
    client.SetServerName("localhost");
    client.SetLengthPrefixed<TlsLengthTestHeader>(4, parse_header);
    client.SetOnConnected([&] { ++connected; });
    client.SetOnData([&](const std::uint8_t* frame, std::size_t len) -> std::int32_t {
        if (netfw::GetCurrentFrameHeader<TlsLengthTestHeader>() == nullptr ||
            netfw::GetCurrentFrameHeader<netfw::TcpSession>() != nullptr)
        {
            accessors_ok.store(false);
        }
        (void)frame;
        ++client_data_calls;
        return static_cast<std::int32_t>(len);
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(WAIT_FOR(connected.load() == 1, 2000));
    CHECK(netfw::GetCurrentFrameHeader<TlsLengthTestHeader>() == nullptr);

    std::string frame;
    frame.push_back(static_cast<char>(0x77));
    frame.push_back(static_cast<char>(0x00));
    frame.push_back(static_cast<char>(0x00));
    frame.push_back(static_cast<char>(0x06));
    frame.append("tlsbod");
    CHECK(client.Send(frame) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(server_data_calls.load() == 1 && client_data_calls.load() == 1, 2000));
    CHECK(accessors_ok.load());

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

// ACCESS-001 回归：服务端不调用 SetVerifyMode 时，默认应为
// PeerFailIfNoCert——无客户端证书的对端握手失败且服务端不触发
// OnConnect；持有 CA 签发证书的对端则正常连通。
void TestServerDefaultVerifyRequiresClientCert()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());

    std::atomic<int> handshake_ok{0};
    std::atomic<int> handshake_failed{0};
    std::atomic<int> server_connect_calls{0};
    netfw::TcpsServer server(pool);
    server.LoadCerts(CertPath("server.crt"), CertPath("server.key"),
                     CertPath("ca.crt"));
    // 故意不调用 SetVerifyMode：验证构造默认值。
    server.SetOnTlsHandshake([&](const netfw::TcpsServer::SessionPtr&,
                                 const netfw::ErrorCode& ec) {
        if (ec)
        {
            ++handshake_failed;
        }
        else
        {
            ++handshake_ok;
        }
    });
    server.SetOnConnect([&](const netfw::TcpsServer::SessionPtr&) {
        ++server_connect_calls;
    });
    server.SetOnData([&](const netfw::TcpsServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);
    const auto port = server.GetPort();

    // 1) 无客户端证书：默认模式必须拒绝握手。
    {
        std::atomic<int> failed{0};
        std::atomic<int> connected{0};
        std::atomic<int> disconnected{0};
        std::atomic<int> disconnected_error{0};
        netfw::TcpsClient client(pool);
        client.LoadCerts("", "", CertPath("ca.crt"));
        client.SetVerifyMode(netfw::TlsVerifyMode::Peer);
        client.SetServerName("localhost");
        client.SetOnConnectFailed([&](const netfw::ErrorCode&, bool) { ++failed; });
        client.SetOnConnected([&] { ++connected; });
        client.SetOnDisconnected([&](const netfw::ErrorCode& ec, bool) {
            disconnected_error.store(ec.value());
            ++disconnected;
        });
        const auto start_result = client.Start("127.0.0.1", port, true);
        CHECK(start_result == netfw::LifecycleResult::Failed ||
              start_result == netfw::LifecycleResult::Ok);
        if (start_result == netfw::LifecycleResult::Ok)
        {
            // TLS 1.3 下客户端可能先报告成功，随后收到 alert。
            CHECK(WAIT_FOR(disconnected == 1, 2000));
            CHECK(disconnected_error.load() != 0);
        }
        else
        {
            CHECK(connected == 0 && failed == 1);
        }
        CHECK(WAIT_FOR(client.GetState() == netfw::LifecycleState::Stopped, 1000));
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    }
    CHECK(WAIT_FOR(handshake_failed.load() == 1, 2000));
    CHECK(server_connect_calls.load() == 0);
    CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));

    // 2) 有 CA 签发的客户端证书：默认模式下正常连通并回显。
    {
        std::mutex recv_mutex;
        std::string received;
        std::atomic<int> connected{0};
        netfw::TcpsClient client(pool);
        client.LoadCerts(CertPath("client.crt"), CertPath("client.key"),
                         CertPath("ca.crt"));
        client.SetVerifyMode(netfw::TlsVerifyMode::Peer);
        client.SetServerName("localhost");
        client.SetOnConnected([&] { ++connected; });
        client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
            std::lock_guard<std::mutex> lock(recv_mutex);
            received.append(reinterpret_cast<const char*>(data), len);
            return static_cast<std::int32_t>(len);
        });
        CHECK(client.Start("127.0.0.1", port, true) ==
              netfw::LifecycleResult::Ok);
        CHECK(WAIT_FOR(connected.load() == 1 && handshake_ok.load() == 1, 2000));
        CHECK(client.Send("default-mtls") == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(([&] {
                  std::lock_guard<std::mutex> lock(recv_mutex);
                  return received == "default-mtls";
              })(), 3000));
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));
    }

    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

} // namespace

int main()
{
    return testfw::RunMain("tcps_mtls", [] {
        TestOneWayTlsAndAlpn();
        TestMutualTlsAndVerificationFailures();
        TestServerDefaultVerifyRequiresClientCert();
        TestTlsPeerVerificationRequiresName();
        TestTlsHandshakeTimeout();
        TestTlsLengthPrefixedFraming();
    });
}