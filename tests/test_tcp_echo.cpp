#include "netfw/netfw.hpp"
#include "test_support.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace
{

void TestTcpEcho()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());

    std::atomic<int> accepts{0};
    std::atomic<int> connects{0};
    std::atomic<int> closes{0};
    std::atomic<int> send_errors{0};
    std::mutex recv_mutex;
    std::string recv;

    netfw::TcpServer server(pool);
    server.SetSocketNoDelay(true);
    server.SetSocketReuseAddr(true);
    server.SetOnAccept([&](const netfw::TcpServer::SessionPtr&) { ++accepts; });
    server.SetOnConnect([&](const netfw::TcpServer::SessionPtr& session) {
        // 先设置 key 再发布 connects，避免测试线程在 SetKey 完成前按 key 查找失败。
        session->SetKey("echo-" + std::to_string(session->Id()));
        ++connects;
    });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        if (session->Send(data, len) != static_cast<int>(netfw::SendResult::Ok))
        {
            ++send_errors;
        }
        return static_cast<std::int32_t>(len);
    });
    server.SetOnClose([&](const netfw::TcpServer::SessionPtr&,
                          const netfw::ErrorCode&) { ++closes; });

    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);
    const std::uint16_t port = server.GetPort();
    CHECK(port != 0);
    CHECK(server.IsRunning());

    std::atomic<int> client_connected{0};
    std::atomic<int> client_disconnected{0};
    std::atomic<int> client_failures{0};
    std::atomic<bool> disconnected_will_reconnect{false};
    std::atomic<int> disconnected_error{0};

    netfw::TcpClient client(pool);
    client.SetSocketNoDelay(true);
    client.SetOnConnected([&] { ++client_connected; });
    client.SetOnConnectFailed([&](const netfw::ErrorCode&, bool) { ++client_failures; });
    client.SetOnDisconnected([&](const netfw::ErrorCode& ec, bool will_reconnect) {
        ++client_disconnected;
        disconnected_will_reconnect.store(will_reconnect);
        disconnected_error.store(ec.value());
    });
    client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(recv_mutex);
        recv.append(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });

    CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);
    CHECK(client.IsConnected());
    CHECK(WAIT_FOR(client_connected == 1, 2000));
    CHECK(WAIT_FOR(connects == 1 && accepts == 1, 2000));
    CHECK(server.GetSessionCount() == 1);

    auto sessions = server.GetAllSessions();
    CHECK(sessions.size() == 1);
    const auto session = sessions.front();
    CHECK(session->Id() != 0);
    CHECK(server.FindSession(session->Id()) == session);
    CHECK(server.FindSession("echo-" + std::to_string(session->Id())) == session);

    CHECK(client.Send("hello") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return recv == "hello";
          })(), 2000));

    // binary payload 中包含 NUL 与 0xFF，验证不会按 C 字符串截断。
    std::string binary;
    for (int i = 0; i < 256; ++i)
    {
        binary.push_back(static_cast<char>(i));
    }
    binary += std::string(1024 * 64, '\0');
    {
        std::lock_guard<std::mutex> lock(recv_mutex);
        recv.clear();
    }
    CHECK(client.Send(binary) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return recv.size() >= binary.size();
          })(), 5000));
    {
        std::lock_guard<std::mutex> lock(recv_mutex);
        CHECK(recv == binary);
    }
    CHECK(send_errors == 0);

    CHECK(client.Send("") == static_cast<int>(netfw::SendResult::InvalidArg));
    CHECK(client.Send(nullptr, 3) == static_cast<int>(netfw::SendResult::InvalidArg));

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(!client.IsConnected());
    CHECK(client_connected == 1);
    CHECK(client_disconnected == 1);
    CHECK(disconnected_error.load() ==
          netfw::asio::error::operation_aborted);
    CHECK(!disconnected_will_reconnect.load());
    CHECK(WAIT_FOR(closes == 1 && server.GetSessionCount() == 0, 2000));
    CHECK(client.Send("after-close") == static_cast<int>(netfw::SendResult::NotConnected));

    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.GetState() == netfw::LifecycleState::Stopped);
    CHECK(server.GetPort() == 0);
    pool.Stop();
    pool.Join();
}

void TestCallbackSnapshotSemantics()
{
    netfw::IoContextPool pool(3);
    CHECK(pool.Start());

    std::atomic<int> old_server_data{0};
    std::atomic<int> new_server_data{0};
    std::atomic<int> old_client_data{0};
    std::atomic<int> new_client_data{0};
    std::mutex recv_mutex;
    std::string old_received;
    std::string new_received;

    netfw::TcpServer server(pool);
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        ++old_server_data;
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    netfw::TcpClient client(pool);
    client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        {
            std::lock_guard<std::mutex> lock(recv_mutex);
            old_received.append(reinterpret_cast<const char*>(data), len);
        }
        ++old_client_data;
        return static_cast<std::int32_t>(len);
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(client.Send("one") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return old_received == "one" && old_server_data == 1 &&
                     old_client_data == 1;
          })(), 2000));

    // 运行期 setter 只写入 staged 配置，不能修改正在使用的 active 快照。
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        ++new_server_data;
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        {
            std::lock_guard<std::mutex> lock(recv_mutex);
            new_received.append(reinterpret_cast<const char*>(data), len);
        }
        ++new_client_data;
        return static_cast<std::int32_t>(len);
    });

    CHECK(client.Send("two") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return old_received == "onetwo" && old_server_data == 2 &&
                     old_client_data == 2;
          })(), 2000));
    CHECK(new_server_data == 0);
    CHECK(new_client_data == 0);
    {
        std::lock_guard<std::mutex> lock(recv_mutex);
        CHECK(new_received.empty());
    }

    // Stop 后再次 Start：BeginStart 重新快照 staged 配置，新回调生效。
    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(client.Send("three") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return new_received == "three" && new_server_data == 1 &&
                     new_client_data == 1;
          })(), 2000));
    CHECK(old_server_data == 2);
    CHECK(old_client_data == 2);

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestSessionCallbackOverrides()
{
    netfw::IoContextPool pool(3);
    CHECK(pool.Start());

    std::atomic<int> default_data{0};
    std::atomic<int> override_data{0};
    std::atomic<int> default_close{0};
    std::atomic<int> override_close{0};
    std::mutex recv_mutex;
    std::string received;

    netfw::TcpServer server(pool);
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        ++default_data;
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    server.SetOnClose([&](const netfw::TcpServer::SessionPtr&,
                          const netfw::ErrorCode&) { ++default_close; });
    server.SetOnConnect([&](const netfw::TcpServer::SessionPtr& session) {
        session->SetOnData([session_handle = session,
                            owned = std::make_shared<int>(42), &override_data](
                               const netfw::TcpSession::Ptr& self,
                               const std::uint8_t* data,
                               std::size_t len) -> std::int32_t {
            ++override_data;
            // 回调内替换并销毁当前 std::function；调用中的局部副本必须仍有效。
            session_handle->SetOnData({});
            if (*owned != 42)
            {
                return -1;
            }
            std::string reply = "O:";
            reply.append(reinterpret_cast<const char*>(data), len);
            self->Send(reply);
            return static_cast<std::int32_t>(len);
        });
        session->SetOnClose([&](const netfw::TcpSession::Ptr&,
                                const netfw::ErrorCode&) { ++override_close; });
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    {
        netfw::TcpClient client(pool);
        client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
            {
                std::lock_guard<std::mutex> lock(recv_mutex);
                received.append(reinterpret_cast<const char*>(data), len);
            }
            return static_cast<std::int32_t>(len);
        });
        CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
              netfw::LifecycleResult::Ok);
        CHECK(client.Send("x") == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(([&] {
                  std::lock_guard<std::mutex> lock(recv_mutex);
                  return received == "O:x" && override_data == 1;
              })(), 2000));
        CHECK(default_data == 0);
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(WAIT_FOR(override_close == 1, 2000));
        CHECK(default_close == 0);
    }

    // 清空服务端 OnConnected，新会话不再设置 Session 级覆盖，回退到默认回调。
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    server.SetOnConnect({});
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);
    {
        netfw::TcpClient client(pool);
        client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
            {
                std::lock_guard<std::mutex> lock(recv_mutex);
                received.append(reinterpret_cast<const char*>(data), len);
            }
            return static_cast<std::int32_t>(len);
        });
        CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
              netfw::LifecycleResult::Ok);
        CHECK(client.Send("y") == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(([&] {
                  std::lock_guard<std::mutex> lock(recv_mutex);
                  return received == "O:xy" && default_data == 1;
              })(), 2000));
        CHECK(override_data == 1);
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(WAIT_FOR(default_close == 1, 2000));
        CHECK(override_close == 1);
    }

    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestSessionSocketOptions()
{
    netfw::IoContextPool pool(3);
    CHECK(pool.Start());

    std::atomic<bool> connected_no_delay{false};
    std::atomic<bool> data_no_delay{true};
    std::atomic<int> option_errors{0};
    std::atomic<std::size_t> session_read_chunk{0};
    std::mutex recv_mutex;
    std::string received;

    netfw::TcpServer server(pool);
    server.SetOnAccept([&](const netfw::TcpServer::SessionPtr& session) {
        session->SetSocketNoDelay(true);
        session->SetReadChunk(16384);
    });
    server.SetOnConnect([&](const netfw::TcpServer::SessionPtr& session) {
        session_read_chunk.store(session->GetReadChunk());
        netfw::ErrorCode ec;
        netfw::asio::ip::tcp::no_delay option(false);
        session->Stream().lowest_layer().get_option(option, ec);
        if (ec)
        {
            ++option_errors;
        }
        else
        {
            connected_no_delay.store(option.value());
        }
        // Session 选项只在 OnConnect 返回后统一应用一次：此处读到的是
        // OnAccept 设置 true 之前的值（默认 false），改回 true 后读循环
        // 启动前应生效，OnData 时应读到 true。
        session->SetSocketNoDelay(true);
    });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        netfw::ErrorCode ec;
        netfw::asio::ip::tcp::no_delay option(true);
        session->Stream().lowest_layer().get_option(option, ec);
        if (ec)
        {
            ++option_errors;
        }
        else
        {
            data_no_delay.store(option.value());
        }
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    netfw::TcpClient client(pool);
    client.SetReadChunk(4096);
    client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received.append(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(client.Send("opts") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return received == "opts";
          })(), 2000));
    CHECK(option_errors == 0);
    CHECK(!connected_no_delay.load());
    CHECK(data_no_delay.load());
    CHECK(session_read_chunk.load() == 16384);

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

// 服务端运行中调用 SetSocketNoDelay：OnSocketOptionsChanged 应把最新快照
// 同步到 Core 的 active 配置，后续新会话无需重启即可读到新值（OnData 时
// 已过 OnConnect 后的统一应用）。先验证启动前默认值，再改一次验证新会话。
void TestServerRuntimeSocketOptions()
{
    netfw::IoContextPool pool(3);
    CHECK(pool.Start());

    std::atomic<int> option_errors{0};
    std::atomic<bool> data_no_delay{true};
    std::mutex recv_mutex;
    std::string received;

    netfw::TcpServer server(pool);
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        netfw::ErrorCode ec;
        netfw::asio::ip::tcp::no_delay option(true);
        session->Stream().lowest_layer().get_option(option, ec);
        if (ec)
        {
            ++option_errors;
        }
        else
        {
            data_no_delay.store(option.value());
        }
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    auto echo_once = [&](const std::string& payload) {
        netfw::TcpClient client(pool);
        client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
            std::lock_guard<std::mutex> lock(recv_mutex);
            received.append(reinterpret_cast<const char*>(data), len);
            return static_cast<std::int32_t>(len);
        });
        CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
              netfw::LifecycleResult::Ok);
        CHECK(client.Send(payload) == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(([&] {
                    std::lock_guard<std::mutex> lock(recv_mutex);
                    return received.find(payload) != std::string::npos;
                })(), 2000));
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    };

    echo_once("before");
    CHECK(option_errors == 0);
    CHECK(!data_no_delay.load());

    // 运行中改选项：不重启，后续新会话应读到 true。
    server.SetSocketNoDelay(true);
    {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received.clear();
    }
    data_no_delay.store(false);
    echo_once("after");
    CHECK(option_errors == 0);
    CHECK(data_no_delay.load());

    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

// SocketConfigComponent 去锁后：多个线程并发写不同字段，快照应同时保留
// 全部字段（CAS 循环一次写完，不丢更新）。最后再定一次 no_delay 后 Start，
// OnData 应读到 true。
void TestSocketOptionsConcurrentSetters()
{
    netfw::IoContextPool pool(2);
    CHECK(pool.Start());

    netfw::TcpServer server(pool);
    std::vector<std::thread> writers;
    writers.emplace_back([&] {
        for (int i = 0; i < 200; ++i)
        {
            server.SetSocketNoDelay(i % 2 == 0);
        }
    });
    writers.emplace_back([&] {
        for (int i = 0; i < 200; ++i)
        {
            server.SetSocketKeepAlive(true, 5, 2, 3);
        }
    });
    writers.emplace_back([&] {
        for (int i = 0; i < 200; ++i)
        {
            server.SetSocketRecvBufSize(16384);
            server.SetSocketReuseAddr(true);
        }
    });
    for (auto& thread : writers)
    {
        thread.join();
    }
    server.SetSocketNoDelay(true);

    std::atomic<int> data_no_delay{-1};
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t*, std::size_t len) -> std::int32_t {
        netfw::ErrorCode ec;
        netfw::asio::ip::tcp::no_delay option(false);
        session->Stream().lowest_layer().get_option(option, ec);
        if (!ec)
        {
            data_no_delay.store(option.value() ? 1 : 0);
        }
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    netfw::TcpClient client(pool);
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(client.Send("x") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(data_no_delay.load() != -1, 3000));
    CHECK(data_no_delay.load() == 1);

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

} // namespace

int main()
{
    return testfw::RunMain("tcp_echo", [] {
        TestTcpEcho();
        TestCallbackSnapshotSemantics();
        TestSessionCallbackOverrides();
        TestSessionSocketOptions();
        TestServerRuntimeSocketOptions();
        TestSocketOptionsConcurrentSetters();
    });
}
