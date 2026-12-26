#include "netfw/netfw.hpp"
#include "test_support.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace
{

std::size_t CountOccurrences(const std::string& haystack, const std::string& needle)
{
    std::size_t count = 0;
    std::size_t position = 0;
    while ((position = haystack.find(needle, position)) != std::string::npos)
    {
        ++count;
        position += needle.size();
    }
    return count;
}

void TestPacketFraming()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());
    std::mutex chunks_mutex;
    std::vector<std::string> server_chunks;

    netfw::TcpServer server(pool);
    server.SetOnAccept([](const netfw::TcpServer::SessionPtr& session) {
        session->SetDelimiter("\r\n");
    });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        {
            std::lock_guard<std::mutex> lock(chunks_mutex);
            server_chunks.emplace_back(reinterpret_cast<const char*>(data), len);
        }
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    std::mutex recv_mutex;
    std::string received;
    netfw::TcpClient client(pool);
    client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received.append(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);

    CHECK(client.Send("abc") == static_cast<int>(netfw::SendResult::Ok));
    std::this_thread::sleep_for(std::chrono::milliseconds(60));
    {
        std::lock_guard<std::mutex> lock(chunks_mutex);
        CHECK(server_chunks.empty());
    }
    CHECK(client.Send("def\r\nxyz") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(chunks_mutex);
              return server_chunks.size() == 1;
          })(), 2000));
    {
        std::lock_guard<std::mutex> lock(chunks_mutex);
        CHECK(server_chunks[0] == "abcdef\r\n");
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    {
        std::lock_guard<std::mutex> lock(chunks_mutex);
        CHECK(server_chunks.size() == 1);
    }
    CHECK(client.Send("\r\n") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(chunks_mutex);
              return server_chunks.size() == 2;
          })(), 2000));
    {
        std::lock_guard<std::mutex> lock(chunks_mutex);
        CHECK(server_chunks[1] == "xyz\r\n");
    }
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return received == "abcdef\r\nxyz\r\n";
          })(), 2000));

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestStreamZeroConsumptionAndSelfUnpacking()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());

    std::mutex sizes_mutex;
    std::vector<std::size_t> callback_sizes;
    netfw::TcpServer server(pool);
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        {
            std::lock_guard<std::mutex> lock(sizes_mutex);
            callback_sizes.push_back(len);
        }
        if (len < 6)
        {
            // 流模式由业务侧累积/解包：返回 0 保留数据，等更多字节后再回调。
            return 0;
        }
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    std::mutex recv_mutex;
    std::string received;
    netfw::TcpClient client(pool);
    client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received.append(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);

    CHECK(client.Send("ABC") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(sizes_mutex);
              return callback_sizes.size() == 1 && callback_sizes[0] == 3;
          })(), 2000));
    {
        std::lock_guard<std::mutex> lock(sizes_mutex);
        // 不再在当前 ProcessBuffered 中循环重入 OnData。
        CHECK(callback_sizes.size() == 1);
    }
    {
        std::lock_guard<std::mutex> lock(recv_mutex);
        CHECK(received.empty());
    }
    CHECK(client.Send("DE") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(sizes_mutex);
              return callback_sizes.size() == 2 && callback_sizes[1] == 5;
          })(), 2000));
    CHECK(client.Send("F") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return received == "ABCDEF";
          })(), 2000));
    {
        std::lock_guard<std::mutex> lock(sizes_mutex);
        CHECK((callback_sizes == std::vector<std::size_t>{3, 5, 6}));
    }

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestPacketZeroReturnFaults()
{
    netfw::IoContextPool pool(3);
    CHECK(pool.Start());

    std::atomic<int> data_calls{0};
    std::atomic<int> server_closes{0};
    std::atomic<int> close_value{0};
    netfw::TcpServer server(pool);
    std::mutex warn_mutex;
    std::vector<std::string> warn_logs;
    server.SetLogger([&](netfw::LogLevel level, const std::string& message,
                         const char*, const char*, std::uint32_t) {
        if (level == netfw::LogLevel::Warn)
        {
            std::lock_guard<std::mutex> lock(warn_mutex);
            warn_logs.push_back(message);
        }
    });
    server.SetOnAccept([](const netfw::TcpServer::SessionPtr& session) {
        session->SetDelimiter("\n");
    });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr&,
                         const std::uint8_t*, std::size_t) -> std::int32_t {
        ++data_calls;
        return 0;
    });
    server.SetOnClose([&](const netfw::TcpServer::SessionPtr&,
                          const netfw::ErrorCode& ec) {
        close_value.store(ec.value());
        ++server_closes;
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    std::atomic<int> disconnected{0};
    netfw::TcpClient client(pool);
    client.SetOnDisconnected([&](const netfw::ErrorCode&, bool) {
        ++disconnected;
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(client.Send("packet\n") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(disconnected == 1, 2000));
    CHECK(WAIT_FOR(server_closes == 1, 2000));
    CHECK(close_value.load() ==
          static_cast<int>(netfw::asio::error::fault));
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    CHECK(data_calls == 1);
    {
        std::lock_guard<std::mutex> lock(warn_mutex);
        bool found_reason = false;
        for (const auto& message : warn_logs)
        {
            if (message.find("ReadComponent protocol error: ") != std::string::npos &&
                message.find("packet OnData must consume the whole packet") !=
                    std::string::npos)
            {
                found_reason = true;
            }
        }
        CHECK(found_reason);
    }

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestServerPacketModeConfig()
{
    // 1) 服务端级 SetDelimiter 对新会话生效（无需在 OnAccept 中逐会话设置）。
    {
        netfw::IoContextPool pool(3);
        CHECK(pool.Start());

        std::mutex packets_mutex;
        std::vector<std::string> packets;
        netfw::TcpServer server(pool);
        server.SetDelimiter("\n");
        server.SetOnData([&](const netfw::TcpServer::SessionPtr&,
                             const std::uint8_t* data, std::size_t len) -> std::int32_t {
            std::lock_guard<std::mutex> lock(packets_mutex);
            packets.emplace_back(reinterpret_cast<const char*>(data), len);
            return static_cast<std::int32_t>(len);
        });
        CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

        netfw::TcpClient client(pool);
        CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
              netfw::LifecycleResult::Ok);
        CHECK(client.Send("one\ntwo\n") == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(([&] {
                  std::lock_guard<std::mutex> lock(packets_mutex);
                  return packets.size() == 2;
              })(), 2000));
        {
            std::lock_guard<std::mutex> lock(packets_mutex);
            CHECK((packets == std::vector<std::string>{"one\n", "two\n"}));
        }

        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
        pool.Stop();
        pool.Join();
    }

    // 2) OnAccept 中可按会话覆盖服务端级包模式配置。
    {
        netfw::IoContextPool pool(3);
        CHECK(pool.Start());

        std::mutex packets_mutex;
        std::vector<std::string> packets;
        netfw::TcpServer server(pool);
        server.SetDelimiter("\n");
        server.SetOnAccept([](const netfw::TcpServer::SessionPtr& session) {
            session->SetDelimiter(";");
        });
        server.SetOnData([&](const netfw::TcpServer::SessionPtr&,
                             const std::uint8_t* data, std::size_t len) -> std::int32_t {
            std::lock_guard<std::mutex> lock(packets_mutex);
            packets.emplace_back(reinterpret_cast<const char*>(data), len);
            return static_cast<std::int32_t>(len);
        });
        CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

        netfw::TcpClient client(pool);
        CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
              netfw::LifecycleResult::Ok);
        CHECK(client.Send("a;b;") == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(([&] {
                  std::lock_guard<std::mutex> lock(packets_mutex);
                  return packets.size() == 2;
              })(), 2000));
        {
            std::lock_guard<std::mutex> lock(packets_mutex);
            CHECK((packets == std::vector<std::string>{"a;", "b;"}));
        }

        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
        pool.Stop();
        pool.Join();
    }
}

void TestZeroLengthMatchFaults()
{
    // 匹配条件返回 {begin, true}（零长度包）：按解包失败关闭，且不调用 OnData。
    netfw::IoContextPool pool(3);
    CHECK(pool.Start());

    std::atomic<int> data_calls{0};
    std::atomic<int> server_closes{0};
    std::atomic<int> close_value{0};
    netfw::TcpServer server(pool);
    server.SetOnAccept([](const netfw::TcpServer::SessionPtr& session) {
        session->SetMatchCondition(
            [](netfw::BuffersConstIter begin,
               netfw::BuffersConstIter end) -> netfw::detail::BuffersMatchResult {
                // 初始空缓冲等待数据；收到字节后返回 {begin, true}（零长度包）。
                if (begin == end)
                {
                    return {end, false};
                }
                return {begin, true};
            });
    });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr&,
                         const std::uint8_t*, std::size_t) -> std::int32_t {
        ++data_calls;
        return 0;
    });
    server.SetOnClose([&](const netfw::TcpServer::SessionPtr&,
                          const netfw::ErrorCode& ec) {
        close_value.store(ec.value());
        ++server_closes;
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    std::atomic<int> disconnected{0};
    netfw::TcpClient client(pool);
    client.SetOnDisconnected([&](const netfw::ErrorCode&, bool) {
        ++disconnected;
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(client.Send("x") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(disconnected == 1, 2000));
    CHECK(WAIT_FOR(server_closes == 1, 2000));
    CHECK(close_value.load() ==
          static_cast<int>(netfw::asio::error::fault));
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    CHECK(data_calls == 0);

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestReadTimeoutResetAndExpiry()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());
    netfw::TcpServer server(pool);
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    std::mutex recv_mutex;
    std::string received;
    std::atomic<int> disconnected{0};
    std::atomic<int> disconnect_error{0};
    std::atomic<bool> will_reconnect{true};
    netfw::TcpClient client(pool);
    client.SetReadTimeout(120);
    client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received.append(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });
    client.SetOnDisconnected([&](const netfw::ErrorCode& ec, bool will) {
        disconnect_error.store(ec.value());
        will_reconnect.store(will);
        ++disconnected;
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);

    // 每 40ms 有有效数据到达，120ms 空闲超时必须被连续重置。
    for (int i = 0; i < 8; ++i)
    {
        CHECK(client.Send("p") == static_cast<int>(netfw::SendResult::Ok));
        const std::size_t expected = static_cast<std::size_t>(i + 1);
        CHECK(WAIT_FOR(([&] {
                  std::lock_guard<std::mutex> lock(recv_mutex);
                  return received.size() >= expected;
              })(), 1000));
        CHECK(client.IsConnected());
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }
    CHECK(disconnected == 0);

    // 此后不再发送任何字节，应因接收空闲超时关闭，回调原生 timed_out。
    CHECK(WAIT_FOR(disconnected == 1, 2000));
    CHECK(disconnect_error.load() == netfw::asio::error::timed_out);
    CHECK(!will_reconnect.load());
    CHECK(WAIT_FOR(client.GetState() == netfw::LifecycleState::Stopped, 1000));
    CHECK(!client.IsConnected());
    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(client.Send("closed") == static_cast<int>(netfw::SendResult::NotConnected));

    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestHeartbeats()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());

    std::atomic<int> client_payload_chars{0};
    std::atomic<bool> server_ping_enabled{true};
    netfw::TcpServer server(pool);
    server.SetOnConnect([&](const netfw::TcpServer::SessionPtr& session) {
        session->SetHeartbeat(30, "PING");
    });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr&,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        for (std::size_t i = 0; i < len; ++i)
        {
            if (data[i] == 'C')
            {
                ++client_payload_chars;
            }
        }
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    std::mutex recv_mutex;
    std::string received;
    std::atomic<int> client_ping_counter{0};
    netfw::TcpClient client(pool);
    client.SetHeartbeat(30, {}, [&]() -> std::string {
        return "C" + std::to_string(++client_ping_counter) + ";";
    });
    client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received.append(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);

    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return CountOccurrences(received, "PING") >= 3;
          })(), 2500));
    CHECK(WAIT_FOR(client_payload_chars >= 3, 2500));
    CHECK(client_ping_counter >= 3);

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestSessionManagement()
{
    netfw::IoContextPool pool(5);
    CHECK(pool.Start());
    netfw::TcpServer server(pool);
    server.SetOnConnect([](const netfw::TcpServer::SessionPtr& session) {
        session->SetKey("key-" + std::to_string(session->Id()));
    });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    std::atomic<int> disconnected0{0};
    std::atomic<int> disconnected1{0};
    std::mutex recv_mutex;
    std::string received0;
    std::string received1;

    auto client0 = std::make_unique<netfw::TcpClient>(pool);
    auto client1 = std::make_unique<netfw::TcpClient>(pool);
    client0->SetOnDisconnected([&](const netfw::ErrorCode&, bool) { ++disconnected0; });
    client1->SetOnDisconnected([&](const netfw::ErrorCode&, bool) { ++disconnected1; });
    client0->SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received0.append(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });
    client1->SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received1.append(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(client0->Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(client1->Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(WAIT_FOR(server.GetSessionCount() == 2, 2000));

    const auto sessions = server.GetAllSessions();
    CHECK(sessions.size() == 2);
    for (const auto& session : sessions)
    {
        CHECK(WAIT_FOR(
            server.FindSession("key-" + std::to_string(session->Id())) == session,
            2000));
    }
    {
        // 重复 key 必须在提交新 key 前被拒绝，不能破坏旧索引或覆盖另一会话的 key。
        const std::string original_key = sessions[0]->GetKey();
        sessions[0]->SetKey(sessions[1]->GetKey());
        CHECK(sessions[0]->GetKey() == original_key);
        CHECK(server.FindSession(original_key) == sessions[0]);
        CHECK(server.FindSession(sessions[1]->GetKey()) == sessions[1]);
    }
    std::atomic<int> visited{0};
    server.ForEachSession([&](const netfw::TcpServer::SessionPtr& session) {
        CHECK(session != nullptr);
        ++visited;
    });
    CHECK(visited == 2);

    CHECK(server.Broadcast("bcast") == 2);
    CHECK(server.Broadcast(nullptr, 0) == 0);
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return received0.find("bcast") != std::string::npos &&
                     received1.find("bcast") != std::string::npos;
          })(), 2000));

    const std::uint64_t kicked_id = sessions[0]->Id();
    CHECK(server.KickSession(kicked_id));
    CHECK(WAIT_FOR(server.GetSessionCount() == 1, 2000));
    CHECK(server.FindSession(kicked_id) == nullptr);
    CHECK(!server.KickSession(kicked_id));
    CHECK(WAIT_FOR(disconnected0 + disconnected1 == 1, 2000));
    CHECK(client0->IsConnected() != client1->IsConnected());

    auto survivor = client0->IsConnected() ? client0.get() : client1.get();
    const std::string before = received0 + received1;
    CHECK(survivor->Send("survivor") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return (received0 + received1).size() >= before.size() + 8;
          })(), 2000));
    CHECK(server.Broadcast("only-one") == 1);

    CHECK(client0->Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(client1->Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestStreambufShrink()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());
    std::mutex session_mutex;
    netfw::TcpServer::SessionPtr session;
    netfw::TcpServer server(pool);
    std::mutex shrink_log_mutex;
    std::vector<std::string> shrink_logs;
    const netfw::LogLevel previous_log_level = netfw::GetLogLevel();
    netfw::SetLogLevel(netfw::LogLevel::Debug); // shrink 日志已降为 Debug
    netfw::LogLevel shrink_log_level = netfw::LogLevel::Trace;
    server.SetLogger([&](netfw::LogLevel level, const std::string& message,
                         const char*, const char*, std::uint32_t) {
        if (message.find("streambuf shrunk:") != std::string::npos)
        {
            std::lock_guard<std::mutex> lock(shrink_log_mutex);
            shrink_logs.push_back(message);
            shrink_log_level = level;
        }
    });
    server.SetOnAccept([](const netfw::TcpServer::SessionPtr& new_session) {
        // 读缓冲收缩只在包模式下生效，这里用 '\n' 分隔符启用包模式。
        new_session->SetDelimiter("\n");
        new_session->SetShrinkPolicy(1024, 2);
    });
    server.SetOnConnect([&](const netfw::TcpServer::SessionPtr& new_session) {
        std::lock_guard<std::mutex> lock(session_mutex);
        session = new_session;
    });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& new_session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        new_session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    std::mutex recv_mutex;
    std::size_t received = 0;
    netfw::TcpClient client(pool);
    client.SetOnData([&](const std::uint8_t*, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received += len;
        return static_cast<std::int32_t>(len);
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(WAIT_FOR(server.GetSessionCount() == 1, 2000));

    std::string large(64 * 1024, 'L');
    large.push_back('\n');
    CHECK(client.Send(large) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return received >= large.size();
          })(), 3000));

    // 连续两次小数据都未达到阈值，触发一次缓冲区重建；连接读写必须不受影响。
    for (const std::string& small :
         {std::string("a\n"), std::string("b\n"), std::string("c\n")})
    {
        std::size_t before = 0;
        {
            std::lock_guard<std::mutex> lock(recv_mutex);
            before = received;
        }
        CHECK(client.Send(small) == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(([&] {
                  std::lock_guard<std::mutex> lock(recv_mutex);
                  return received >= before + small.size();
              })(), 2000));
    }
    std::size_t shrink_count = 0;
    {
        std::lock_guard<std::mutex> lock(session_mutex);
        CHECK(session != nullptr);
        shrink_count = session->GetReadShrinkCount();
    }
    CHECK(shrink_count >= 1);
    std::uint64_t session_id = 0;
    {
        std::lock_guard<std::mutex> lock(session_mutex);
        session_id = session->GetId();
    }
    std::string shrink_log;
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(shrink_log_mutex);
              if (shrink_logs.empty())
              {
                  return false;
              }
              shrink_log = shrink_logs.front();
              return true;
          })(), 2000));
    CHECK(shrink_log.find("session_id=" + std::to_string(session_id)) !=
          std::string::npos);
    CHECK(shrink_log.find("threshold_bytes=1024") != std::string::npos);
    CHECK(shrink_log.find("streak_count=2") != std::string::npos);
    CHECK(shrink_log.find(" old_capacity=") != std::string::npos);
    CHECK(shrink_log.find(" new_size=") != std::string::npos);
    CHECK(shrink_log.find(" new_capacity=") != std::string::npos);
    {
        std::lock_guard<std::mutex> lock(shrink_log_mutex);
        CHECK(shrink_log_level == netfw::LogLevel::Debug);
    }

    // 收缩后再次发送大数据，验证 buffer 替换没有破坏协议状态。
    const std::size_t before_big = [&] {
        std::lock_guard<std::mutex> lock(recv_mutex);
        return received;
    }();
    CHECK(client.Send(large) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return received >= before_big + large.size();
          })(), 3000));
    CHECK(client.IsConnected());

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
    netfw::SetLogLevel(previous_log_level);
}

// DOS-002 回归：流模式 OnData 一直返回 0（等更多数据）时，读缓冲必须受上界
// 约束，达到上限按协议错误关闭连接，而不是被远程持续灌入字节撑爆内存。
void TestStreamReadBufferLimit()
{
    netfw::IoContextPool pool(2);
    CHECK(pool.Start());

    constexpr std::size_t limit = 4096;
    netfw::TcpServer server(pool);
    std::atomic<int> closes{0};
    std::atomic<std::size_t> peak{0};
    server.SetOnAccept([&](const netfw::TcpServer::SessionPtr& session) {
        session->SetMaxReadBufferBytes(limit);
    });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t*, std::size_t) -> std::int32_t {
        peak.store((std::max)(peak.load(), session->GetBufferedReadBytes()));
        return 0;
    });
    server.SetOnClose([&](const netfw::TcpServer::SessionPtr&,
                          const netfw::ErrorCode&) { ++closes; });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    netfw::TcpClient client(pool);
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    const std::string payload(256 * 1024, 'x');
    CHECK(client.Send(payload) == static_cast<int>(netfw::SendResult::Ok));

    CHECK(WAIT_FOR(closes.load() >= 1, 5000));
    CHECK(peak.load() <= limit);

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

// DOS-005 回归：并发会话上限必须生效，且达到上限后 accept 循环要退避重试、
// 在会话释放后能恢复（不能因为一次满容量早退就永久停摆）。
void TestMaxSessions()
{
    netfw::IoContextPool pool(2);
    CHECK(pool.Start());

    netfw::TcpServer server(pool);
    server.SetMaxSessions(2);
    CHECK(server.GetMaxSessions() == 2);
    std::atomic<int> connects{0};
    server.SetOnConnect([&](const netfw::TcpServer::SessionPtr&) { ++connects; });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    netfw::IoContextType raw_io;
    auto connect_peer = [&] {
        auto peer = std::make_shared<netfw::asio::ip::tcp::socket>(raw_io);
        peer->connect(netfw::asio::ip::tcp::endpoint(
            netfw::asio::ip::address_v4::loopback(), server.GetPort()));
        return peer;
    };

    auto p1 = connect_peer();
    auto p2 = connect_peer();
    CHECK(WAIT_FOR(server.GetSessionCount() == 2, 3000));
    CHECK(WAIT_FOR(connects.load() == 2, 3000));

    // 第三个连接在容量已满时不得产生新会话。
    auto p3 = connect_peer();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(server.GetSessionCount() <= 2);
    CHECK(connects.load() == 2);

    // 释放一个会话：accept 循环必须从退避中恢复并接受排队的连接。
    netfw::ErrorCode ignored;
    p1->close(ignored);
    CHECK(WAIT_FOR(server.GetSessionCount() <= 1, 3000));
    auto p4 = connect_peer();
    CHECK(WAIT_FOR(server.GetSessionCount() == 2, 5000));
    CHECK(WAIT_FOR(connects.load() >= 3, 3000));
    CHECK(server.GetSessionCount() <= 2);

    // 0 表示不限制，运行期调整立即生效。
    server.SetMaxSessions(0);
    CHECK(server.GetMaxSessions() == 0);

    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

// HandleReadError 之前必须先有 WARN，说明是传输读错误还是协议错误；
// 对同一路径同时覆盖 stream 的 async_read_some 与 packet 的 async_read_until。
void TestReadErrorWarnLogging()
{
    for (const bool packet_mode : {false, true})
    {
        netfw::IoContextPool pool(2);
        CHECK(pool.Start());

        netfw::TcpServer server(pool);
        if (packet_mode)
        {
            server.SetDelimiter("\n");
        }
        std::mutex log_mutex;
        std::vector<std::string> warn_logs;
        std::atomic<bool> warn_seen_before_close{false};
        std::atomic<int> closes{0};
        server.SetLogger([&](netfw::LogLevel level, const std::string& message,
                             const char*, const char*, std::uint32_t) {
            if (level == netfw::LogLevel::Warn)
            {
                std::lock_guard<std::mutex> lock(log_mutex);
                warn_logs.push_back(message);
            }
        });
        server.SetOnClose([&](const netfw::TcpServer::SessionPtr&,
                              const netfw::ErrorCode&) {
            {
                std::lock_guard<std::mutex> lock(log_mutex);
                warn_seen_before_close.store(!warn_logs.empty());
            }
            ++closes;
        });
        server.SetOnData([](const netfw::TcpServer::SessionPtr&,
                             const std::uint8_t*, std::size_t len) -> std::int32_t {
            return static_cast<std::int32_t>(len);
        });
        CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

        netfw::IoContextType raw_io;
        netfw::asio::ip::tcp::socket peer(raw_io);
        netfw::ErrorCode ec;
        peer.connect(netfw::asio::ip::tcp::endpoint(
                         netfw::asio::ip::address_v4::loopback(), server.GetPort()), ec);
        CHECK(!ec);
        CHECK(WAIT_FOR(server.GetSessionCount() == 1, 1000));
        peer.shutdown(netfw::asio::ip::tcp::socket::shutdown_both, ec);
        ec.clear();
        peer.close(ec);
        CHECK(WAIT_FOR(closes.load() == 1, 2000));

        std::lock_guard<std::mutex> lock(log_mutex);
        CHECK(warn_seen_before_close.load());
        CHECK(warn_logs.size() == 1);
        CHECK(warn_logs[0].find(packet_mode
                                    ? "ReadComponent packet read error: "
                                    : "ReadComponent stream read error: ") !=
              std::string::npos);
        CHECK(warn_logs[0].size() > 30);

        CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
        pool.Stop();
        pool.Join();
    }
}

} // namespace

int main()
{
    return testfw::RunMain("protocol_and_timers", [] {
        TestPacketFraming();
        TestStreamZeroConsumptionAndSelfUnpacking();
        TestPacketZeroReturnFaults();
        TestServerPacketModeConfig();
        TestZeroLengthMatchFaults();
        TestReadTimeoutResetAndExpiry();
        TestHeartbeats();
        TestSessionManagement();
        TestStreambufShrink();
        TestStreamReadBufferLimit();
        TestMaxSessions();
        TestReadErrorWarnLogging();
    });
}
