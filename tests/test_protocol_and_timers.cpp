#include "netfw/netfw.hpp"
#include "test_support.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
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

struct TestLengthHeader
{
    std::uint8_t type = 0;
    std::uint8_t flags = 0;
    std::uint16_t body_size = 0;
};

struct OtherTestLengthHeader
{
    int value = 0;
};

std::int32_t ParseTestLengthHeader(const char* raw, TestLengthHeader& parsed)
{
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(raw);
    parsed.type = bytes[0];
    parsed.flags = bytes[1];
    parsed.body_size = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[2]) << 8) | bytes[3]);
    return static_cast<std::int32_t>(parsed.body_size);
}

std::string MakeTestLengthFrame(std::uint8_t type, std::uint8_t flags,
                                const std::string& body)
{
    std::string frame;
    frame.reserve(4 + body.size());
    frame.push_back(static_cast<char>(type));
    frame.push_back(static_cast<char>(flags));
    frame.push_back(static_cast<char>((body.size() >> 8) & 0xff));
    frame.push_back(static_cast<char>(body.size() & 0xff));
    frame.append(body);
    return frame;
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

// Session 级配置 setter 从非 strand 线程（主线程）调用：应投递到连接 strand
// 执行，调用线程不直接访问组件的非原子状态。读循环已启动后读模式配置被冻结：
// SetDelimiter 被拒绝并记录 WARN 日志，连接保持原流模式继续工作；心跳/
// 超时/读缓冲等运行期 setter 仍正常生效。
void TestSessionSettersFromNonStrandThread()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());

    std::mutex session_mutex;
    netfw::TcpServer::SessionPtr session;
    std::atomic<int> data_calls{0};
    std::mutex log_mutex;
    std::vector<std::string> warn_logs;
    netfw::TcpServer server(pool);
    server.SetLogger([&](netfw::LogLevel level, const std::string& message,
                         const char*, const char*, std::uint32_t) {
        if (level == netfw::LogLevel::Warn)
        {
            std::lock_guard<std::mutex> lock(log_mutex);
            warn_logs.push_back(message);
        }
    });
    server.SetOnConnect([&](const netfw::TcpServer::SessionPtr& connected) {
        std::lock_guard<std::mutex> lock(session_mutex);
        session = connected;
    });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        ++data_calls;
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

    // 客户端 Start 返回时服务端 OnConnect 尚未必执行完，轮询等待捕获。
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(session_mutex);
              return session != nullptr;
          })(),
          3000));
    netfw::TcpServer::SessionPtr target;
    {
        std::lock_guard<std::mutex> lock(session_mutex);
        target = session;
    }
    CHECK(target != nullptr);
    // 主线程（非 strand）调用：应入队到连接 strand。此时读循环已启动，
    // SetDelimiter 必须被拒绝并记录 WARN 日志，读模式保持 Stream；
    // 其余运行期 setter 照常生效。
    target->SetDelimiter("\n");
    target->SetHeartbeat(30, "PING");
    target->SetMaxReadBufferBytes(4096);
    target->SetReadTimeout(0);
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(log_mutex);
              for (const std::string& message : warn_logs)
              {
                  if (message.find("SetMatchCondition ignored") !=
                      std::string::npos)
                  {
                      return true;
                  }
              }
              return false;
          })(),
          3000));
    CHECK(target->GetReadMode() == netfw::ReadMode::Stream);
    CHECK(client.Send("hello\n") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return CountOccurrences(received, "hello\n") >= 1;
          })(),
          3000));
    CHECK(client.Send("world\n") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return CountOccurrences(received, "world\n") >= 1;
          })(),
          3000));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return CountOccurrences(received, "PING") >= 1;
          })(),
          3000));
    // 流模式下数据整段交付并回显，两段数据均被处理。
    CHECK(WAIT_FOR(data_calls.load() >= 2, 3000));

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

// 客户端配置 setter 的即时生效：连接已建立后从主线程调 SetHeartbeat，
// 应同时投递到当前连接的 strand，当前连接立即开始发心跳，无需重连。
void TestClientHeartbeatLiveUpdate()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());

    std::mutex recv_mutex;
    std::string received;
    netfw::TcpServer server(pool);
    server.SetOnData([&](const netfw::TcpServer::SessionPtr&,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received.append(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    netfw::TcpClient client(pool);
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(client.IsConnected());
    // 连接建立后才配置心跳：staged + 当前连接 strand 投递，立即生效。
    client.SetHeartbeat(30, "PING");
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return CountOccurrences(received, "PING") >= 2;
          })(),
          3000));

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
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
    {
        // 并发 SetKey：最终 key 必须是两个候选之一，且索引里只能有该键，
        // 不能残留另一个候选的条目。
        std::thread first([&] { sessions[0]->SetKey("concurrent-a"); });
        std::thread second([&] { sessions[0]->SetKey("concurrent-b"); });
        first.join();
        second.join();
        const std::string final_key = sessions[0]->GetKey();
        CHECK(final_key == "concurrent-a" || final_key == "concurrent-b");
        CHECK(server.FindSession(final_key) == sessions[0]);
        CHECK(server.FindSession(final_key == "concurrent-a" ? "concurrent-b"
                                                              : "concurrent-a") ==
              nullptr);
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
        // 这里用 '\n' 分隔符启用包模式来验证包的收缩路径；流模式由下一个测试覆盖。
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

// 流模式也参与读缓冲收缩：高水位后连续低水位交付达到 streak 时重建 streambuf，
// 之后继续收发不受影响。
void TestStreamStreambufShrink()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());

    std::mutex session_mutex;
    netfw::TcpServer::SessionPtr session;
    netfw::TcpServer server(pool);
    server.SetOnAccept([](const netfw::TcpServer::SessionPtr& new_session) {
        // 不设置 delimiter -> 默认 Stream 模式。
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

    std::atomic<std::size_t> received{0};
    netfw::TcpClient client(pool);
    client.SetOnData([&](const std::uint8_t*, std::size_t len) -> std::int32_t {
        received.fetch_add(len, std::memory_order_relaxed);
        return static_cast<std::int32_t>(len);
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(WAIT_FOR(server.GetSessionCount() == 1, 1000));
    {
        auto sessions = server.GetAllSessions();
        CHECK(sessions.size() == 1);
        CHECK(sessions.front()->GetReadMode() == netfw::ReadMode::Stream);
        std::lock_guard<std::mutex> lock(session_mutex);
        session = sessions.front();
    }

    auto shrink_count = [&]() -> std::size_t {
        std::lock_guard<std::mutex> lock(session_mutex);
        return session ? session->GetReadShrinkCount() : 0;
    };

    const std::string large(64 * 1024, 'S');
    CHECK(client.Send(large) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(received.load() >= large.size(), 3000));

    // 每次交付低于阈值；连续达到 streak 后应在 OnData 返回后完成一次重建。
    for (const std::string& small : {std::string("a"), std::string("b"),
                                     std::string("c"), std::string("d")})
    {
        const std::size_t before = received.load();
        CHECK(client.Send(small) == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(received.load() >= before + small.size(), 2000));
    }
    CHECK(WAIT_FOR(shrink_count() >= 1, 2000));

    // 收缩后继续收发，确认替换 streambuf 没破坏流模式状态。
    const std::size_t before = received.load();
    CHECK(client.Send(large) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(received.load() >= before + large.size(), 3000));
    CHECK(client.IsConnected());

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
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

// 固定长度消息头模式：头/体分别拆包、头体粘包、连续多帧、HeaderT 一次解析复用。
void TestLengthPrefixedFraming()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());

    std::atomic<int> server_parse_calls{0};
    std::atomic<int> client_parse_calls{0};
    std::atomic<int> server_data_calls{0};
    std::atomic<int> client_data_calls{0};
    std::atomic<bool> server_accessor_ok{true};
    std::atomic<bool> client_accessor_ok{true};
    std::mutex server_mutex;
    std::mutex client_mutex;
    std::vector<TestLengthHeader> server_headers;
    std::vector<TestLengthHeader> client_headers;
    std::vector<std::string> server_frames;
    std::vector<std::string> client_frames;

    netfw::TcpServer server(pool);
    server.SetLengthPrefixed<TestLengthHeader>(
        4, [&](const char* raw, TestLengthHeader& parsed) -> std::int32_t {
            ++server_parse_calls;
            return ParseTestLengthHeader(raw, parsed);
        });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* frame, std::size_t len) -> std::int32_t {
        const TestLengthHeader* header = netfw::GetCurrentFrameHeader<TestLengthHeader>();
        const OtherTestLengthHeader* wrong =
            netfw::GetCurrentFrameHeader<OtherTestLengthHeader>();
        if (header == nullptr || wrong != nullptr)
        {
            server_accessor_ok.store(false);
        }
        if (header != nullptr)
        {
            {
                std::lock_guard<std::mutex> lock(server_mutex);
                server_headers.push_back(*header);
                server_frames.emplace_back(reinterpret_cast<const char*>(frame), len);
            }
            // 回显整包，同时验证客户端也能用原签名收到整帧和解析好的 HeaderT。
            session->Send(std::string(reinterpret_cast<const char*>(frame), len));
        }
        ++server_data_calls;
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    netfw::TcpClient client(pool);
    client.SetLengthPrefixed<TestLengthHeader>(
        4, [&](const char* raw, TestLengthHeader& parsed) -> std::int32_t {
            ++client_parse_calls;
            return ParseTestLengthHeader(raw, parsed);
        });
    client.SetOnData([&](const std::uint8_t* frame, std::size_t len) -> std::int32_t {
        const TestLengthHeader* header = netfw::GetCurrentFrameHeader<TestLengthHeader>();
        const OtherTestLengthHeader* wrong =
            netfw::GetCurrentFrameHeader<OtherTestLengthHeader>();
        if (header == nullptr || wrong != nullptr)
        {
            client_accessor_ok.store(false);
        }
        if (header != nullptr)
        {
            std::lock_guard<std::mutex> lock(client_mutex);
            client_headers.push_back(*header);
            client_frames.emplace_back(reinterpret_cast<const char*>(frame), len);
        }
        ++client_data_calls;
        return static_cast<std::int32_t>(len);
    });
    CHECK(netfw::GetCurrentFrameHeader<TestLengthHeader>() == nullptr);
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(WAIT_FOR(server.GetSessionCount() == 1, 1000));
    {
        auto sessions = server.GetAllSessions();
        CHECK(sessions.size() == 1);
        CHECK(sessions.front()->GetReadMode() == netfw::ReadMode::LengthPrefixed);
        CHECK(sessions.front()->IsLengthPrefixedMode());
        CHECK(!sessions.front()->IsPacketMode());
        CHECK(netfw::GetCurrentFrameHeader<TestLengthHeader>() == nullptr);
    }

    const std::string first = MakeTestLengthFrame(0x11, 0x05, "abcd");
    CHECK(client.Send(first.substr(0, 2)) == static_cast<int>(netfw::SendResult::Ok));
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    CHECK(server_parse_calls.load() == 0);
    CHECK(server_data_calls.load() == 0);

    CHECK(client.Send(first.substr(2, 2)) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(server_parse_calls.load() == 1, 1000));
    CHECK(server_data_calls.load() == 0);

    CHECK(client.Send(first.substr(4, 2)) == static_cast<int>(netfw::SendResult::Ok));
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    CHECK(server_data_calls.load() == 0);

    CHECK(client.Send(first.substr(6)) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(server_data_calls.load() == 1 && client_data_calls.load() == 1, 2000));
    CHECK(server_accessor_ok.load());
    CHECK(client_accessor_ok.load());
    CHECK(client_parse_calls.load() == 1);
    {
        std::lock_guard<std::mutex> lock(server_mutex);
        CHECK(server_headers.size() == 1);
        CHECK(server_headers[0].type == 0x11);
        CHECK(server_headers[0].flags == 0x05);
        CHECK(server_headers[0].body_size == 4);
        CHECK(server_frames[0] == first);
    }
    {
        std::lock_guard<std::mutex> lock(client_mutex);
        CHECK(client_headers.size() == 1);
        CHECK(client_headers[0].type == 0x11);
        CHECK(client_headers[0].flags == 0x05);
        CHECK(client_headers[0].body_size == 4);
        CHECK(client_frames[0] == first);
    }
    CHECK(netfw::GetCurrentFrameHeader<TestLengthHeader>() == nullptr);
    {
        auto sessions = server.GetAllSessions();
        CHECK(sessions.size() == 1);
        CHECK(netfw::GetCurrentFrameHeader<TestLengthHeader>() == nullptr);
    }

    // 同一个 Send 里放两帧：一次 read 可能同时拿到头、体、下一帧，仍应各交付一次。
    const std::string second = MakeTestLengthFrame(0x22, 0x01, "hello");
    const std::string third = MakeTestLengthFrame(0x33, 0x00, "xyz!");
    CHECK(client.Send(second + third) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(server_data_calls.load() == 3 && client_data_calls.load() == 3, 2000));
    CHECK(server_parse_calls.load() == 3);
    CHECK(client_parse_calls.load() == 3);
    CHECK(server_accessor_ok.load());
    CHECK(client_accessor_ok.load());
    {
        std::lock_guard<std::mutex> lock(server_mutex);
        CHECK(server_headers.size() == 3);
        CHECK(server_headers[1].type == 0x22);
        CHECK(server_headers[2].type == 0x33);
        CHECK(server_frames[1] == second);
        CHECK(server_frames[2] == third);
    }
    {
        std::lock_guard<std::mutex> lock(client_mutex);
        CHECK(client_headers.size() == 3);
        CHECK(client_headers[1].type == 0x22);
        CHECK(client_headers[2].type == 0x33);
        CHECK(client_frames[1] == second);
        CHECK(client_frames[2] == third);
    }

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

// 解析器返回 <0 必须是协议错误：不调用 OnData、以 fault 关闭。
// 返回 0 表示无 body 的用例见 TestLengthPrefixedZeroBody。
// 另外验证 header 返回的总长度超过读缓冲上限时在收 body 前就失败。
// 解析器返回 0 表示无 body：头部即完整帧，不读 body，直接以
// header_size 字节交付 OnData，并继续读下一帧；随后带 body 的帧仍正常处理。
void TestLengthPrefixedZeroBody()
{
    netfw::IoContextPool pool(2);
    CHECK(pool.Start());

    std::mutex server_mutex;
    std::vector<std::string> server_frames;
    std::atomic<int> server_data_calls{0};
    netfw::TcpServer server(pool);
    server.SetLengthPrefixed<TestLengthHeader>(4, &ParseTestLengthHeader);
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        {
            std::lock_guard<std::mutex> lock(server_mutex);
            server_frames.emplace_back(reinterpret_cast<const char*>(data), len);
        }
        ++server_data_calls;
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    std::mutex client_mutex;
    std::string received;
    netfw::TcpClient client(pool);
    client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(client_mutex);
        received.append(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(WAIT_FOR(server.GetSessionCount() == 1, 2000));

    const std::string zero_frame = MakeTestLengthFrame(0x11, 0, "");
    CHECK(zero_frame.size() == 4);
    CHECK(client.Send(zero_frame) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(server_data_calls.load() == 1, 2000));
    CHECK(WAIT_FOR(([&] {
        std::lock_guard<std::mutex> lock(client_mutex);
        return received == zero_frame;
    })(), 2000));
    CHECK(server.GetSessionCount() == 1);
    {
        std::lock_guard<std::mutex> lock(server_mutex);
        CHECK(server_frames.size() == 1);
        CHECK(server_frames.front() == zero_frame);
    }

    const std::string full_frame = MakeTestLengthFrame(0x22, 0, "hello");
    CHECK(client.Send(full_frame) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(server_data_calls.load() == 2, 2000));
    CHECK(WAIT_FOR(([&] {
        std::lock_guard<std::mutex> lock(client_mutex);
        return received == zero_frame + full_frame;
    })(), 2000));
    {
        std::lock_guard<std::mutex> lock(server_mutex);
        CHECK(server_frames.size() == 2);
        CHECK(server_frames.back() == full_frame);
    }

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

// header_size==0 经 codec 直接注入（绕过 SetLengthPrefixed 的 <=0 清除）：
// 读循环入口必须按协议错误关闭连接，不能解引用空缓冲或下溢。
void TestLengthPrefixedZeroHeaderSize()
{
    netfw::IoContextPool pool(2);
    CHECK(pool.Start());

    std::atomic<int> data_calls{0};
    std::atomic<int> closes{0};
    std::atomic<int> close_value{0};
    netfw::TcpServer server(pool);
    server.SetOnConnect([](const netfw::TcpServer::SessionPtr& session) {
        session->SetLengthPrefixedCodec(
            netfw::detail::MakeLengthPrefixedCodec<TestLengthHeader>(
                0, [](const char*, TestLengthHeader&) -> std::int32_t { return 1; }));
    });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr&,
                         const std::uint8_t*, std::size_t len) -> std::int32_t {
        ++data_calls;
        return static_cast<std::int32_t>(len);
    });
    server.SetOnClose([&](const netfw::TcpServer::SessionPtr&,
                          const netfw::ErrorCode& ec) {
        close_value.store(ec.value());
        ++closes;
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    std::atomic<int> disconnected{0};
    netfw::TcpClient client(pool);
    client.SetOnDisconnected([&](const netfw::ErrorCode&, bool) { ++disconnected; });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(client.Send("x") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(closes.load() == 1, 2000));
    CHECK(WAIT_FOR(disconnected.load() == 1, 2000));
    CHECK(close_value.load() == static_cast<int>(netfw::asio::error::fault));
    CHECK(data_calls.load() == 0);

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestLengthPrefixedInvalidHeaders()
{
    for (const std::int32_t invalid : {-1})
    {
        netfw::IoContextPool pool(2);
        CHECK(pool.Start());

        std::atomic<int> data_calls{0};
        std::atomic<int> closes{0};
        std::atomic<int> close_value{0};
        netfw::TcpServer server(pool);
        server.SetLengthPrefixed<TestLengthHeader>(
            4, [invalid](const char*, TestLengthHeader&) -> std::int32_t {
                return invalid;
            });
        server.SetOnData([&](const netfw::TcpServer::SessionPtr&,
                             const std::uint8_t*, std::size_t len) -> std::int32_t {
            ++data_calls;
            return static_cast<std::int32_t>(len);
        });
        server.SetOnClose([&](const netfw::TcpServer::SessionPtr&,
                              const netfw::ErrorCode& ec) {
            close_value.store(ec.value());
            ++closes;
        });
        CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

        std::atomic<int> disconnected{0};
        netfw::TcpClient client(pool);
        client.SetOnDisconnected([&](const netfw::ErrorCode&, bool) { ++disconnected; });
        CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
              netfw::LifecycleResult::Ok);
        const std::string header_only = MakeTestLengthFrame(0x44, 0, "x").substr(0, 4);
        CHECK(client.Send(header_only) == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(closes.load() == 1, 2000));
        CHECK(WAIT_FOR(disconnected.load() == 1, 2000));
        CHECK(close_value.load() == static_cast<int>(netfw::asio::error::fault));
        CHECK(data_calls.load() == 0);

        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
        pool.Stop();
        pool.Join();
    }

    {
        netfw::IoContextPool pool(2);
        CHECK(pool.Start());
        std::atomic<int> data_calls{0};
        std::atomic<int> close_value{0};
        netfw::TcpServer server(pool);
        server.SetLengthPrefixed<TestLengthHeader>(
            4, [](const char* raw, TestLengthHeader& parsed) -> std::int32_t {
                return ParseTestLengthHeader(raw, parsed); // 5 byte body
            });
        server.SetOnAccept([](const netfw::TcpServer::SessionPtr& session) {
            session->SetMaxReadBufferBytes(8); // 4 + 5 > 8
        });
        server.SetOnData([&](const netfw::TcpServer::SessionPtr&,
                             const std::uint8_t*, std::size_t len) -> std::int32_t {
            ++data_calls;
            return static_cast<std::int32_t>(len);
        });
        server.SetOnClose([&](const netfw::TcpServer::SessionPtr&,
                              const netfw::ErrorCode& ec) {
            close_value.store(ec.value());
        });
        CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);
        netfw::TcpClient client(pool);
        CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
              netfw::LifecycleResult::Ok);
        CHECK(client.Send(MakeTestLengthFrame(0x55, 0, "hello").substr(0, 4)) ==
              static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(close_value.load() != 0, 2000));
        CHECK(close_value.load() == static_cast<int>(netfw::asio::error::fault));
        CHECK(data_calls.load() == 0);
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
        pool.Stop();
        pool.Join();
    }
}

// 流/包模式下 GetCurrentFrameHeader 必须返回 nullptr；固定头模式才返回有效指针。
void TestLengthPrefixedAccessorOnlyInFixedHeaderMode()
{
    for (const bool delimiter_mode : {false, true})
    {
        netfw::IoContextPool pool(2);
        CHECK(pool.Start());
        std::atomic<int> server_data_calls{0};
        std::atomic<int> client_data_calls{0};
        std::atomic<bool> accessor_ok{true};

        netfw::TcpServer server(pool);
        if (delimiter_mode)
        {
            server.SetDelimiter("\n");
        }
        server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                             const std::uint8_t* data, std::size_t len) -> std::int32_t {
            if (netfw::GetCurrentFrameHeader<TestLengthHeader>() != nullptr ||
                netfw::GetCurrentFrameHeader<OtherTestLengthHeader>() != nullptr)
            {
                accessor_ok.store(false);
            }
            ++server_data_calls;
            session->Send(std::string(reinterpret_cast<const char*>(data), len));
            return static_cast<std::int32_t>(len);
        });
        CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

        netfw::TcpClient client(pool);
        client.SetOnData([&](const std::uint8_t*, std::size_t len) -> std::int32_t {
            if (netfw::GetCurrentFrameHeader<TestLengthHeader>() != nullptr ||
                netfw::GetCurrentFrameHeader<OtherTestLengthHeader>() != nullptr)
            {
                accessor_ok.store(false);
            }
            ++client_data_calls;
            return static_cast<std::int32_t>(len);
        });
        CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
              netfw::LifecycleResult::Ok);
        CHECK(WAIT_FOR(server.GetSessionCount() == 1, 1000));
        {
            auto sessions = server.GetAllSessions();
            CHECK(sessions.size() == 1);
            CHECK(sessions.front()->GetReadMode() ==
                  (delimiter_mode ? netfw::ReadMode::Packet : netfw::ReadMode::Stream));
            CHECK(sessions.front()->IsPacketMode() == delimiter_mode);
            CHECK(!sessions.front()->IsLengthPrefixedMode());
        }
        CHECK(netfw::GetCurrentFrameHeader<TestLengthHeader>() == nullptr);
        CHECK(client.Send(delimiter_mode ? "hello\n" : "hello") ==
              static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(server_data_calls.load() == 1 && client_data_calls.load() == 1, 2000));
        CHECK(accessor_ok.load());

        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
        pool.Stop();
        pool.Join();
    }
}

// 服务端包模式（自定义 match condition 按 header 长度切帧）与客户端固定头模式
// 读同一种协议：验证两种模式的边界判断对同一帧达成一致。
std::pair<netfw::BuffersConstIter, bool> MatchTestLengthFrame(
    netfw::BuffersConstIter begin, netfw::BuffersConstIter end)
{
    constexpr std::size_t header_size = 4;
    const std::size_t available = static_cast<std::size_t>(end - begin);
    if (available < header_size)
    {
        return {begin, false}; // 保留不足的消息头，等下一次读
    }
    const std::size_t body_size =
        (static_cast<std::size_t>(*(begin + 2)) << 8) |
        static_cast<std::size_t>(*(begin + 3));
    const std::size_t total = header_size + body_size;
    if (available < total)
    {
        return {begin, false}; // 保留完整前缀，继续等 body
    }
    return {begin + static_cast<std::ptrdiff_t>(total), true};
}

void TestLengthPrefixedClientWithPacketServer()
{
    netfw::IoContextPool pool(3);
    CHECK(pool.Start());

    std::atomic<int> server_data_calls{0};
    std::atomic<int> client_data_calls{0};
    std::atomic<int> client_parse_calls{0};
    std::atomic<bool> accessors_ok{true};
    std::mutex server_mutex;
    std::mutex client_mutex;
    std::vector<std::string> server_frames;
    std::vector<std::string> client_frames;

    netfw::TcpServer server(pool);
    server.SetMatchCondition(&MatchTestLengthFrame);
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* frame, std::size_t len) -> std::int32_t {
        const TestLengthHeader header = [&] {
            TestLengthHeader h;
            ParseTestLengthHeader(reinterpret_cast<const char*>(frame), h);
            return h;
        }();
        if (header.body_size == 0 || static_cast<std::size_t>(header.body_size) + 4 != len ||
            netfw::GetCurrentFrameHeader<TestLengthHeader>() != nullptr)
        {
            accessors_ok.store(false);
        }
        {
            std::lock_guard<std::mutex> lock(server_mutex);
            server_frames.emplace_back(reinterpret_cast<const char*>(frame), len);
        }
        ++server_data_calls;
        session->Send(std::string(reinterpret_cast<const char*>(frame), len));
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    netfw::TcpClient client(pool);
    client.SetLengthPrefixed<TestLengthHeader>(
        4, [&](const char* raw, TestLengthHeader& parsed) -> std::int32_t {
            ++client_parse_calls;
            return ParseTestLengthHeader(raw, parsed);
        });
    client.SetOnData([&](const std::uint8_t* frame, std::size_t len) -> std::int32_t {
        const TestLengthHeader* header = netfw::GetCurrentFrameHeader<TestLengthHeader>();
        if (header == nullptr || static_cast<std::size_t>(header->body_size) + 4 != len)
        {
            accessors_ok.store(false);
        }
        {
            std::lock_guard<std::mutex> lock(client_mutex);
            client_frames.emplace_back(reinterpret_cast<const char*>(frame), len);
        }
        ++client_data_calls;
        return static_cast<std::int32_t>(len);
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(WAIT_FOR(server.GetSessionCount() == 1, 1000));
    {
        auto sessions = server.GetAllSessions();
        CHECK(sessions.size() == 1);
        CHECK(sessions.front()->GetReadMode() == netfw::ReadMode::Packet);
        CHECK(sessions.front()->IsPacketMode());
        CHECK(!sessions.front()->IsLengthPrefixedMode());
    }

    const std::string first = MakeTestLengthFrame(0x41, 0x00, "hello");
    CHECK(client.Send(first.substr(0, 2)) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(client.Send(first.substr(2)) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(server_data_calls.load() == 1 && client_data_calls.load() == 1, 2000));

    const std::string second = MakeTestLengthFrame(0x42, 0x01, "line1\nline2");
    const std::string third = MakeTestLengthFrame(0x43, 0x02, std::string("a\0b", 3));
    CHECK(client.Send(second + third) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(server_data_calls.load() == 3 && client_data_calls.load() == 3, 2000));
    CHECK(client_parse_calls.load() == 3);
    CHECK(accessors_ok.load());
    {
        std::lock_guard<std::mutex> lock(server_mutex);
        CHECK(server_frames.size() == 3);
        CHECK(server_frames[0] == first);
        CHECK(server_frames[1] == second);
        CHECK(server_frames[2] == third);
    }
    {
        std::lock_guard<std::mutex> lock(client_mutex);
        CHECK(client_frames.size() == 3);
        CHECK(client_frames[0] == first);
        CHECK(client_frames[1] == second);
        CHECK(client_frames[2] == third);
    }
    CHECK(netfw::GetCurrentFrameHeader<TestLengthHeader>() == nullptr);

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

// 固定头模式只在 HandleBodyRead 完整收到一帧后重置接收定时器：先收完整一帧，
// 再发送不完整的下一帧（header + 2 字节 body），应因超时断开且不再触发 OnData。
void TestLengthPrefixedReadTimeout()
{
    netfw::IoContextPool pool(3);
    CHECK(pool.Start());

    netfw::TcpServer server(pool);
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

    std::atomic<int> data_calls{0};
    std::atomic<int> disconnected{0};
    std::atomic<int> disconnect_error{0};
    netfw::TcpClient client(pool);
    client.SetReadTimeout(200);
    client.SetLengthPrefixed<TestLengthHeader>(
        4, [](const char* raw, TestLengthHeader& parsed) -> std::int32_t {
            return ParseTestLengthHeader(raw, parsed);
        });
    client.SetOnData([&](const std::uint8_t*, std::size_t len) -> std::int32_t {
        ++data_calls;
        return static_cast<std::int32_t>(len);
    });
    client.SetOnDisconnected([&](const netfw::ErrorCode& ec, bool) {
        disconnect_error.store(ec.value());
        ++disconnected;
    });
    CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
          netfw::LifecycleResult::Ok);
    CHECK(WAIT_FOR(server.GetSessionCount() == 1, 1000));
    auto sessions = server.GetAllSessions();
    CHECK(sessions.size() == 1);
    const netfw::TcpServer::SessionPtr session = sessions.front();

    const std::string frame = MakeTestLengthFrame(0x61, 0, "abcd1234");
    CHECK(session->Send(frame) == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(data_calls.load() == 1, 2000));

    // 完整 body 的 HandleBodyRead 启动 200ms 定时器；下一帧只有 header + 2 字节
    // body（还差 6 字节），header 读完后不重置超时，应等待 body 超时断开。
    const std::string next = MakeTestLengthFrame(0x62, 0, "nextbody");
    CHECK(session->Send(next.substr(0, 6)) ==
          static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(disconnected.load() == 1, 2000));
    CHECK(disconnect_error.load() == static_cast<int>(netfw::asio::error::timed_out));
    CHECK(data_calls.load() == 1);

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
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
        TestSessionSettersFromNonStrandThread();
        TestClientHeartbeatLiveUpdate();
        TestHeartbeats();
        TestSessionManagement();
        TestStreambufShrink();
        TestStreamStreambufShrink();
        TestStreamReadBufferLimit();
        TestMaxSessions();
        TestReadErrorWarnLogging();
        TestLengthPrefixedFraming();
        TestLengthPrefixedZeroBody();
        TestLengthPrefixedZeroHeaderSize();
        TestLengthPrefixedInvalidHeaders();
        TestLengthPrefixedAccessorOnlyInFixedHeaderMode();
        TestLengthPrefixedClientWithPacketServer();
        TestLengthPrefixedReadTimeout();
    });
}
