#include "netfw/netfw.hpp"
#include "test_support.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace
{

std::uint16_t GetUnusedTcpPort()
{
    netfw::IoContextType io;
    netfw::asio::ip::tcp::acceptor acceptor(
        io, netfw::asio::ip::tcp::endpoint(netfw::asio::ip::tcp::v4(), 0));
    const auto port = acceptor.local_endpoint().port();
    netfw::ErrorCode ec;
    acceptor.close(ec);
    return port;
}

void TestReconnectAfterEstablishedDisconnect()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());

    std::atomic<int> server_connects{0};
    netfw::TcpServer server(pool);
    server.SetOnConnect([&](const netfw::TcpServer::SessionPtr&) { ++server_connects; });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);
    const auto port = server.GetPort();

    std::atomic<int> connected{0};
    std::mutex events_mutex;
    std::vector<std::pair<int, bool>> disconnect_events;
    std::string received;
    std::mutex recv_mutex;

    netfw::TcpClient client(pool);
    client.SetReconnect(3, 25);
    client.SetOnConnected([&] { ++connected; });
    client.SetOnDisconnected([&](const netfw::ErrorCode& ec, bool will_reconnect) {
        std::lock_guard<std::mutex> lock(events_mutex);
        disconnect_events.emplace_back(ec.value(), will_reconnect);
    });
    client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received.append(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });

    CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);
    CHECK(client.Send("one") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return received == "one";
          })(), 2000));

    // 服务端仅踢掉当前会话但保持监听：客户端应回调 will_reconnect=true，
    // 在定时器触发后重连并恢复收发。
    CHECK(server.KickSession(server.GetAllSessions().front()->Id()));
    CHECK(!server.KickSession(999999));
    CHECK(WAIT_FOR(connected == 2, 3000));
    CHECK(WAIT_FOR(server.GetSessionCount() == 1 && server_connects == 2, 2000));
    {
        std::lock_guard<std::mutex> lock(events_mutex);
        CHECK(disconnect_events.size() == 1);
        CHECK(disconnect_events[0].first != netfw::asio::error::operation_aborted);
        CHECK(disconnect_events[0].second);
    }

    {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received.clear();
    }
    CHECK(client.Send("two") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return received == "two";
          })(), 2000));

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    {
        std::lock_guard<std::mutex> lock(events_mutex);
        CHECK(disconnect_events.size() == 2);
        CHECK(disconnect_events[1].first == netfw::asio::error::operation_aborted);
        CHECK(!disconnect_events[1].second);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(120));
    CHECK(connected == 2); // 主动 Stop 后不能继续重连
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestInitialFailureThenReconnect()
{
    netfw::IoContextPool pool(4);
    CHECK(pool.Start());
    const auto port = GetUnusedTcpPort();

    std::atomic<int> connected{0};
    std::atomic<int> failed{0};
    std::atomic<int> failed_will{0};
    std::atomic<bool> first_failed_will_reconnect{false};
    netfw::TcpClient client(pool);
    client.SetReconnect(4, 30, [](int retry_number, int /*max_retries*/,
                                  std::uint32_t default_delay_ms)
                                  -> netfw::BackoffDecision {
        return {true, retry_number == 1 ? 120U : default_delay_ms};
    });
    client.SetOnConnected([&] { ++connected; });
    client.SetOnConnectFailed([&](const netfw::ErrorCode&, bool will_reconnect) {
        if (failed.fetch_add(1) == 0)
        {
            first_failed_will_reconnect.store(will_reconnect);
        }
        if (will_reconnect)
        {
            ++failed_will;
        }
    });
    client.SetOnData([](const std::uint8_t*, std::size_t len) -> std::int32_t {
        return static_cast<std::int32_t>(len);
    });

    // 首次尝试失败后 Start 返回 Failed，但 will_reconnect=true 表示定时重试仍在运行。
    CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Failed);
    CHECK(first_failed_will_reconnect.load());
    CHECK(client.GetState() == netfw::LifecycleState::Running);

    netfw::TcpServer server(pool);
    std::atomic<int> received{0};
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        received.fetch_add(static_cast<int>(len));
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);
    CHECK(WAIT_FOR(connected == 1, 3000));
    CHECK(client.IsConnected());
    CHECK(failed_will >= 1);
    CHECK(client.Send("after-retry") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(received == 11, 2000));

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestBackoffDecisionCanStopEarly()
{
    netfw::IoContextPool pool(3);
    CHECK(pool.Start());
    const auto port = GetUnusedTcpPort();

    struct Invocation
    {
        int retry_number;
        int max_retries;
        std::uint32_t default_delay_ms;
    };
    std::mutex mutex;
    std::vector<Invocation> invocations;
    std::vector<bool> will_flags;

    netfw::TcpClient client(pool);
    client.SetReconnect(
        5, 20,
        [&](int retry_number, int max_retries,
            std::uint32_t default_delay_ms) -> netfw::BackoffDecision {
            {
                std::lock_guard<std::mutex> lock(mutex);
                invocations.push_back(
                    Invocation{retry_number, max_retries, default_delay_ms});
            }
            if (retry_number >= 2)
            {
                return {false, 999};
            }
            return {true, 40};
        });
    client.SetOnConnectFailed([&](const netfw::ErrorCode&, bool will_reconnect) {
        std::lock_guard<std::mutex> lock(mutex);
        will_flags.push_back(will_reconnect);
    });

    CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Failed);
    CHECK(WAIT_FOR(client.GetState() == netfw::LifecycleState::Stopped, 10000));
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(mutex);
              return will_flags.size() == 2;
          })(), 10000));
    {
        std::lock_guard<std::mutex> lock(mutex);
        CHECK(invocations.size() == 2);
        CHECK(invocations[0].retry_number == 1);
        CHECK(invocations[0].max_retries == 5);
        CHECK(invocations[0].default_delay_ms == 20);
        CHECK(invocations[1].retry_number == 2);
        CHECK(invocations[1].max_retries == 5);
        CHECK(invocations[1].default_delay_ms == 20);
        CHECK(will_flags.size() == 2);
        CHECK(will_flags[0]);
        CHECK(!will_flags[1]);
    }
    // should_reconnect=false 后不能再安排下一次重试。
    std::this_thread::sleep_for(std::chrono::milliseconds(120));
    {
        std::lock_guard<std::mutex> lock(mutex);
        CHECK(invocations.size() == 2);
        CHECK(will_flags.size() == 2);
    }

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestRetryExhaustionAndStopDuringBackoff()
{
    netfw::IoContextPool pool(3);
    CHECK(pool.Start());
    const auto unused_port = GetUnusedTcpPort();
    {
        std::mutex mutex;
        std::vector<bool> will_flags;
        netfw::TcpClient client(pool);
        client.SetReconnect(2, 15);
        client.SetOnConnectFailed([&](const netfw::ErrorCode&, bool will) {
            std::lock_guard<std::mutex> lock(mutex);
            will_flags.push_back(will);
        });
        CHECK(client.Start("127.0.0.1", unused_port, true) ==
              netfw::LifecycleResult::Failed);
        // Windows 对未监听的 loopback 端口可能进行 SYN 重试，每次尝试
        // 可能接近 2 秒；给重试耗尽留足时间。
        CHECK(WAIT_FOR(client.GetState() == netfw::LifecycleState::Stopped, 10000));
        // 首次 + 2 次重试均结束：will_reconnect 依次 true,true,false。
        CHECK(WAIT_FOR(([&] {
                  std::lock_guard<std::mutex> lock(mutex);
                  return will_flags.size() == 3;
              })(), 10000));
        {
            std::lock_guard<std::mutex> lock(mutex);
            CHECK(will_flags.size() == 3);
            CHECK(will_flags[0]);
            CHECK(will_flags[1]);
            CHECK(!will_flags[2]);
        }
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    }
    {
        std::atomic<int> failures{0};
        netfw::TcpClient client(pool);
        client.SetReconnect(100, 100);
        client.SetOnConnectFailed([&](const netfw::ErrorCode&, bool) { ++failures; });
        CHECK(client.Start("127.0.0.1", unused_port, true) ==
              netfw::LifecycleResult::Failed);
        CHECK(WAIT_FOR(failures >= 1, 2000));
        CHECK(client.GetState() == netfw::LifecycleState::Running);
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        const int failures_at_stop = failures.load();
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        CHECK(failures.load() == failures_at_stop);
        CHECK(client.GetState() == netfw::LifecycleState::Stopped);
    }
    pool.Stop();
    pool.Join();
}

void TestBackpressure()
{
    netfw::IoContextPool pool(3);
    CHECK(pool.Start());

    netfw::IoContextType raw_io;
    auto raw_work = netfw::MakeWorkGuard(raw_io);
    netfw::asio::ip::tcp::acceptor acceptor(
        raw_io, netfw::asio::ip::tcp::endpoint(netfw::asio::ip::tcp::v4(), 0));
    netfw::ErrorCode option_ec;
    acceptor.set_option(netfw::asio::socket_base::receive_buffer_size(4096), option_ec);
    const auto port = acceptor.local_endpoint().port();
    std::thread raw_thread([&] { raw_io.run(); });

    auto peer = std::make_shared<netfw::asio::ip::tcp::socket>(raw_io);
    std::promise<void> accepted_promise;
    auto accepted_future = accepted_promise.get_future();
    acceptor.async_accept(*peer, [&](const netfw::ErrorCode& ec) {
        if (!ec)
        {
            netfw::ErrorCode ignored;
            peer->set_option(netfw::asio::socket_base::receive_buffer_size(4096), ignored);
            accepted_promise.set_value();
        }
        else
        {
            try
            {
                accepted_promise.set_exception(
                    std::make_exception_ptr(std::runtime_error(ec.message())));
            }
            catch (...)
            {
            }
        }
    });

    std::atomic<int> connected{0};
    std::atomic<int> disconnected{0};
    netfw::TcpClient client(pool);
    client.SetSocketSendBufSize(4096);
    client.SetMaxSendBytes(4 * 1024 * 1024);
    client.SetOnConnected([&] { ++connected; });
    client.SetOnDisconnected([&](const netfw::ErrorCode&, bool) { ++disconnected; });
    CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);
    CHECK(accepted_future.wait_for(std::chrono::seconds(2)) ==
          std::future_status::ready);
    accepted_future.get();
    CHECK(connected == 1);

    const std::string big(4 * 1024 * 1024, 'Z');
    CHECK(client.Send(big) == static_cast<int>(netfw::SendResult::Ok));
    // 对端完全不读且接收缓冲很小，队首尚未完成；此时超过字节上限必须
    // 返回 QueueFull，且连接保持可用。
    CHECK(client.Send("x") == static_cast<int>(netfw::SendResult::QueueFull));
    CHECK(client.Send(big + "x") == static_cast<int>(netfw::SendResult::QueueFull));
    CHECK(client.GetPendingSendBytes() > 0);
    CHECK(client.IsConnected());
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    CHECK(disconnected == 0);

    testfw::PostIo(raw_io, [peer] {
        netfw::ErrorCode ignored;
        peer->close(ignored);
    });
    CHECK(WAIT_FOR(disconnected == 1, 3000));
    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);

    raw_work.reset();
    raw_io.stop();
    raw_thread.join();
    pool.Stop();
    pool.Join();
}

void TestConcurrentSends()
{
    netfw::IoContextPool pool(6);
    CHECK(pool.Start());

    netfw::TcpServer server(pool);
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);
    const auto port = server.GetPort();

    constexpr int kThreads = 6;
    constexpr int kMessagesPerThread = 60;
    std::vector<std::string> messages;
    messages.reserve(kThreads * kMessagesPerThread);
    for (int thread = 0; thread < kThreads; ++thread)
    {
        for (int sequence = 0; sequence < kMessagesPerThread; ++sequence)
        {
            std::string message = "T" + std::to_string(thread) + ":" +
                                  std::to_string(sequence) + ":";
            message += std::string(500 + static_cast<std::size_t>(sequence), 'a' +
                                                                                     thread);
            message += "\n";
            messages.push_back(std::move(message));
        }
    }
    std::size_t total_bytes = 0;
    for (const auto& message : messages)
    {
        total_bytes += message.size();
    }

    std::mutex recv_mutex;
    std::string received;
    received.reserve(total_bytes);
    netfw::TcpClient client(pool);
    client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(recv_mutex);
        received.append(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);

    std::atomic<int> send_failures{0};
    std::vector<std::thread> senders;
    for (int thread = 0; thread < kThreads; ++thread)
    {
        senders.emplace_back([&, thread] {
            for (int sequence = 0; sequence < kMessagesPerThread; ++sequence)
            {
                const auto& message =
                    messages[static_cast<std::size_t>(thread * kMessagesPerThread + sequence)];
                if (client.Send(message) != static_cast<int>(netfw::SendResult::Ok))
                {
                    ++send_failures;
                }
            }
        });
    }
    for (auto& thread : senders)
    {
        thread.join();
    }
    CHECK(send_failures == 0);
    CHECK(WAIT_FOR(([&] {
              std::lock_guard<std::mutex> lock(recv_mutex);
              return received.size() >= total_bytes;
          })(), 10000));
    {
        std::lock_guard<std::mutex> lock(recv_mutex);
        CHECK(received.size() == total_bytes);
        // 每线程的消息必须按发送顺序完整出现，且不丢失/不重复/不交错。
        for (int thread = 0; thread < kThreads; ++thread)
        {
            std::size_t previous = 0;
            for (int sequence = 0; sequence < kMessagesPerThread; ++sequence)
            {
                const auto& message =
                    messages[static_cast<std::size_t>(thread * kMessagesPerThread + sequence)];
                const std::size_t position = received.find(message);
                CHECK(position != std::string::npos);
                CHECK(position >= previous);
                CHECK(received.find(message, position + 1) == std::string::npos);
                previous = position;
            }
        }
    }

    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    pool.Stop();
    pool.Join();
}

void TestConcurrentLifecycleTransitions()
{
    netfw::IoContextPool pool(5);
    CHECK(pool.Start());
    std::atomic<int> echoed_bytes{0};
    netfw::TcpServer server(pool);
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        if (session->Send(data, len) == static_cast<int>(netfw::SendResult::Ok))
        {
            echoed_bytes.fetch_add(static_cast<int>(len));
        }
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);
    const auto port = server.GetPort();

    netfw::TcpClient client(pool);
    client.SetOnConnected([] {});
    client.SetOnConnectFailed([](const netfw::ErrorCode&, bool) {});
    client.SetOnDisconnected([](const netfw::ErrorCode&, bool) {});
    client.SetOnData([](const std::uint8_t*, std::size_t len) -> std::int32_t {
        return static_cast<std::int32_t>(len);
    });

    std::vector<std::thread> threads;
    for (int worker = 0; worker < 4; ++worker)
    {
        threads.emplace_back([&, worker] {
            for (int i = 0; i < 30; ++i)
            {
                if (worker == 2)
                {
                    // 与启停并发调用发送接口：结果只能来自合法 SendResult。
                    const int result = client.Send("probe");
                    CHECK(result == static_cast<int>(netfw::SendResult::Ok) ||
                          result == static_cast<int>(netfw::SendResult::NotConnected) ||
                          result == static_cast<int>(netfw::SendResult::InvalidArg));
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    continue;
                }
                if (worker == 0)
                {
                    client.Start("127.0.0.1", port, false);
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                    client.Stop(false);
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                else if (worker == 1)
                {
                    client.Start("127.0.0.1", port, false);
                    client.Stop(false);
                }
                else
                {
                    client.Stop(false);
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    client.Start("127.0.0.1", port, false);
                }
            }
        });
    }
    for (auto& thread : threads)
    {
        thread.join();
    }

    // 并发调用全部结束后仍必须可以明确停止，并能再次正常建连。
    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(WAIT_FOR(client.GetState() == netfw::LifecycleState::Stopped, 2000));
    CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);
    CHECK(client.IsConnected());
    CHECK(client.Send("recovered") == static_cast<int>(netfw::SendResult::Ok));
    CHECK(WAIT_FOR(server.GetSessionCount() >= 1, 2000));
    CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));
    pool.Stop();
    pool.Join();
}

} // namespace

int main()
{
    return testfw::RunMain("reconnect_and_concurrency", [] {
        TestReconnectAfterEstablishedDisconnect();
        TestInitialFailureThenReconnect();
        TestBackoffDecisionCanStopEarly();
        TestRetryExhaustionAndStopDuringBackoff();
        TestBackpressure();
        TestConcurrentSends();
        TestConcurrentLifecycleTransitions();
    });
}
