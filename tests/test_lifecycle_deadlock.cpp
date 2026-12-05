#include "netfw/netfw.hpp"
#include "test_support.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>

namespace
{

void TestLifecycleAndCallbackStop()
{
    netfw::IoContextPool pool(5);
    CHECK(pool.Start());

    std::atomic<int> accepts{0};
    std::atomic<int> connects{0};
    std::atomic<int> closes{0};
    std::atomic<netfw::LifecycleResult> server_stop_result{
        netfw::LifecycleResult::Ok};

    netfw::TcpServer server(pool);
    server.SetOnAccept([&](const netfw::TcpServer::SessionPtr&) { ++accepts; });
    server.SetOnConnect([&](const netfw::TcpServer::SessionPtr&) { ++connects; });
    server.SetOnClose([&](const netfw::TcpServer::SessionPtr&,
                          const netfw::ErrorCode&) { ++closes; });
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* data, std::size_t len) -> std::int32_t {
        const std::string message(reinterpret_cast<const char*>(data), len);
        if (message == "stop-server")
        {
            // 在属于该 Server 的工作线程内同步 Stop：必须降级而不能自锁。
            server_stop_result.store(server.Stop(true));
            return static_cast<std::int32_t>(len);
        }
        session->Send(data, len);
        return static_cast<std::int32_t>(len);
    });
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);
    const auto port = server.GetPort();
    CHECK(port != 0);

    // 普通同步 Start/Stop。
    {
        netfw::TcpClient client(pool);
        std::atomic<int> got{0};
        client.SetOnData([&](const std::uint8_t*, std::size_t len) -> std::int32_t {
            got.fetch_add(static_cast<int>(len));
            return static_cast<std::int32_t>(len);
        });
        CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);
        CHECK(client.Send("sync") == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(got == 4, 2000));
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(client.GetState() == netfw::LifecycleState::Stopped);
    }
    CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));

    // 在 OnConnected 回调里调用 client.Stop(true)：返回 InProgress，
    // 实际收尾由异步 OnDisconnected(operation_aborted, false) 完成。
    std::mutex callback_mutex;
    std::string callback_events;
    auto append_event = [&](const std::string& event) {
        std::lock_guard<std::mutex> lock(callback_mutex);
        callback_events += event + ";";
    };
    const int accepts_before = accepts.load();
    {
        netfw::TcpClient client(pool);
        std::atomic<int> connected{0};
        std::atomic<int> disconnected{0};
        std::atomic<bool> will_reconnect{true};
        std::atomic<int> error_value{0};
        std::atomic<netfw::LifecycleResult> stop_result{netfw::LifecycleResult::Ok};
        client.SetOnConnected([&] {
            ++connected;
            append_event("connected");
            stop_result.store(client.Stop(true));
        });
        client.SetOnDisconnected([&](const netfw::ErrorCode& ec, bool will) {
            ++disconnected;
            will_reconnect.store(will);
            error_value.store(ec.value());
            append_event("disconnected");
        });
        client.SetOnData([](const std::uint8_t*, std::size_t len) -> std::int32_t {
            return static_cast<std::int32_t>(len);
        });
        CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);
        CHECK(WAIT_FOR(disconnected == 1, 2000));
        CHECK(stop_result.load() == netfw::LifecycleResult::InProgress);
        CHECK(error_value.load() == netfw::asio::error::operation_aborted);
        CHECK(!will_reconnect.load());
        CHECK(WAIT_FOR(client.GetState() == netfw::LifecycleState::Stopped, 2000));
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(connected == 1);
        CHECK(disconnected == 1);
        {
            std::lock_guard<std::mutex> lock(callback_mutex);
            CHECK(callback_events == "connected;disconnected;");
        }
    }
    CHECK(WAIT_FOR(accepts >= accepts_before + 1 &&
                       server.GetSessionCount() == 0,
                   2000));

    // 在 OnDisconnected 回调里再次同步 Start(true)：回调线程内必须异步降级。
    {
        netfw::TcpClient client(pool);
        std::atomic<int> connected{0};
        std::atomic<int> disconnected{0};
        std::atomic<netfw::LifecycleResult> restart_result{netfw::LifecycleResult::Failed};
        client.SetOnConnected([&] { ++connected; });
        client.SetOnData([](const std::uint8_t*, std::size_t len) -> std::int32_t {
            return static_cast<std::int32_t>(len);
        });
        client.SetOnDisconnected([&](const netfw::ErrorCode&, bool will) {
            CHECK(!will);
            if (disconnected.fetch_add(1) == 0)
            {
                restart_result.store(client.Start("127.0.0.1", port, true));
            }
        });
        const int connects_before = connects.load();
        CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);
        CHECK(WAIT_FOR(connected == 1 && server.GetSessionCount() == 1 &&
                           connects == connects_before + 1,
                       2000));
        const auto sessions = server.GetAllSessions();
        CHECK(!sessions.empty());
        CHECK(server.KickSession(sessions.front()->Id()));
        CHECK(WAIT_FOR(connected == 2, 3000));
        CHECK(restart_result.load() == netfw::LifecycleResult::InProgress);
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(disconnected == 2);
    }
    CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));

    // 在 Server 的 OnData 回调里调用 server.Stop(true)，以及停止后重新启动。
    {
        netfw::TcpClient client(pool);
        std::atomic<int> got{0};
        std::atomic<int> disconnected{0};
        std::string received;
        std::mutex recv_mutex;
        client.SetOnDisconnected([&](const netfw::ErrorCode&, bool will) {
            CHECK(!will);
            ++disconnected;
        });
        client.SetOnData([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
            {
                std::lock_guard<std::mutex> lock(recv_mutex);
                received.append(reinterpret_cast<const char*>(data), len);
            }
            got.fetch_add(static_cast<int>(len));
            return static_cast<std::int32_t>(len);
        });
        CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);
        CHECK(client.Send("alive") == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(got == 5, 2000));
        CHECK(client.Send("stop-server") == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(server.GetState() == netfw::LifecycleState::Stopped, 3000));
        CHECK(server_stop_result.load() == netfw::LifecycleResult::InProgress);
        CHECK(WAIT_FOR(disconnected == 1, 2000));
        CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        {
            std::lock_guard<std::mutex> lock(recv_mutex);
            CHECK(received == "alive");
        }
        CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));
    }
    CHECK(server.GetSessionCount() == 0);
    {
        const int close_count_before_restart = closes.load();
        CHECK(server.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);
        CHECK(server.IsRunning());
        netfw::TcpClient client(pool);
        std::atomic<int> got{0};
        client.SetOnData([&](const std::uint8_t*, std::size_t len) -> std::int32_t {
            got.fetch_add(static_cast<int>(len));
            return static_cast<std::int32_t>(len);
        });
        CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);
        CHECK(client.Send("restart") == static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(got == 7, 2000));
        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(WAIT_FOR(closes > close_count_before_restart, 2000));
    }
    CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));

    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));
    pool.Stop();
    pool.Join();
    CHECK(closes == connects);
}

void TestStopWaitsForTerminalCallback()
{
    netfw::IoContextPool pool(3);
    CHECK(pool.Start());

    netfw::TcpServer server(pool);
    CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);
    const auto port = server.GetPort();

    {
        netfw::TcpClient client(pool);
        std::atomic<bool> callback_entered{false};
        std::atomic<bool> release_callback{false};
        std::atomic<bool> stop_finished{false};
        std::atomic<int> disconnected{0};
        client.SetOnDisconnected([&](const netfw::ErrorCode&, bool will) {
            CHECK(!will);
            if (disconnected.fetch_add(1) == 0)
            {
                callback_entered.store(true);
                while (!release_callback.load(std::memory_order_acquire))
                {
                    std::this_thread::yield();
                }
            }
        });
        CHECK(client.Start("127.0.0.1", port, true) == netfw::LifecycleResult::Ok);
        CHECK(WAIT_FOR(server.GetSessionCount() == 1, 2000));
        const auto sessions = server.GetAllSessions();
        CHECK(!sessions.empty());
        CHECK(server.KickSession(sessions.front()->Id()));
        CHECK(WAIT_FOR(callback_entered.load(), 2000));

        std::thread stopper([&] {
            const auto result = client.Stop(true);
            CHECK(result == netfw::LifecycleResult::Ok);
            stop_finished.store(true);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        CHECK(!stop_finished.load());
        release_callback.store(true, std::memory_order_release);
        stopper.join();
        CHECK(stop_finished.load());
        CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));
    }

    CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
    CHECK(WAIT_FOR(server.GetSessionCount() == 0, 2000));
    pool.Stop();
    pool.Join();
}

} // namespace

int main()
{
    return testfw::RunMain("lifecycle_deadlock", [] {
        TestLifecycleAndCallbackStop();
        TestStopWaitsForTerminalCallback();
    });
}
