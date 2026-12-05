#include "netfw/netfw.hpp"
#include "test_support.hpp"

#include <atomic>
#include <cstdint>
#include <string>

#if NET_HAS_TLS
#  error "test_tls_disabled.cpp must be built with NET_HAS_TLS=0"
#endif

int main()
{
    return testfw::RunMain("tls_disabled", [] {
        netfw::IoContextPool pool(3);
        CHECK(pool.Start());

        // NET_HAS_TLS=0 时不声明 TcpsServer/TcpsClient/TcpsSession；
        // 这里只验证 Plain TCP 仍可正常收发。
        std::atomic<int> received{0};
        netfw::TcpServer server(pool);
        server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                             const std::uint8_t* data, std::size_t len) -> std::int32_t {
            session->Send(data, len);
            return static_cast<std::int32_t>(len);
        });
        CHECK(server.Start("127.0.0.1", 0, true) == netfw::LifecycleResult::Ok);

        netfw::TcpClient client(pool);
        client.SetOnData([&](const std::uint8_t*, std::size_t len) -> std::int32_t {
            received.fetch_add(static_cast<int>(len));
            return static_cast<std::int32_t>(len);
        });
        CHECK(client.Start("127.0.0.1", server.GetPort(), true) ==
              netfw::LifecycleResult::Ok);
        CHECK(client.Send("plain-still-works") ==
              static_cast<int>(netfw::SendResult::Ok));
        CHECK(WAIT_FOR(received == 17, 2000));

        CHECK(client.Stop(true) == netfw::LifecycleResult::Ok);
        CHECK(server.Stop(true) == netfw::LifecycleResult::Ok);
        pool.Stop();
        pool.Join();
    });
}
