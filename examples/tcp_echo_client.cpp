// examples/tcp_echo_client.cpp - 纯 TCP 回显客户端
//
// 用法：tcp_echo_client [主机] [端口]   （默认 127.0.0.1 9000）
// 输入一行并按回车即发送；收到的行会打印出来。
#include "netfw/client.hpp"
#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"

#include <cstddef>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <chrono>

int main(int argc, char** argv) {
    const std::string host = argc > 1 ? argv[1] : "127.0.0.1";
    const std::uint16_t port =
        argc > 2 ? static_cast<std::uint16_t>(std::atoi(argv[2])) : 9000;

    netfw::SetLogger([](netfw::LogLevel level, const std::string& msg,
                         const char* filename, const char* func,
                         uint32_t line) {
        std::cout << "[" << netfw::LogLevelName(level) << "] "
                  << filename << ':' << line << " (" << func << "): "
                  << msg << std::endl;
    });

    netfw::IoContextPool pool(2);
    pool.Start();

    auto client = netfw::Client::Create(pool);
    client->SetEndpoint(host, port);

    client->SetOnConnected([] { std::cout << "== connected ==" << std::endl; });
    client->SetOnConnectFailed([](const netfw::error_code& ec, bool will) {
        std::cout << "== connect failed: " << ec.message()
                  << (will ? " (will retry)" : " (giving up)") << " =="
                  << std::endl;
    });
    client->SetOnDisconnected([](const netfw::error_code& ec, bool will) {
        std::cout << "== disconnected: " << ec.message()
                  << (will ? " (reconnecting)" : "") << " ==" << std::endl;
    });

    // 按行的包模式。
    client->SetMatcher([](netfw::streambuf_const_iter begin,
                          netfw::streambuf_const_iter end) {
        const auto avail = static_cast<std::size_t>(end - begin);
        if (avail == 0)
            return std::make_pair(begin, false);

        // asio::streambuf 的 get 区是单段连续 buffer，begin 可以直接
        // 当 const char* 用；换成多段 buffer 时需要改回复制。
        const char* data = std::addressof(*begin);
        for (std::size_t i = 0; i < avail; ++i) {
            if (data[i] == '\n')
                return std::make_pair(
                    begin + static_cast<std::ptrdiff_t>(i + 1), true);
        }
        return std::make_pair(begin, false);
    });
    client->SetOnData([](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::cout << "recv: "
                  << std::string(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });

    client->SetReconnect(0, 2000); // 每 2 秒无限重试
    client->SetHeartbeat(30000, "ping");
    client->Start();

    std::string line;
    while (std::getline(std::cin, line)) {
        client->Send(line + "\n");
        if (line == "quit")
            break;
    }

    client->Stop();
    pool.Stop();
    return 0;
}