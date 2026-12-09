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

    netfw::set_logger([](netfw::LogLevel level, const std::string& msg,
                         const char* filename, const char* func,
                         uint32_t line) {
        std::cout << "[" << netfw::log_level_name(level) << "] "
                  << filename << ':' << line << " (" << func << "): "
                  << msg << std::endl;
    });

    netfw::io_context_pool pool(2);
    pool.start();

    auto client = netfw::Client::create(pool);
    client->set_endpoint(host, port);

    client->set_on_connected([] { std::cout << "== connected ==" << std::endl; });
    client->set_on_connect_failed([](const netfw::error_code& ec, bool will) {
        std::cout << "== connect failed: " << ec.message()
                  << (will ? " (will retry)" : " (giving up)") << " =="
                  << std::endl;
    });
    client->set_on_disconnected([](const netfw::error_code& ec, bool will) {
        std::cout << "== disconnected: " << ec.message()
                  << (will ? " (reconnecting)" : "") << " ==" << std::endl;
    });

    // 按行的包模式。
    client->set_matcher([](netfw::streambuf_const_iter begin,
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
    client->set_on_data([](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::cout << "recv: "
                  << std::string(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });

    client->set_reconnect(0, 2000); // 每 2 秒无限重试
    client->set_heartbeat(30000, "ping");
    client->start();

    std::string line;
    while (std::getline(std::cin, line)) {
        client->send(line + "\n");
        if (line == "quit")
            break;
    }

    client->stop();
    pool.stop();
    return 0;
}