// examples/tcp_echo_client.cpp - plain TCP echo client
//
// Usage: tcp_echo_client [host] [port]   (default 127.0.0.1 9000)
// Types a line + Enter sends it; received lines are printed.
#include "netfw/client.hpp"
#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"

#include <iostream>
#include <string>
#include <thread>
#include <chrono>

int main(int argc, char** argv) {
    const std::string host = argc > 1 ? argv[1] : "127.0.0.1";
    const std::uint16_t port =
        argc > 2 ? static_cast<std::uint16_t>(std::atoi(argv[2])) : 9000;

    netfw::set_logger([](netfw::LogLevel level, const std::string& msg) {
        std::cout << "[" << netfw::log_level_name(level) << "] " << msg
                  << std::endl;
    });

    netfw::io_context_pool pool(2);
    pool.start();

    netfw::Client client(pool, host, port);

    client.set_on_connected([] { std::cout << "== connected ==" << std::endl; });
    client.set_on_connect_failed([](const netfw::error_code& ec, bool will) {
        std::cout << "== connect failed: " << ec.message()
                  << (will ? " (will retry)" : " (giving up)") << " =="
                  << std::endl;
    });
    client.set_on_disconnected([](const netfw::error_code& ec, bool will) {
        std::cout << "== disconnected: " << ec.message()
                  << (will ? " (reconnecting)" : "") << " ==" << std::endl;
    });

    // Line based packet mode.
    client.set_matcher([](netfw::streambuf_const_iter begin,
                          netfw::streambuf_const_iter end) {
        auto it = begin;
        while (it != end) {
            if (*it++ == '\n')
                return std::make_pair(it, true);
        }
        return std::make_pair(end, false);
    });
    client.set_on_data([](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::cout << "recv: "
                  << std::string(reinterpret_cast<const char*>(data), len);
        return static_cast<std::int32_t>(len);
    });

    client.set_reconnect(0, 2000); // unlimited retries every 2s
    client.set_heartbeat(30000, "ping");
    client.start();

    std::string line;
    while (std::getline(std::cin, line)) {
        client.send(line + "\n");
        if (line == "quit")
            break;
    }

    client.stop();
    pool.stop();
    return 0;
}