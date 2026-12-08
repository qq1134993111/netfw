// examples/tls_echo_client.cpp - TLS 回显客户端
//
// 用法：tls_echo_client <ca.pem> [主机] [端口]   （默认 127.0.0.1 9443）
// 仅在项目检测到 TLS 库（NETFW_HAS_TLS）时构建。
#include "netfw/client.hpp"
#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>

int main(int argc, char** argv) {
#ifndef NETFW_HAS_TLS
    std::cerr << "this build has no TLS support" << std::endl;
    return 1;
#else
    if (argc < 2) {
        std::cerr << "usage: tls_echo_client <ca.pem> [host] [port]"
                  << std::endl;
        return 1;
    }
    const std::string ca = argv[1];
    const std::string host = argc > 2 ? argv[2] : "127.0.0.1";
    const std::uint16_t port =
        argc > 3 ? static_cast<std::uint16_t>(std::atoi(argv[3])) : 9443;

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

    netfw::tls_config tls;
    tls.enabled = true;
    tls.ca_file = ca;
    tls.verify_peer = true;
    tls.server_name = "localhost";
    client->set_tls_config(tls);

    client->set_on_connected([] { std::cout << "== TLS connected ==" << std::endl; });
    client->set_on_connect_failed([](const netfw::error_code& ec, bool will) {
        std::cout << "== connect failed: " << ec.message()
                  << (will ? " (will retry)" : " (giving up)") << " =="
                  << std::endl;
    });
    client->set_on_disconnected([](const netfw::error_code& ec, bool will) {
        std::cout << "== disconnected: " << ec.message()
                  << (will ? " (reconnecting)" : "") << " ==" << std::endl;
    });
    client->set_on_data([](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::cout << "recv: "
                  << std::string(reinterpret_cast<const char*>(data), len)
                  << std::endl;
        return static_cast<std::int32_t>(len);
    });

    client->set_reconnect(0, 2000);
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
#endif
}