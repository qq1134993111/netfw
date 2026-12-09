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

    netfw::TlsConfig tls;
    tls.enabled = true;
    tls.ca_file = ca;
    tls.verify_peer = true;
    tls.server_name = "localhost";
    client->SetTlsConfig(tls);

    client->SetOnConnected([] { std::cout << "== TLS connected ==" << std::endl; });
    client->SetOnConnectFailed([](const netfw::error_code& ec, bool will) {
        std::cout << "== connect failed: " << ec.message()
                  << (will ? " (will retry)" : " (giving up)") << " =="
                  << std::endl;
    });
    client->SetOnDisconnected([](const netfw::error_code& ec, bool will) {
        std::cout << "== disconnected: " << ec.message()
                  << (will ? " (reconnecting)" : "") << " ==" << std::endl;
    });
    client->SetOnData([](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::cout << "recv: "
                  << std::string(reinterpret_cast<const char*>(data), len)
                  << std::endl;
        return static_cast<std::int32_t>(len);
    });

    client->SetReconnect(0, 2000);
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
#endif
}