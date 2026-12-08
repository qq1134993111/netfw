// examples/tls_echo_server.cpp - TLS 回显服务端
//
// 用法：tls_echo_server <cert.pem> <key.pem> [端口] [ca_file]  （默认 9443）
//   提供 ca_file 时启用客户端证书校验（mTLS）。
// 仅在项目检测到 TLS 库（NETFW_HAS_TLS）时构建。
#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"
#include "netfw/server.hpp"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <thread>

int main(int argc, char** argv) {
#ifndef NETFW_HAS_TLS
    std::cerr << "this build has no TLS support" << std::endl;
    return 1;
#else
    if (argc < 3) {
        std::cerr << "usage: tls_echo_server <cert.pem> <key.pem> [port]"
                  << std::endl;
        return 1;
    }
    const std::string cert = argv[1];
    const std::string key = argv[2];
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

    auto server = netfw::Server::create(pool);

    netfw::tls_config tls;
    tls.enabled = true;
    tls.cert_file = cert;
    tls.key_file = key;
    // 修复 CRYPTO-001：默认开启对端证书校验（与 tls_config 的默认值
    // verify_peer=true 一致），避免示例被当作"匿名 TLS"模板复制进产品。
    // 需要双向 TLS（要求客户端证书）时，追加第三个参数 ca_file：
    //   tls_echo_server <cert.pem> <key.pem> [port] [ca_file]
    // 提供 ca_file 后服务端会校验客户端证书链。
    tls.verify_peer = true;
    if (argc > 4) {
        tls.ca_file = argv[4];
        std::cout << "client certificate verification enabled (ca: "
                  << tls.ca_file << ")" << std::endl;
    } else {
        std::cout << "note: no ca_file given; server does not verify client "
                     "certificates (pass a 4th arg for mTLS)" << std::endl;
    }
    server->set_tls_config(tls);

    server->set_on_accept([&](const netfw::session_ptr& session) {
        std::cout << "accepted session " << session->id() << " (TLS pending)"
                  << std::endl;
    });
    server->set_on_tls_handshake([](const netfw::error_code& ec,
                                   const netfw::session_ptr& s) {
        std::cout << "session " << s->id() << " TLS handshake "
                  << (ec ? "FAILED: " + ec.message() : "OK") << std::endl;
    });
    server->set_on_connect([&](const netfw::session_ptr& s) {
        std::cout << "session " << s->id() << " ready" << std::endl;
        s->set_on_data(
            [](const netfw::session_ptr& sess, const std::uint8_t* data,
               std::size_t len) -> std::int32_t {
                sess->send(data, len); // 回显
                return static_cast<std::int32_t>(len);
            });
    });
    server->set_on_close([](const netfw::error_code& ec,
                           const netfw::session_ptr& s) {
        std::cout << "session " << s->id() << " closed: "
                  << (ec ? ec.message() : std::string("ok")) << std::endl;
    });

    if (!server->listen("0.0.0.0", port)) {
        std::cerr << "listen failed on port " << port << std::endl;
        return 1;
    }
    std::cout << "TLS echo server listening on port " << port << std::endl;

    for (;;)
        std::this_thread::sleep_for(std::chrono::seconds(3600));
#endif
}