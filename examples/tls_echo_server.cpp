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

    netfw::SetLogger([](netfw::LogLevel level, const std::string& msg,
                         const char* filename, const char* func,
                         uint32_t line) {
        std::cout << "[" << netfw::LogLevelName(level) << "] "
                  << filename << ':' << line << " (" << func << "): "
                  << msg << std::endl;
    });

    netfw::IoContextPool pool(2);
    pool.Start();

    auto server = netfw::Server::Create(pool);

    netfw::TlsConfig tls;
    tls.enabled = true;
    tls.cert_file = cert;
    tls.key_file = key;
    // 默认开启对端证书校验（与 TlsConfig 默认值 verify_peer=true 一致），
    // 避免示例被当作"匿名 TLS"模板复制进产品。需要双向 TLS 时追加第三个
    // 参数 ca_file，服务端会用它校验客户端证书链：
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
    server->SetTlsConfig(tls);

    server->SetOnAccept([&](const netfw::session_ptr& session) {
        std::cout << "accepted session " << session->Id() << " (TLS pending)"
                  << std::endl;
    });
    server->SetOnTlsHandshake([](const netfw::error_code& ec,
                                   const netfw::session_ptr& s) {
        std::cout << "session " << s->Id() << " TLS handshake "
                  << (ec ? "FAILED: " + ec.message() : "OK") << std::endl;
    });
    server->SetOnConnect([&](const netfw::session_ptr& s) {
        std::cout << "session " << s->Id() << " ready" << std::endl;
        s->SetOnData(
            [](const netfw::session_ptr& sess, const std::uint8_t* data,
               std::size_t len) -> std::int32_t {
                sess->Send(data, len); // 回显
                return static_cast<std::int32_t>(len);
            });
    });
    server->SetOnClose([](const netfw::error_code& ec,
                           const netfw::session_ptr& s) {
        std::cout << "session " << s->Id() << " closed: "
                  << (ec ? ec.message() : std::string("ok")) << std::endl;
    });

    if (!server->Listen("0.0.0.0", port)) {
        std::cerr << "listen failed on port " << port << std::endl;
        return 1;
    }
    std::cout << "TLS echo server listening on port " << port << std::endl;

    for (;;)
        std::this_thread::sleep_for(std::chrono::seconds(3600));
#endif
}