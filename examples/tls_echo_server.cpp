// examples/tls_echo_server.cpp - TLS echo server
//
// Usage: tls_echo_server <cert.pem> <key.pem> [port]   (default 9443)
// Only built when the project detected a TLS library (NETFW_HAS_TLS).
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

    netfw::set_logger([](netfw::LogLevel level, const std::string& msg) {
        std::cout << "[" << netfw::log_level_name(level) << "] " << msg
                  << std::endl;
    });

    netfw::io_context_pool pool(2);
    pool.start();

    netfw::Server server(pool);

    netfw::tls_config tls;
    tls.enabled = true;
    tls.cert_file = cert;
    tls.key_file = key;
    tls.verify_peer = false; // set true + ca_file to require client certs
    server.set_tls_config(tls);

    server.set_on_accept([&](const netfw::session_ptr& session) {
        std::cout << "accepted session " << session->id() << " (TLS pending)"
                  << std::endl;
    });
    server.set_on_tls_handshake([](const netfw::error_code& ec,
                                   const netfw::session_ptr& s) {
        std::cout << "session " << s->id() << " TLS handshake "
                  << (ec ? "FAILED: " + ec.message() : "OK") << std::endl;
    });
    server.set_on_connect([&](const netfw::session_ptr& s) {
        std::cout << "session " << s->id() << " ready" << std::endl;
        s->set_on_data(
            [](const netfw::session_ptr& sess, const std::uint8_t* data,
               std::size_t len) -> std::int32_t {
                sess->send(data, len); // echo
                return static_cast<std::int32_t>(len);
            });
    });
    server.set_on_close([](const netfw::error_code& ec,
                           const netfw::session_ptr& s) {
        std::cout << "session " << s->id() << " closed: "
                  << (ec ? ec.message() : std::string("ok")) << std::endl;
    });

    if (!server.listen("0.0.0.0", port)) {
        std::cerr << "listen failed on port " << port << std::endl;
        return 1;
    }
    std::cout << "TLS echo server listening on port " << port << std::endl;

    for (;;)
        std::this_thread::sleep_for(std::chrono::seconds(3600));
#endif
}