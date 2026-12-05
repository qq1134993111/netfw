// examples/tcp_echo_server.cpp - plain TCP echo server (line based)
//
// Usage: tcp_echo_server [port]     (default 9000)
#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"
#include "netfw/server.hpp"

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <thread>

int main(int argc, char** argv) {
    const std::uint16_t port =
        argc > 1 ? static_cast<std::uint16_t>(std::atoi(argv[1])) : 9000;

    // Route framework logs to the console.
    netfw::set_logger([](netfw::LogLevel level, const std::string& msg) {
        std::cout << "[" << netfw::log_level_name(level) << "] " << msg
                  << std::endl;
    });

    netfw::io_context_pool pool(2);
    pool.start();

    netfw::Server server(pool);

    // Line based packet mode: data is delivered per complete line.
    auto line_matcher =
        [](netfw::streambuf_const_iter begin,
           netfw::streambuf_const_iter end) {
            auto it = begin;
            while (it != end) {
                if (*it++ == '\n')
                    return std::make_pair(it, true);
            }
            return std::make_pair(end, false);
        };

    server.set_on_accept([&](const netfw::session_ptr& session) {
        std::cout << "accepted session " << session->id() << " from "
                  << session->remote_ip() << ":" << session->remote_port()
                  << std::endl;
        session->set_matcher(line_matcher);
        session->set_on_data(
            [&](const netfw::session_ptr& s, const std::uint8_t* data,
                std::size_t len) -> std::int32_t {
                std::string line(reinterpret_cast<const char*>(data), len);
                std::cout << "session " << s->id() << " recv: " << line;
                s->send(data, len); // echo the whole line back
                return static_cast<std::int32_t>(len);
            });
    });
    server.set_on_connect(
        [&](const netfw::session_ptr&) { /* business ready */ });
    server.set_on_close([](const netfw::error_code& ec,
                           const netfw::session_ptr& s) {
        std::cout << "session " << s->id() << " closed: "
                  << (ec ? ec.message() : std::string("ok")) << std::endl;
    });

    if (!server.listen("0.0.0.0", port)) {
        std::cerr << "listen failed on port " << port << std::endl;
        return 1;
    }
    std::cout << "echo server listening on port " << port << std::endl;

    std::signal(SIGINT, [](int) { std::exit(0); });
    for (;;)
        std::this_thread::sleep_for(std::chrono::seconds(3600));
}