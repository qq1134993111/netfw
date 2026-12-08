// examples/tcp_echo_server.cpp - 纯 TCP 回显服务端（按行）
//
// 用法：tcp_echo_server [端口]     （默认 9000）
#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"
#include "netfw/server.hpp"

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <thread>

int main(int argc, char** argv) {
    // 修复 ERR-001：用 strtol 严格解析端口，拒绝非法输入与超范围值，
    // 避免 atoi 的静默截断（"abc"->0、"65536"->0、"9000x"->9000）。
    std::uint16_t port = 9000;
    if (argc > 1) {
        char* end = nullptr;
        const long v = std::strtol(argv[1], &end, 10);
        if (end == argv[1] || *end != '\0' || v < 1 || v > 65535) {
            std::cerr << "invalid port: '" << argv[1]
                      << "' (expected 1-65535)" << std::endl;
            return 1;
        }
        port = static_cast<std::uint16_t>(v);
    }

    // 把框架日志输出到控制台。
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

    // 按行的包模式：数据按完整行交付。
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

    server->set_on_accept([&](const netfw::session_ptr& session) {
        std::cout << "accepted session " << session->id() << " from "
                  << session->remote_ip() << ":" << session->remote_port()
                  << std::endl;
        session->set_matcher(line_matcher);
        session->set_on_data(
            [&](const netfw::session_ptr& s, const std::uint8_t* data,
                std::size_t len) -> std::int32_t {
                std::string line(reinterpret_cast<const char*>(data), len);
                std::cout << "session " << s->id() << " recv: " << line;
                s->send(data, len); // 把整行回显回去
                return static_cast<std::int32_t>(len);
            });
    });
    server->set_on_connect(
        [&](const netfw::session_ptr&) { /* 业务就绪 */ });
    server->set_on_close([](const netfw::error_code& ec,
                           const netfw::session_ptr& s) {
        std::cout << "session " << s->id() << " closed: "
                  << (ec ? ec.message() : std::string("ok")) << std::endl;
    });

    if (!server->listen("0.0.0.0", port)) {
        std::cerr << "listen failed on port " << port << std::endl;
        return 1;
    }
    std::cout << "echo server listening on port " << port << std::endl;

    std::signal(SIGINT, [](int) { std::exit(0); });
    for (;;)
        std::this_thread::sleep_for(std::chrono::seconds(3600));
}