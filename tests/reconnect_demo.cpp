// tests/reconnect_demo.cpp - 客户端断线自动重连演示/验证
//
// 服务端每收 5 条消息就主动断开连接；客户端开启自动重连并持续发送。
// 打印每次连接/断开的时间和重连次数，验证断线后能自动恢复收发。
#include "netfw/client.hpp"
#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"
#include "netfw/server.hpp"

#include "test_cert.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iterator>
#include <string>
#include <thread>
#include <vector>

using namespace netfw;
using namespace std::chrono_literals;

namespace {

matcher_fn line_matcher() {
    return [](streambuf_const_iter begin, streambuf_const_iter end) {
        auto it = std::find(begin, end, '\n');
        if (it == end)
            return std::make_pair(begin, false);
        return std::make_pair(std::next(it), true);
    };
}

std::uint16_t free_port() {
    net::io_context io;
    net::ip::tcp::acceptor a(io, {net::ip::tcp::v4(), 0});
    return a.local_endpoint().port();
}

} // namespace

int main(int argc, char** argv) {
    const std::string mode = argc > 1 ? argv[1] : "plain";
    const int seconds = argc > 2 ? std::atoi(argv[2]) : 12;
    const bool tls = (mode == "tls");

    set_log_level(LogLevel::Warn);

    std::string cert_file, key_file, ca_file;
    if (tls) {
        namespace fs = std::filesystem;
        const fs::path dir = fs::temp_directory_path() / "netfw_reconnect_demo";
        std::error_code ec;
        fs::create_directories(dir, ec);
        testfw::cert_spec spec;
        spec.cn = "localhost";
        spec.san_dns = "localhost";
        spec.prefix = "demo";
        auto cert = testfw::generate_cert(dir.string(), spec);
        if (cert.first.empty()) {
            std::printf("cert generation failed\n");
            return 3;
        }
        cert_file = cert.first;
        key_file = cert.second;
        ca_file = cert.first;
    }

    const auto t0 = std::chrono::steady_clock::now();
    auto ms = [&] {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
            .count();
    };

    io_context_pool pool(2);
    pool.start();
    const auto port = free_port();

    std::atomic<int> server_sessions{0};
    std::atomic<int> server_closes{0};
    auto server = Server::create(pool);
    if (tls) {
        tls_config cfg;
        cfg.enabled = true;
        cfg.cert_file = cert_file;
        cfg.key_file = key_file;
        cfg.verify_peer = false;
        cfg.pin_tls12 = true;
        server->set_tls_config(cfg);
    }
    server->set_on_connect([&](const session_ptr& s) {
        const int n = ++server_sessions;
        std::printf("[%5lld ms] server: accepted session #%d\n",
                    static_cast<long long>(ms()), n);
        std::fflush(stdout);
        s->set_matcher(line_matcher());
        auto recv = std::make_shared<int>(0);
        s->set_on_data([&, recv](const session_ptr& sess, const std::uint8_t* d,
                                 std::size_t n) -> std::int32_t {
            sess->send(d, n);
            if (++*recv >= 5) {
                ++server_closes;
                std::printf("[%5lld ms] server: closing session to force "
                            "reconnect\n",
                            static_cast<long long>(ms()));
                std::fflush(stdout);
                sess->close();
            }
            return static_cast<std::int32_t>(n);
        });
    });
    if (!server->listen("127.0.0.1", port)) {
        std::printf("listen failed\n");
        return 4;
    }

    auto client = Client::create(pool);
    client->set_endpoint("127.0.0.1", port);
    client->set_reconnect(0, 200); // 不限次数，200ms 后重连
    client->set_recv_timeout(5000);
    client->set_matcher(line_matcher());
    if (tls) {
        tls_config cfg;
        cfg.enabled = true;
        cfg.ca_file = ca_file;
        cfg.server_name = "localhost";
        cfg.verify_peer = true;
        cfg.pin_tls12 = true;
        client->set_tls_config(cfg);
    }

    std::atomic<int> connects{0};
    std::atomic<int> disconnects{0};
    std::atomic<int> echoes{0};
    client->set_on_connected([&] {
        const int n = ++connects;
        std::printf("[%5lld ms] client: CONNECTED (#%d)\n",
                    static_cast<long long>(ms()), n);
        std::fflush(stdout);
    });
    client->set_on_disconnected([&](const error_code& ec, bool will) {
        ++disconnects;
        std::printf("[%5lld ms] client: DISCONNECTED (%s), will_reconnect=%d\n",
                    static_cast<long long>(ms()), ec.message().c_str(),
                    will ? 1 : 0);
        std::fflush(stdout);
    });
    client->set_on_connect_failed([&](const error_code& ec, bool will) {
        std::printf("[%5lld ms] client: connect failed (%s), will_reconnect=%d\n",
                    static_cast<long long>(ms()), ec.message().c_str(),
                    will ? 1 : 0);
        std::fflush(stdout);
    });
    client->set_on_data(
        [&](const std::uint8_t*, std::size_t n) -> std::int32_t {
            echoes.fetch_add(1);
            return static_cast<std::int32_t>(n);
        });
    client->start();

    std::atomic<bool> run{true};
    std::thread sender([&] {
        std::string msg = "ping\n";
        while (run.load()) {
            client->send(msg);
            std::this_thread::sleep_for(100ms);
        }
    });

    std::this_thread::sleep_for(std::chrono::seconds(seconds));
    run.store(false);
    sender.join();

    // 给最后一次重连一点时间落定。
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (!client->is_connected() &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(50ms);
    }

    const int final_connects = connects.load();
    const int final_disconnects = disconnects.load();
    const int final_echoes = echoes.load();
    std::printf(
        "[%5lld ms] summary: server_sessions=%d server_closes=%d "
        "client_connects=%d client_disconnects=%d echoes=%d connected=%d\n",
        static_cast<long long>(ms()), server_sessions.load(),
        server_closes.load(), final_connects, final_disconnects, final_echoes,
        client->is_connected() ? 1 : 0);

    const bool ok = final_connects >= 3 && final_disconnects >= 2 &&
                    final_echoes > 0 && client->is_connected();
    std::printf("[reconnect:%s] %s\n", mode.c_str(), ok ? "PASS" : "FAIL");

    client->stop();
    server->stop();
    std::this_thread::sleep_for(200ms);
    pool.stop();
    return ok ? 0 : 5;
}
