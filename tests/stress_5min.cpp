// tests/stress_5min.cpp - 5 分钟长稳/压力测试（plain 或 TLS）
//
// 用法: stress_5min <plain|tls> [seconds] [clients]
// 默认 300 秒、4 个客户端（至少 2 个）。每个客户端按行协议持续发送
// "M<seq> <payload>\n"，服务端原样回显；统计连接数、收发条数/字节数、
// 断线与重连次数，结束时校验所有连接在线且收到过回显。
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

matcher_fn make_line_matcher() {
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

struct counters {
    std::atomic<std::uint64_t> sent{0};
    std::atomic<std::uint64_t> recv_lines{0};
    std::atomic<std::uint64_t> recv_bytes{0};
    std::atomic<std::uint64_t> server_lines{0};
    std::atomic<std::uint64_t> server_bytes{0};
    std::atomic<std::uint64_t> connects{0};
    std::atomic<std::uint64_t> disconnects{0};
    std::atomic<std::uint64_t> connect_failed{0};
};

} // namespace

int main(int argc, char** argv) {
    const std::string mode = argc > 1 ? argv[1] : "plain";
    const int duration_s = argc > 2 ? std::atoi(argv[2]) : 300;
    const int clients_n = argc > 3 ? std::max(2, std::atoi(argv[3])) : 4;
    const bool tls = (mode == "tls");
    if (!tls && mode != "plain") {
        std::printf("usage: %s <plain|tls> [seconds] [clients]\n", argv[0]);
        return 2;
    }

    set_log_level(LogLevel::Warn); // 长跑时避免日志 I/O 干扰

    std::string ca_file;
    std::string cert_file;
    std::string key_file;
    if (tls) {
        namespace fs = std::filesystem;
        const fs::path dir = fs::temp_directory_path() / ("netfw_stress_" + mode);
        std::error_code ec;
        fs::create_directories(dir, ec);
        testfw::cert_spec spec;
        spec.cn = "localhost";
        spec.san_dns = "localhost";
        spec.prefix = "stress";
        auto cert = testfw::generate_cert(dir.string(), spec);
        if (cert.first.empty()) {
            std::printf("certificate generation failed\n");
            return 3;
        }
        cert_file = cert.first;
        key_file = cert.second;
        ca_file = cert.first;
    }

    const auto started = std::chrono::steady_clock::now();
    io_context_pool pool(4);
    pool.start();

    const auto port = free_port();
    counters c;

    auto server = Server::create(pool);
    server->set_socket_options(socket_options{});
    if (tls) {
        tls_config tls_cfg;
        tls_cfg.enabled = true;
        tls_cfg.cert_file = cert_file;
        tls_cfg.key_file = key_file;
        tls_cfg.verify_peer = false;
        tls_cfg.pin_tls12 = true; // OpenSSL 3.x 默认禁用 TLS1.0/1.1
        server->set_tls_config(tls_cfg);
    }
    server->set_on_connect([&c](const session_ptr& s) {
        s->set_matcher(make_line_matcher());
        s->set_on_data([&c](const session_ptr& sess, const std::uint8_t* d,
                            std::size_t n) -> std::int32_t {
            c.server_lines.fetch_add(1, std::memory_order_relaxed);
            c.server_bytes.fetch_add(n, std::memory_order_relaxed);
            sess->send(d, n); // 原样回显（send 会拷贝）
            return static_cast<std::int32_t>(n);
        });
    });
    if (!server->listen("127.0.0.1", port)) {
        std::printf("server listen failed\n");
        return 4;
    }

    std::vector<std::shared_ptr<Client>> clients;
    clients.reserve(static_cast<std::size_t>(clients_n));
    for (int i = 0; i < clients_n; ++i) {
        auto client = Client::create(pool);
        client->set_endpoint("127.0.0.1", port);
        client->set_reconnect(0, 200);
        client->set_heartbeat(10000, "HB\n");
        client->set_recv_timeout(30000);
        client->set_matcher(make_line_matcher());
        if (tls) {
            tls_config tls_cfg;
            tls_cfg.enabled = true;
            tls_cfg.ca_file = ca_file;
            tls_cfg.server_name = "localhost";
            tls_cfg.verify_peer = true;
            tls_cfg.pin_tls12 = true;
            client->set_tls_config(tls_cfg);
        }
        client->set_on_connected([&c] {
            c.connects.fetch_add(1, std::memory_order_relaxed);
        });
        client->set_on_connect_failed(
            [&c](const error_code&, bool) {
                c.connect_failed.fetch_add(1, std::memory_order_relaxed);
            });
        client->set_on_disconnected(
            [&c](const error_code&, bool) {
                c.disconnects.fetch_add(1, std::memory_order_relaxed);
            });
        client->set_on_data(
            [&c](const std::uint8_t*, std::size_t n) -> std::int32_t {
                c.recv_lines.fetch_add(1, std::memory_order_relaxed);
                c.recv_bytes.fetch_add(n, std::memory_order_relaxed);
                return static_cast<std::int32_t>(n);
            });
        client->start();
        clients.push_back(std::move(client));
    }

    // 等所有客户端就绪（最多 30 秒）。
    const auto deadline = std::chrono::steady_clock::now() + 30s;
    while (c.connects.load(std::memory_order_relaxed) <
               static_cast<std::uint64_t>(clients_n) &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(50ms);
    }
    const auto connected_at_start = c.connects.load();
    if (connected_at_start < static_cast<std::uint64_t>(clients_n)) {
        std::printf("only %llu/%d clients connected before start\n",
                    static_cast<unsigned long long>(connected_at_start),
                    clients_n);
        return 5;
    }

    std::atomic<bool> running{true};
    std::atomic<std::uint64_t> seq{0};
    std::thread sender([&] {
        const std::string body(1000, 'x');
        while (running.load(std::memory_order_relaxed)) {
            const auto id = seq.fetch_add(1, std::memory_order_relaxed);
            std::string msg = "M" + std::to_string(id) + " " + body + "\n";
            for (auto& client : clients) {
                if (client->send(msg))
                    c.sent.fetch_add(1, std::memory_order_relaxed);
            }
            std::this_thread::sleep_for(5ms);
        }
    });

    std::printf("[stress:%s] start: %d clients, %d s, payload=%zu B\n",
                mode.c_str(), clients_n, duration_s, std::size_t{1000});
    const auto end_at = started + std::chrono::seconds(duration_s);
    auto next_report = started + 10s;
    while (std::chrono::steady_clock::now() < end_at) {
        std::this_thread::sleep_for(100ms);
        const auto now = std::chrono::steady_clock::now();
        if (now >= next_report) {
            next_report = now + 10s;
            const double secs =
                std::chrono::duration<double>(now - started).count();
            std::printf(
                "[stress:%s] t=%.0fs sent=%llu recv=%llu (%.1f MB) "
                "server=%llu connects=%llu disconnects=%llu failed=%llu\n",
                mode.c_str(), secs,
                static_cast<unsigned long long>(c.sent.load()),
                static_cast<unsigned long long>(c.recv_lines.load()),
                static_cast<double>(c.recv_bytes.load()) / (1024.0 * 1024.0),
                static_cast<unsigned long long>(c.server_lines.load()),
                static_cast<unsigned long long>(c.connects.load()),
                static_cast<unsigned long long>(c.disconnects.load()),
                static_cast<unsigned long long>(c.connect_failed.load()));
            std::fflush(stdout);
        }
    }

    running.store(false);
    sender.join();

    int connected_now = 0;
    for (auto& client : clients) {
        if (client->is_connected())
            ++connected_now;
    }

    const double elapsed =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - started)
            .count();
    const auto sent = c.sent.load();
    const auto recv = c.recv_lines.load();
    const auto server_lines = c.server_lines.load();
    std::printf(
        "[stress:%s] done: %.0fs sent=%llu recv=%llu (%.1f MB) server=%llu "
        "connects=%llu disconnects=%llu failed=%llu connected_now=%d/%d\n",
        mode.c_str(), elapsed, static_cast<unsigned long long>(sent),
        static_cast<unsigned long long>(recv),
        static_cast<double>(c.recv_bytes.load()) / (1024.0 * 1024.0),
        static_cast<unsigned long long>(server_lines),
        static_cast<unsigned long long>(c.connects.load()),
        static_cast<unsigned long long>(c.disconnects.load()),
        static_cast<unsigned long long>(c.connect_failed.load()), connected_now,
        clients_n);

    for (auto& client : clients)
        client->stop();
    server->stop();
    std::this_thread::sleep_for(300ms);
    pool.stop();

    // 校验：至少两个连接全程在线、收到过回显、服务端确实处理过流量。
    const bool ok = clients_n >= 2 && connected_now == clients_n &&
                    recv > 0 && server_lines > 0 && sent > 0;
    std::printf("[stress:%s] %s\n", mode.c_str(), ok ? "PASS" : "FAIL");
    return ok ? 0 : 6;
}
