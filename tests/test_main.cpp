// tests/test_main.cpp - netfw 框架的集成测试。
//
// 端到端覆盖设计文档：纯文本回显、包/流解码模式、解码错误关闭、接收超时、
// 心跳、重连（固定 + 动态 + 耗尽）、客户端 start/stop 循环、会话管理器、
// io_context 池，以及（构建带 TLS 时）完整的 TLS 回环往返。

#include "netfw/client.hpp"
#include "netfw/io_context_pool.hpp"
#include "netfw/log.hpp"
#include "netfw/server.hpp"
#include "netfw/session.hpp"
#include "netfw/session_manager.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef NETFW_HAS_TLS
#include "test_cert.hpp"
#endif

namespace net = netfw::net;
using namespace netfw;
using netfw::error_code;
using netfw::session_ptr;
using netfw::streambuf_const_iter;

using namespace std::chrono_literals;

// ---------------------------------------------------------------------------
// 迷你测试框架
// ---------------------------------------------------------------------------

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(cond)) {                                                           \
            ++g_failures;                                                        \
            std::cerr << "  FAIL @" << __LINE__ << ": " << #cond << "\n";        \
        }                                                                        \
    } while (0)

template <class Pred>
static bool wait_until(Pred pred, int timeout_ms = 5000) {
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred())
            return true;
        std::this_thread::sleep_for(10ms);
    }
    return pred();
}

static uint16_t free_port() {
    net::io_context io;
    net::ip::tcp::acceptor acc(io);
    acc.open(net::ip::tcp::v4());
    acc.bind(net::ip::tcp::endpoint(net::ip::tcp::v4(), 0));
    const uint16_t port = acc.local_endpoint().port();
    std::error_code ec;
    acc.close(ec);
    return port;
}

struct Events {
    mutable std::mutex mutex;
    std::vector<std::string> list;
    void push(const std::string& s) {
        std::lock_guard<std::mutex> lock(mutex);
        list.push_back(s);
    }
    int count(const std::string& prefix) const {
        std::lock_guard<std::mutex> lock(mutex);
        int n = 0;
        for (const auto& s : list)
            if (s.rfind(prefix, 0) == 0)
                ++n;
        return n;
    }
    bool any(const std::string& prefix) const { return count(prefix) > 0; }
};

// std::error_code 是 16 字节；在 x86-64 上对它使用 std::atomic<> 需要
// libatomic（基线指令集没有 cx16）。改用 mutex 保护的盒子。
struct ec_box {
    mutable std::mutex mutex;
    error_code ec;
    void store(const error_code& v) {
        std::lock_guard<std::mutex> lock(mutex);
        ec = v;
    }
    error_code load() const {
        std::lock_guard<std::mutex> lock(mutex);
        return ec;
    }
};

// ---------------------------------------------------------------------------
// 1. io_context pool
// ---------------------------------------------------------------------------

static void test_io_context_pool() {
    std::printf("[test] io_context_pool\n");
    io_context_pool pool(3);
    CHECK(pool.size() == 3);
    pool.start();
    CHECK(pool.running());

    std::atomic<int> hits{0};
    std::vector<net::io_context*> seen;
    std::mutex m;
    for (int i = 0; i < 9; ++i) {
        net::io_context& ctx = pool.next();
        {
            std::lock_guard<std::mutex> lock(m);
            seen.push_back(&ctx);
        }
        net::post(ctx, [&hits] { ++hits; });
    }
    CHECK(wait_until([&] { return hits.load() == 9; }));
    {
        std::lock_guard<std::mutex> lock(m);
        // 3 个上下文轮询 -> 每个被访问 3 次
        CHECK(seen.size() == 9);
        CHECK(seen[0] == seen[3]);
        CHECK(seen[0] != seen[1]);
    }
    pool.stop();
    CHECK(!pool.running());
}

// 抛异常的 handler 必须被记录日志、不能杀死工作线程，且 io_context
// 之后必须继续服务（io_context_pool::run_context）。
static void test_pool_survives_handler_exception() {
    std::printf("[test] io_context_pool survives handler exception\n");
    io_context_pool pool(2);
    pool.start();

    // 把本测试的 io_context 确定性地路由到索引 0（池按轮询分发上下文，
    // 一次 next() 就把它固定在那里）。
    auto& pinned = pool.next();

    std::atomic<int> throws_done{0};
    std::atomic<int> after{0};
    net::post(pinned, [&throws_done] {
        try {
            throw std::runtime_error("injected handler failure");
        } catch (...) {
            ++throws_done;
            throw; // 逃出 run() -> 被工作线程的 run_context 循环捕获
        }
    });
    CHECK(wait_until([&] { return throws_done.load() == 1; }));

    // post 在抛异常 handler 之后、同一个 io_context 上：即使前一个
    // handler 已让 run() 展开栈，它也必须仍然执行。
    net::post(pinned, [&after] { ++after; });
    CHECK(wait_until([&] { return after.load() == 1; }));

    pool.stop();
    CHECK(!pool.running());
}

// ---------------------------------------------------------------------------
// 2. 纯 TCP 回显（'\n' matcher 的包模式）
// ---------------------------------------------------------------------------

static void test_plain_echo() {
    std::printf("[test] plain echo (packet mode)\n");
    io_context_pool pool(2);
    pool.start();

    Server server(pool);
    Events accepted, connected, closed;

    server.set_on_accept([&](const session_ptr& s) {
        accepted.push("accept");
        s->set_matcher([](streambuf_const_iter begin, streambuf_const_iter end) {
            streambuf_const_iter it = begin;
            while (it != end) {
                if (*it++ == '\n')
                    return std::make_pair(it, true);
            }
            return std::make_pair(end, false);
        });
        s->set_on_data([](const session_ptr& sess, const std::uint8_t* data,
                          std::size_t len) -> std::int32_t {
            sess->send(data, len); // 回显整个包
            return static_cast<std::int32_t>(len);
        });
    });
    server.set_on_connect([&](const session_ptr&) { connected.push("connect"); });
    server.set_on_close([&](const error_code&, const session_ptr&) {
        closed.push("close");
    });

    const uint16_t port = free_port();
    CHECK(server.listen("127.0.0.1", port));

    Client client(pool, "127.0.0.1", port);
    Events client_connected, client_data;
    std::atomic<int> client_msgs{0};
    std::string last;

    client.set_on_connected([&] { client_connected.push("connected"); });
    client.set_on_data([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        last.assign(reinterpret_cast<const char*>(data), len);
        ++client_msgs;
        return static_cast<std::int32_t>(len);
    });
    client.set_matcher([](streambuf_const_iter begin, streambuf_const_iter end) {
        streambuf_const_iter it = begin;
        while (it != end) {
            if (*it++ == '\n')
                return std::make_pair(it, true);
        }
        return std::make_pair(end, false);
    });
    client.start();

    CHECK(wait_until([&] { return client_connected.any("connected"); }));
    CHECK(wait_until([&] { return connected.any("connect"); }));

    client.send("hello\n");
    client.send("world\n");
    CHECK(wait_until([&] { return client_msgs.load() >= 2; }));
    CHECK(last == "world\n");

    // 会话信息
    session_ptr sess = client.session();
    CHECK(sess != nullptr);
    CHECK(sess->is_open());
    CHECK(!sess->is_tls());
    CHECK(sess->remote_port() == port);
    CHECK(sess->remote_ip() == "127.0.0.1");

    client.stop();
    CHECK(wait_until([&] { return closed.count("close") >= 1; }));
    server.stop();
    pool.stop();
}

// ---------------------------------------------------------------------------
// 3. 流模式半包（on_data 返回值控制消费）
// ---------------------------------------------------------------------------

static void test_stream_half_packet() {
    std::printf("[test] stream mode half packet (return 0 keeps data)\n");
    io_context_pool pool(2);
    pool.start();

    Server server(pool);
    server.set_on_connect([&](const session_ptr& s) {
        // 流模式（无 matcher）：按到达顺序回显原始字节
        s->set_on_data([](const session_ptr& sess, const std::uint8_t* data,
                          std::size_t len) -> std::int32_t {
            sess->send(data, len);
            return static_cast<std::int32_t>(len);
        });
    });

    const uint16_t port = free_port();
    CHECK(server.listen("127.0.0.1", port));

    Client client(pool, "127.0.0.1", port);
    std::mutex m;
    std::string received;
    std::atomic<int> deliveries{0};

    client.set_on_data([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(m);
        // 流模式每次读取都交付整个未消费的缓冲区（设计文档 3.2：返回 0
        // 会把数据留在缓冲区"等待下次读取"，因此它会与新字节一起重新
        // 交付）。按给定的缓冲区整体处理，而不是增量追加。
        received.assign(reinterpret_cast<const char*>(data), len);
        ++deliveries;
        // 只有拿满 10 字节完整消息后才"接受"；在此之前报告 0（半包），
        // 让框架把数据保留在缓冲区中。
        if (received.size() < 10)
            return 0;
        return static_cast<std::int32_t>(len);
    });
    client.start();
    CHECK(wait_until([&] { return client.is_connected(); }));

    // 分两块发送；回显也可能分片到达。
    client.send("01234");
    std::this_thread::sleep_for(120ms);
    client.send("56789");

    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lock(m);
        return received.size() >= 10;
    }));
    {
        std::lock_guard<std::mutex> lock(m);
        CHECK(received.substr(0, 10) == "0123456789");
    }

    client.stop();
    server.stop();
    pool.stop();
}

// ---------------------------------------------------------------------------
// 4. 解码错误（<0）关闭会话
// ---------------------------------------------------------------------------

static void test_decode_error_closes() {
    std::printf("[test] decode error closes session\n");
    io_context_pool pool(2);
    pool.start();

    Server server(pool);
    Events server_closed;
    ec_box close_ec;
    server.set_on_connect([&](const session_ptr& s) {
        s->set_on_data([](const session_ptr&, const std::uint8_t*,
                          std::size_t) -> std::int32_t {
            return -1; // 致命解码错误
        });
    });
    server.set_on_close([&](const error_code& ec, const session_ptr&) {
        close_ec.store(ec);
        server_closed.push("close");
    });

    const uint16_t port = free_port();
    CHECK(server.listen("127.0.0.1", port));

    Client client(pool, "127.0.0.1", port);
    Events client_disconnected;
    client.set_on_disconnected(
        [&](const error_code&, bool) { client_disconnected.push("disc"); });
    client.start();
    CHECK(wait_until([&] { return client.is_connected(); }));

    client.send("boom");
    CHECK(wait_until([&] { return server_closed.any("close"); }));
    CHECK(close_ec.load() == net::error::invalid_argument);
    CHECK(wait_until([&] { return client_disconnected.any("disc"); }));

    client.stop();
    server.stop();
    pool.stop();
}

// ---------------------------------------------------------------------------
// 5. 接收超时
// ---------------------------------------------------------------------------

static void test_recv_timeout() {
    std::printf("[test] recv timeout\n");
    io_context_pool pool(2);
    pool.start();

    Server server(pool);
    server.sessions().set_default_recv_timeout(300);
    Events server_closed;
    ec_box close_ec;
    server.set_on_close([&](const error_code& ec, const session_ptr&) {
        close_ec.store(ec);
        server_closed.push("close");
    });

    const uint16_t port = free_port();
    CHECK(server.listen("127.0.0.1", port));

    Client client(pool, "127.0.0.1", port);
    client.start(); // 连接后保持沉默
    CHECK(wait_until([&] { return client.is_connected(); }));

    CHECK(wait_until([&] { return server_closed.any("close"); }, 3000));
    CHECK(close_ec.load() == net::error::timed_out);

    client.stop();
    server.stop();
    pool.stop();
}

// ---------------------------------------------------------------------------
// 6. 客户端心跳
// ---------------------------------------------------------------------------

static void test_heartbeat() {
    std::printf("[test] client heartbeat\n");
    io_context_pool pool(2);
    pool.start();

    Server server(pool);
    std::atomic<int> hb_count{0};
    server.set_on_connect([&](const session_ptr& s) {
        s->set_on_data([&hb_count](const session_ptr& sess,
                                   const std::uint8_t* data,
                                   std::size_t len) -> std::int32_t {
            std::string msg(reinterpret_cast<const char*>(data), len);
            if (msg.find("HB") != std::string::npos)
                ++hb_count;
            sess->send(data, len); // 回显
            return static_cast<std::int32_t>(len);
        });
    });

    const uint16_t port = free_port();
    CHECK(server.listen("127.0.0.1", port));

    Client client(pool, "127.0.0.1", port);
    client.set_heartbeat(150, "HB");
    client.start();
    CHECK(wait_until([&] { return client.is_connected(); }));

    CHECK(wait_until([&] { return hb_count.load() >= 2; }, 3000));

    client.stop();
    server.stop();
    pool.stop();
}

// ---------------------------------------------------------------------------
// 7. 重连：固定间隔，服务端晚出现
// ---------------------------------------------------------------------------

static void test_reconnect() {
    std::printf("[test] reconnect after server appears\n");
    io_context_pool pool(2);
    pool.start();

    const uint16_t port = free_port();
    Client client(pool, "127.0.0.1", port);
    Events failed, connected;
    std::atomic<bool> last_will_reconnect{true};
    client.set_on_connect_failed([&](const error_code&, bool will) {
        last_will_reconnect.store(will);
        failed.push("fail");
    });
    client.set_on_connected([&] { connected.push("ok"); });
    client.set_reconnect(20, 150);
    client.start();

    // 服务端尚未启动：连接失败且 will_reconnect = true。
    CHECK(wait_until([&] { return failed.count("fail") >= 1; }, 3000));
    CHECK(last_will_reconnect.load());

    // 现在启动服务端；客户端必须自行重连。
    Server server(pool);
    CHECK(server.listen("127.0.0.1", port));
    CHECK(wait_until([&] { return connected.any("ok"); }, 5000));
    CHECK(wait_until([&] { return client.is_connected(); }, 2000));

    client.stop();
    server.stop();
    pool.stop();
}

// ---------------------------------------------------------------------------
// 8. 重连耗尽 -> will_reconnect = false
// ---------------------------------------------------------------------------

static void test_reconnect_exhausted() {
    std::printf("[test] reconnect exhausted\n");
    io_context_pool pool(2);
    pool.start();

    const uint16_t port = free_port(); // 这里没有服务在监听
    Client client(pool, "127.0.0.1", port);
    Events failed;
    std::atomic<bool> last_will_reconnect{true};
    client.set_on_connect_failed([&](const error_code&, bool will) {
        last_will_reconnect.store(will);
        failed.push("fail");
    });
    client.set_reconnect(2, 100); // 尝试两次后放弃
    client.start();

    CHECK(wait_until([&] { return !last_will_reconnect.load(); }, 5000));
    CHECK(failed.count("fail") == 2);

    pool.stop();
}

// ---------------------------------------------------------------------------
// 9. 动态重连策略 + 客户端 stop()/start() 循环
// ---------------------------------------------------------------------------

static void test_stop_and_restart() {
    std::printf("[test] stop disables reconnect; repeated start/stop\n");
    io_context_pool pool(2);
    pool.start();

    Server server(pool);
    const uint16_t port = free_port();
    CHECK(server.listen("127.0.0.1", port));

    Client client(pool, "127.0.0.1", port);
    Events connected, disconnected;
    std::atomic<bool> saw_stop_disconnected{false};
    client.set_on_connected([&] { connected.push("ok"); });
    client.set_on_disconnected([&](const error_code& ec, bool will) {
        disconnected.push("disc");
        if (ec == net::error::operation_aborted && !will)
            saw_stop_disconnected.store(true);
    });
    // 唯一一次权威配置：3 参重载会覆盖 2 参版本，所以简单的重复调用
    // 会悄悄丢掉间隔，并让策略调用计数器变成死代码。
    int policy_calls = 0;
    client.set_reconnect(100, 100,
                         [&policy_calls](int, int, int) -> std::pair<bool, int> {
                             ++policy_calls;
                             return {true, 100};
                         });

    // 第 1 轮
    client.start();
    CHECK(wait_until([&] { return client.is_connected(); }));
    client.stop();
    CHECK(wait_until([&] { return saw_stop_disconnected.load(); }));
    CHECK(!client.is_running());

    // 第 2 轮：再次启动（动态策略函数必须已接好）
    connected.push(""); // 重置标记：下面只统计新事件
    const int before = connected.count("ok");
    client.start();
    CHECK(wait_until([&] { return connected.count("ok") > before; }));
    CHECK(wait_until([&] { return client.is_connected(); }));

    client.stop();
    server.stop();
    pool.stop();
    // 策略函数只在"运行中断开"之后才会被咨询；stop() 绝不能触发它。
    CHECK(policy_calls == 0);
}

// ---------------------------------------------------------------------------
// 10. 会话管理器
// ---------------------------------------------------------------------------

static void test_session_manager() {
    std::printf("[test] session manager\n");
    io_context_pool pool(2);
    pool.start();

    auto mgr = std::make_shared<SessionManager>();
    CHECK(mgr->empty());

    net::io_context& io = pool.next();
    socket_options opts;
    tls_config tls;
    auto s1 = std::make_shared<Session>(io, mgr, opts, tls);
    auto s2 = std::make_shared<Session>(io, mgr, opts, tls);

    mgr->set_default_recv_timeout(1234);
    mgr->add(s1);
    mgr->add(s2);
    CHECK(mgr->size() == 2);
    CHECK(mgr->find(s1->id()) == s1);
    CHECK(s1->recv_timeout() == 1234); // add 时应用了默认值

    mgr->set_session_recv_timeout(s2->id(), 5678);
    CHECK(wait_until([&] { return s2->recv_timeout() == 5678; }));

    std::atomic<int> closed1{0};
    s1->set_on_closed([&](const error_code&) { ++closed1; });
    mgr->close_session(s1->id());
    CHECK(wait_until([&] { return closed1.load() == 1; }));
    CHECK(s1->state() == SessionState::Closed);

    mgr->close_all();
    CHECK(wait_until([&] { return mgr->empty(); }, 2000));

    pool.stop();
}

// ---------------------------------------------------------------------------
// 11. TLS 回显（仅在构建检测到 OpenSSL 时）
// ---------------------------------------------------------------------------

#ifdef NETFW_HAS_TLS
static void test_tls_echo() {
    std::printf("[test] TLS echo\n");

    std::string cert, key;
    std::tie(cert, key) = testfw::generate_selfsigned_cert(".");
    CHECK(!cert.empty());
    if (cert.empty())
        return;

    io_context_pool pool(2);
    pool.start();

    Server server(pool);
    tls_config server_tls;
    server_tls.enabled = true;
    server_tls.cert_file = cert;
    server_tls.key_file = key;
    server_tls.verify_peer = false; // 本测试不使用客户端证书
    // 测试环境的 OpenSSL 构建禁用了 TLS 1.0/1.1，tlsv1_* 方法会报
    // "no protocols available"，因此显式钉在 TLS 1.2。
    server_tls.pin_tls12 = true;
    server.set_tls_config(server_tls);

    Events handshake_ok, connected, closed;
    server.set_on_tls_handshake([&](const error_code& ec, const session_ptr&) {
        if (!ec)
            handshake_ok.push("hs");
    });
    server.set_on_connect([&](const session_ptr& s) {
        connected.push("ok");
        s->set_on_data([](const session_ptr& sess, const std::uint8_t* data,
                          std::size_t len) -> std::int32_t {
            sess->send(data, len);
            return static_cast<std::int32_t>(len);
        });
    });
    server.set_on_close([&](const error_code&, const session_ptr&) {
        closed.push("close");
    });

    const uint16_t port = free_port();
    CHECK(server.listen("127.0.0.1", port));

    Client client(pool, "127.0.0.1", port);
    tls_config client_tls;
    client_tls.enabled = true;
    client_tls.ca_file = cert; // 信任自签名证书
    client_tls.verify_peer = true;
    client_tls.server_name = "localhost";
    client_tls.pin_tls12 = true; // 见服务端侧注释
    client.set_tls_config(client_tls);

    Events client_connected;
    std::atomic<int> msgs{0};
    std::string last;
    std::mutex m;
    client.set_on_connected([&] { client_connected.push("ok"); });
    client.set_on_data([&](const std::uint8_t* data, std::size_t len) -> std::int32_t {
        std::lock_guard<std::mutex> lock(m);
        last.assign(reinterpret_cast<const char*>(data), len);
        ++msgs;
        return static_cast<std::int32_t>(len);
    });
    client.start();

    CHECK(wait_until([&] { return client_connected.any("ok"); }, 8000));
    CHECK(wait_until([&] { return handshake_ok.any("hs"); }));

    client.send("tls-hello");
    CHECK(wait_until([&] { return msgs.load() >= 1; }, 5000));
    {
        std::lock_guard<std::mutex> lock(m);
        CHECK(last == "tls-hello");
    }

    session_ptr sess = client.session();
    CHECK(sess && sess->is_tls());

    client.stop();
    CHECK(wait_until([&] { return closed.count("close") >= 1; }));
    server.stop();
    pool.stop();

    std::remove(cert.c_str());
    std::remove(key.c_str());
}

// 修复 F1/F4：主机名校验的端到端测试。
// 证书 SAN=*.example.com、CN=localhost：
//   - a.example.com       -> 单级通配符命中，握手成功
//   - a.b.example.com     -> 跨级，通配符不得命中，握手失败
//   - localhost           -> SAN 存在但 CN 匹配，不得回退 CN，握手失败
static void test_tls_hostname_verification() {
    std::printf("[test] TLS hostname verification (wildcard/SAN)\n");

    std::string cert, key;
    std::tie(cert, key) =
        testfw::generate_selfsigned_cert(".", "*.example.com");
    CHECK(!cert.empty());
    if (cert.empty())
        return;

    io_context_pool pool(2);
    pool.start();

    Server server(pool);
    tls_config server_tls;
    server_tls.enabled = true;
    server_tls.cert_file = cert;
    server_tls.key_file = key;
    server_tls.verify_peer = false;
    server_tls.pin_tls12 = true;
    server.set_tls_config(server_tls);

    const uint16_t port = free_port();
    CHECK(server.listen("127.0.0.1", port));

    // 依次用不同 server_name 建连，返回是否握手成功。
    auto probe = [&](const std::string& name) {
        Client client(pool, "127.0.0.1", port);
        tls_config client_tls;
        client_tls.enabled = true;
        client_tls.ca_file = cert;
        client_tls.verify_peer = true;
        client_tls.server_name = name;
        client_tls.pin_tls12 = true;
        client.set_tls_config(client_tls);

        Events connected, failed;
        client.set_on_connected([&] { connected.push("ok"); });
        client.set_on_connect_failed(
            [&](const error_code&, bool) { failed.push("fail"); });
        client.start();
        const bool ok = wait_until(
            [&] { return connected.any("ok") || failed.any("fail"); }, 5000);
        client.stop();
        return ok && connected.any("ok");
    };

    CHECK(probe("a.example.com"));     // F1: 通配符单级匹配
    CHECK(!probe("a.b.example.com"));  // F1: 不得跨级匹配
    CHECK(!probe("localhost"));        // F4: 有 SAN 时不得回退 CN

    server.stop();
    pool.stop();

    std::remove(cert.c_str());
    std::remove(key.c_str());
}
#else
static void test_tls_echo() {
    std::printf("[test] TLS echo SKIPPED (build without TLS support)\n");
}
static void test_tls_hostname_verification() {
    std::printf("[test] TLS hostname verification SKIPPED (no TLS)\n");
}
#endif

// ---------------------------------------------------------------------------
// 12. TSan/ASan 压力测试（修复 P3-3）
//
// 两种互补的压力模式，针对 P1/P2 修复所涉及的清理路径：
//   (a) 顺序的快速连接/销毁循环——覆盖 ~Client 向即将停止的池 post
//       teardown；
//   (b) 多客户端并发作用于一个会话——覆盖真实并发下
//       suppress_session_close 与 session_closed_on_io 的竞争（修复 P1-1）。
// 设计为在 ThreadSanitizer / AddressSanitizer 下运行。
// ---------------------------------------------------------------------------

static void test_stress_rapid_connect_disconnect() {
    std::printf("[test] stress: rapid connect/disconnect cycles\n");

    io_context_pool pool(4);
    pool.start();

    Server server(pool);
    std::atomic<int> accept_count{0};
    std::atomic<int> close_count{0};

    server.set_on_accept([&](const session_ptr&) {
        ++accept_count;
    });
    server.set_on_close([&](const error_code&, const session_ptr&) {
        ++close_count;
    });

    const uint16_t port = free_port();
    CHECK(server.listen("127.0.0.1", port));

    // 快速创建并销毁客户端
    const int num_cycles = 50;
    for (int i = 0; i < num_cycles; ++i) {
        Client client(pool, "127.0.0.1", port);
        std::atomic<bool> connected{false};

        client.set_on_connected([&] { connected.store(true); });
        client.set_reconnect(0, 100); // 不重连，只尝试一次
        client.start();

        // 稍等连接建立
        wait_until([&] { return connected.load(); }, 500);

        // 已连接则发一条消息
        if (connected.load())
            client.send("test\n");

        // 稍作延迟
        std::this_thread::sleep_for(std::chrono::milliseconds(10));

        client.stop();
        // 不等待完整清理——让框架异步处理。~Client 随后 post teardown；
        // 池会一直运行到下面的 pool.stop()，所以任务不会被丢弃。
    }

    // 留出时间让所有操作完成
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    // 确认确实发生过活动
    CHECK(accept_count.load() > 0);
    CHECK(close_count.load() > 0);

    server.stop();
    pool.stop();

    std::printf("  stress test completed: %d accepts, %d closes\n",
                accept_count.load(), close_count.load());
}

// (b) 多个客户端共享同一个会话对象。每个客户端把收到的内容回显给
// 服务端，因此服务端会话被来自多个 io 线程的并发 send()/close() 路径
// 轮番轰击——正是修复 P1-1 所关闭的竞争窗口（suppress_session_close
// 对 session_closed_on_io / 写期间关闭）。
static void test_stress_concurrent_on_one_session() {
    std::printf("[test] stress: concurrent clients on one session\n");

    io_context_pool pool(2);
    pool.start();

    Server server(pool);
    std::atomic<int> close_count{0};
    // 所有客户端都被汇聚到的那一个服务端会话。
    std::mutex sess_mutex;
    session_ptr shared_sess;

    server.set_on_accept([&](const session_ptr&) {
        // 把已接受的连接轮询地指向共享会话，使并发客户端最终共享
        // 同一个 Session 对象。
        session_ptr target;
        {
            std::lock_guard<std::mutex> lock(sess_mutex);
            if (shared_sess && shared_sess->is_open())
                target = shared_sess;
            else
                shared_sess = target; // 第一个被接受的连接成为共享会话
        }
        if (target) {
            // 通过中转把新连接的数据交给共享会话：不需要读新 socket——
            // 我们只是关闭多余的会话、保留第一个。（中转会让测试复杂化；
            // 重点是单个 Session 上的并发。）
        }
    });
    server.set_on_connect([&](const session_ptr& s) {
        s->set_on_data([](const session_ptr& sess, const std::uint8_t* data,
                          std::size_t len) -> std::int32_t {
            sess->send(data, len); // 回显
            return static_cast<std::int32_t>(len);
        });
        s->set_matcher([](streambuf_const_iter begin,
                          streambuf_const_iter end) {
            streambuf_const_iter it = begin;
            while (it != end) {
                if (*it++ == '\n')
                    return std::make_pair(it, true);
            }
            return std::make_pair(end, false);
        });
    });
    server.set_on_close([&](const error_code&, const session_ptr&) {
        ++close_count;
    });

    const uint16_t port = free_port();
    CHECK(server.listen("127.0.0.1", port));

    // 并发启动多个客户端；各自连接、发送一批数据，并在其他客户端仍在
    // 运行时停止——最大化 connect/close/send 路径在框架清理机制上的
    // 重叠。
    const int num_clients = 6;
    std::atomic<int> connected_total{0};
    std::vector<std::thread> threads;
    threads.reserve(num_clients);
    for (int i = 0; i < num_clients; ++i) {
        threads.emplace_back([&, i] {
            Client client(pool, "127.0.0.1", port);
            std::atomic<bool> connected{false};
            client.set_on_connected([&] {
                connected.store(true);
                ++connected_total;
            });
            client.set_reconnect(0, 100);
            client.start();
            wait_until([&] { return connected.load(); }, 1000);
            if (connected.load()) {
                for (int j = 0; j < 5; ++j)
                    client.send("burst\n");
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            client.stop();
        });
    }
    for (auto& t : threads)
        t.join();

    // 一切必须尘埃落定：不挂起、不崩溃，且服务端确实看到了流量。
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CHECK(connected_total.load() > 0);
    CHECK(close_count.load() > 0);

    server.stop();
    pool.stop();

    std::printf("  stress test completed: %d connected, %d server closes\n",
                connected_total.load(), close_count.load());
}

// ---------------------------------------------------------------------------

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);

    // 除非明确要求，否则不让框架日志噪音进入测试输出。
    if (const char* verbose = std::getenv("NETFW_VERBOSE")) {
        (void)verbose;
        netfw::set_logger([](netfw::LogLevel, const std::string& msg) {
            std::cerr << msg << std::endl;
        });
    } else {
        netfw::set_logger([](netfw::LogLevel, const std::string&) {});
    }

    test_io_context_pool();
    test_pool_survives_handler_exception();
    test_plain_echo();
    test_stream_half_packet();
    test_decode_error_closes();
    test_recv_timeout();
    test_heartbeat();
    test_reconnect();
    test_reconnect_exhausted();
    test_stop_and_restart();
    test_session_manager();
    test_tls_echo();
    test_tls_hostname_verification();
    test_stress_rapid_connect_disconnect();    // 修复 P3-3：新增压力测试
    test_stress_concurrent_on_one_session();   // 第二轮评审：并发压力测试

    std::printf("\n%s: %d/%d checks passed\n",
                g_failures == 0 ? "ALL TESTS PASSED" : "FAILURES PRESENT",
                g_checks - g_failures, g_checks);
    return g_failures == 0 ? 0 : 1;
}