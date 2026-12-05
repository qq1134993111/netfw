// tests/test_main.cpp - integration tests for the netfw framework.
//
// Covers the design doc end-to-end: plain echo, packet/stream decode modes,
// decode-error close, recv timeout, heartbeat, reconnect (fixed + dynamic +
// exhausted), client start/stop cycles, session manager, io_context pool and
// (when built with TLS) a full TLS echo round trip.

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
// Tiny test harness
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

// std::error_code is 16 bytes; std::atomic<> over it would require libatomic
// on x86-64 (no cx16 in the baseline ISA). Mutex-guarded box instead.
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
        // round robin over 3 contexts -> each visited 3 times
        CHECK(seen.size() == 9);
        CHECK(seen[0] == seen[3]);
        CHECK(seen[0] != seen[1]);
    }
    pool.stop();
    CHECK(!pool.running());
}

// ---------------------------------------------------------------------------
// 2. Plain TCP echo (packet mode with '\n' matcher)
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
            sess->send(data, len); // echo whole packet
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

    // session info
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
// 3. Stream mode with half packets (on_data return value controls consume)
// ---------------------------------------------------------------------------

static void test_stream_half_packet() {
    std::printf("[test] stream mode half packet (return 0 keeps data)\n");
    io_context_pool pool(2);
    pool.start();

    Server server(pool);
    server.set_on_connect([&](const session_ptr& s) {
        // stream mode (no matcher): echo raw bytes as they arrive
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
        // Stream mode delivers the ENTIRE unconsumed buffer on each read
        // (design doc 3.2: returning 0 keeps the data buffered "waiting for
        // the next read", so it is re-delivered together with new bytes).
        // Process the buffer as given rather than appending incrementally.
        received.assign(reinterpret_cast<const char*>(data), len);
        ++deliveries;
        // Only "accept" once we hold the full 10-byte message; before that
        // report 0 (half packet) so the framework keeps the data buffered.
        if (received.size() < 10)
            return 0;
        return static_cast<std::int32_t>(len);
    });
    client.start();
    CHECK(wait_until([&] { return client.is_connected(); }));

    // Send in two chunks; the echo may also arrive split.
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
// 4. Decode error (<0) closes the session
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
            return -1; // fatal decode error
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
// 5. Receive timeout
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
    client.start(); // connect, then stay silent
    CHECK(wait_until([&] { return client.is_connected(); }));

    CHECK(wait_until([&] { return server_closed.any("close"); }, 3000));
    CHECK(close_ec.load() == net::error::timed_out);

    client.stop();
    server.stop();
    pool.stop();
}

// ---------------------------------------------------------------------------
// 6. Client heartbeat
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
            sess->send(data, len); // echo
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
// 7. Reconnect: fixed interval, server appears late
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

    // No server yet: connection failures with will_reconnect = true.
    CHECK(wait_until([&] { return failed.count("fail") >= 1; }, 3000));
    CHECK(last_will_reconnect.load());

    // Now bring the server up; the client must reconnect on its own.
    Server server(pool);
    CHECK(server.listen("127.0.0.1", port));
    CHECK(wait_until([&] { return connected.any("ok"); }, 5000));
    CHECK(wait_until([&] { return client.is_connected(); }, 2000));

    client.stop();
    server.stop();
    pool.stop();
}

// ---------------------------------------------------------------------------
// 8. Reconnect exhausted -> will_reconnect = false
// ---------------------------------------------------------------------------

static void test_reconnect_exhausted() {
    std::printf("[test] reconnect exhausted\n");
    io_context_pool pool(2);
    pool.start();

    const uint16_t port = free_port(); // nothing listens here
    Client client(pool, "127.0.0.1", port);
    Events failed;
    std::atomic<bool> last_will_reconnect{true};
    client.set_on_connect_failed([&](const error_code&, bool will) {
        last_will_reconnect.store(will);
        failed.push("fail");
    });
    client.set_reconnect(2, 100); // two attempts, then give up
    client.start();

    CHECK(wait_until([&] { return !last_will_reconnect.load(); }, 5000));
    CHECK(failed.count("fail") == 2);

    pool.stop();
}

// ---------------------------------------------------------------------------
// 9. Dynamic reconnect policy + client stop()/start() cycles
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
    client.set_reconnect(100, 100);
    int policy_calls = 0;
    client.set_reconnect(100, 100,
                         [&policy_calls](int, int, int) -> std::pair<bool, int> {
                             ++policy_calls;
                             return {true, 100};
                         });

    // cycle 1
    client.start();
    CHECK(wait_until([&] { return client.is_connected(); }));
    client.stop();
    CHECK(wait_until([&] { return saw_stop_disconnected.load(); }));
    CHECK(!client.is_running());

    // cycle 2: start again (dynamic policy fn must have been wired)
    connected.push(""); // reset marker: count only new events below
    const int before = connected.count("ok");
    client.start();
    CHECK(wait_until([&] { return connected.count("ok") > before; }));
    CHECK(wait_until([&] { return client.is_connected(); }));

    client.stop();
    server.stop();
    pool.stop();
    // policy fn is only consulted after a disconnect-while-running; stop()
    // must never trigger it.
    CHECK(policy_calls == 0);
}

// ---------------------------------------------------------------------------
// 10. Session manager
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
    CHECK(s1->recv_timeout() == 1234); // default applied on add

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
// 11. TLS echo (only when the build detected OpenSSL)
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
    server_tls.verify_peer = false; // no client certs in this test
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
    client_tls.ca_file = cert; // trust the self-signed cert
    client_tls.verify_peer = true;
    client_tls.server_name = "localhost";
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
#else
static void test_tls_echo() {
    std::printf("[test] TLS echo SKIPPED (build without TLS support)\n");
}
#endif

// ---------------------------------------------------------------------------

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);

    // Keep framework noise out of the test output unless asked for.
    if (const char* verbose = std::getenv("NETFW_VERBOSE")) {
        (void)verbose;
        netfw::set_logger([](netfw::LogLevel, const std::string& msg) {
            std::cerr << msg << std::endl;
        });
    } else {
        netfw::set_logger([](netfw::LogLevel, const std::string&) {});
    }

    test_io_context_pool();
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

    std::printf("\n%s: %d/%d checks passed\n",
                g_failures == 0 ? "ALL TESTS PASSED" : "FAILURES PRESENT",
                g_checks - g_failures, g_checks);
    return g_failures == 0 ? 0 : 1;
}