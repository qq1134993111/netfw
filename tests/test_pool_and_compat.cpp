#include "netfw/netfw.hpp"
#include "netfw/detail/component_lifecycle.hpp"
#include "test_support.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <future>
#include <limits>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

namespace
{

struct FakeLingerSocket
{
    bool enabled = false;
    int timeout = -999;
    template <typename Option>
    void set_option(const Option& option, netfw::ErrorCode& ec)
    {
        enabled = option.enabled();
        timeout = option.timeout();
        ec.clear();
    }
};

void TestLogging()
{
    std::mutex mutex;
    std::vector<std::string> messages;
    netfw::SetLogLevel(netfw::LogLevel::Info);
    netfw::SetLogger([&](netfw::LogLevel level, const std::string& message,
                         const char*, const char*, std::uint32_t) {
        if (level >= netfw::LogLevel::Warn)
        {
            std::lock_guard<std::mutex> lock(mutex);
            messages.push_back(message);
        }
    });

    NETFW_LOG_DEBUG(nullptr, "trace-short-circuit");
    NETFW_LOG_DEBUG(nullptr, []() -> std::string {
        throw std::runtime_error("must not be evaluated");
    }());
    NETFW_LOG_WARN(nullptr, "global-warning");
    CHECK(WAIT_FOR(messages.size() == 1, 1000));
    CHECK(messages[0] == "global-warning");

    netfw::LogSink instance;
    instance.SetLogger([&](netfw::LogLevel, const std::string& message,
                           const char*, const char*, std::uint32_t) {
        std::lock_guard<std::mutex> lock(mutex);
        messages.push_back("instance:" + message);
    });
    NETFW_LOG_WARN(&instance, "local-warning");
    CHECK(WAIT_FOR(messages.size() == 2, 1000));
    CHECK(messages.back() == "instance:local-warning");

    // 空回调是显式关闭实例日志，而不是回退到全局 logger。
    instance.SetLogger(netfw::LoggerCallback{});
    NETFW_LOG_ERROR(&instance, "must-not-be-written");
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    CHECK(messages.size() == 2);

    instance.ClearLoggerOverride();
    netfw::SetLogLevel(netfw::LogLevel::Error);
    NETFW_LOG_WARN(nullptr, "filtered-warning");
    NETFW_LOG_ERROR(nullptr, "global-error");
    CHECK(WAIT_FOR(messages.size() == 3, 1000));
    CHECK(messages.back() == "global-error");

    netfw::SetLogger(netfw::LoggerCallback{});
    netfw::SetLogLevel(netfw::LogLevel::Info);
}

// 日志快照必须在调用 callback 前释放所有配置锁：callback 内可再次
// SetLogger；同时验证并发切换全局 logger 与写日志不产生数据竞争。
void TestLoggingSnapshotAndConcurrency()
{
    netfw::SetLogLevel(netfw::LogLevel::Info);

    std::atomic<int> calls{0};
    std::atomic<int> replacement_calls{0};
    netfw::SetLogger(
        [&](netfw::LogLevel, const std::string&, const char*, const char*,
            std::uint32_t) {
            ++calls;
            netfw::SetLogger(
                [&](netfw::LogLevel, const std::string&, const char*, const char*,
                    std::uint32_t) { ++replacement_calls; });
        });
    NETFW_LOG_ERROR(nullptr, "logger-reentrant");
    CHECK(calls.load() == 1);
    CHECK(replacement_calls.load() == 0);
    NETFW_LOG_ERROR(nullptr, "logger-replacement");
    CHECK(replacement_calls.load() == 1);

    std::atomic<int> live_hits{0};
    auto live = [&](netfw::LogLevel, const std::string&, const char*, const char*,
                    std::uint32_t) { ++live_hits; };
    std::thread switcher([&] {
        for (int i = 0; i < 200; ++i)
        {
            netfw::SetLogger(live);
            netfw::SetLogger(netfw::LoggerCallback{});
        }
        netfw::SetLogger(live);
    });
    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t)
    {
        workers.emplace_back([&] {
            for (int i = 0; i < 2000; ++i)
            {
                NETFW_LOG_ERROR(nullptr, "logger-concurrent-switch");
            }
        });
    }
    switcher.join();
    for (auto& worker : workers)
    {
        worker.join();
    }
    netfw::SetLogger(live);
    NETFW_LOG_ERROR(nullptr, "logger-final");
    CHECK(live_hits.load() > 0);
    netfw::SetLogger(netfw::LoggerCallback{});
    netfw::SetLogLevel(netfw::LogLevel::Info);
}

// 实例 override 三态：有回调 -> 显式禁用（不回退全局）-> 清除后回退全局。
// 覆盖 CaptureSnapshot 在 mutex_ 下按 0/1/2 精确分流的每条路径。
void TestLoggingInstanceOverrideTransitions()
{
    std::mutex mutex;
    std::vector<std::string> messages;
    netfw::SetLogLevel(netfw::LogLevel::Info);
    netfw::SetLogger([&](netfw::LogLevel, const std::string& message,
                         const char*, const char*, std::uint32_t) {
        std::lock_guard<std::mutex> lock(mutex);
        messages.push_back("global:" + message);
    });

    netfw::LogSink instance;
    instance.SetLogger([&](netfw::LogLevel, const std::string& message,
                           const char*, const char*, std::uint32_t) {
        std::lock_guard<std::mutex> lock(mutex);
        messages.push_back("instance:" + message);
    });
    NETFW_LOG_WARN(&instance, "override-on");
    CHECK(WAIT_FOR(messages.size() == 1, 1000));
    CHECK(messages.back() == "instance:override-on");

    instance.SetLogger(netfw::LoggerCallback{});
    NETFW_LOG_WARN(&instance, "override-off-must-not-write");
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    CHECK(messages.size() == 1);

    instance.ClearLoggerOverride();
    NETFW_LOG_WARN(&instance, "override-cleared-fallback");
    CHECK(WAIT_FOR(messages.size() == 2, 1000));
    CHECK(messages.back() == "global:override-cleared-fallback");

    netfw::SetLogger(netfw::LoggerCallback{});
}

void TestPool()
{
    // io_context 与 work guard 在构造时按线程数一次性创建：Size() 固定，启动前即可取用上下文。
    netfw::IoContextPool pool(3);
    CHECK(pool.Size() == 3);
    CHECK(!pool.IsRunning());
    (void)pool.GetNextIoContext();

    // 线程数超出可分配范围时在构造阶段抛异常，而不是 Start 返回 false。
    bool rejected_too_many = false;
    try
    {
        netfw::IoContextPool too_many((std::numeric_limits<std::size_t>::max)());
    }
    catch (const std::exception&)
    {
        rejected_too_many = true;
    }
    CHECK(rejected_too_many);

    CHECK(pool.Start());
    CHECK(pool.IsRunning());
    CHECK(pool.Start()); // 已运行：幂等成功
    CHECK(pool.Size() == 3 && pool.IsRunning());

    std::promise<std::string> thread_identity;
    auto future = thread_identity.get_future();
    auto& io = pool.GetNextIoContext();
    testfw::PostIo(io, [&] {
        CHECK(pool.IsCurrentThreadWorker());
        thread_identity.set_value("worker");
        // 模拟单个连接 handler 抛出异常，池线程必须继续服务其他任务。
        throw std::runtime_error("intentional handler exception");
    });
    CHECK(future.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
    CHECK(future.get() == "worker");

    std::atomic<int> ran{0};
    for (int i = 0; i < 4; ++i)
    {
        testfw::PostIo(pool.GetNextIoContext(), [&] { ++ran; });
    }
    CHECK(WAIT_FOR(ran == 4, 2000));
    pool.Stop();
    pool.Join();
    CHECK(!pool.IsRunning());
    pool.Stop(); // 幂等
    pool.Join();
    CHECK(!pool.Start()); // Stop 后不可重启，返回 false 而不是抛异常
}

void TestAllocator()
{
    {
        std::vector<std::uint64_t, netfw::PoolAllocator<std::uint64_t>> values;
        for (std::uint64_t i = 0; i < 4096; ++i)
        {
            values.push_back(i * 17 + 3);
        }
        for (std::uint64_t i = 0; i < values.size(); ++i)
        {
            CHECK(values[i] == i * 17 + 3);
        }
    }

    // 跨线程释放：分配线程退出后，释放线程不能向已销毁的线程局部池写内存。
    std::uint8_t* cross_block = nullptr;
    std::thread producer([&] {
        netfw::PoolAllocator<std::uint8_t> allocator;
        cross_block = allocator.allocate(128);
        cross_block[0] = 0x5A;
        cross_block[127] = 0xA5;
    });
    producer.join();
    CHECK(cross_block != nullptr);
    CHECK(cross_block[0] == 0x5A && cross_block[127] == 0xA5);
    netfw::PoolAllocator<std::uint8_t> allocator;
    allocator.deallocate(cross_block, 128);

    struct alignas(64) OverAligned
    {
        std::uint8_t bytes[64]{};
    };
    netfw::PoolAllocator<OverAligned> aligned_allocator;
    OverAligned* aligned = aligned_allocator.allocate(1);
    CHECK(reinterpret_cast<std::uintptr_t>(aligned) % 64 == 0);
    aligned_allocator.deallocate(aligned, 1);

    // AllocHandler 的嵌套 allocator_type 必须能被 Asio 识别。
    int called = 0;
    auto handler = netfw::MakeAllocHandler([&](int value) { called += value; });
    static_assert(std::is_same<decltype(handler)::allocator_type,
                               netfw::HandlerAllocator<std::byte>>::value,
                  "Asio allocator adapter must expose allocator_type");
    handler(7);
    CHECK(called == 7);
}

void TestLifecycleOutcomeGeneration()
{
    enum class TestPhase
    {
        Stopped,
        Starting,
        Running,
    };
    netfw::detail::LifecycleControl<TestPhase> lifecycle;

    // 回调里启动新 generation 后，旧 generation 的迟到结果不能占用 outcome 槽。
    const auto g1 = lifecycle.AdvanceGeneration();
    lifecycle.ResetStartOutcomeLocked(g1);
    const auto g2 = lifecycle.AdvanceGeneration();
    lifecycle.ResetStartOutcomeLocked(g2);
    lifecycle.MarkStartFinished(g1, netfw::LifecycleResult::Failed);
    lifecycle.MarkStartFinished(g2, netfw::LifecycleResult::Ok);
    CHECK(lifecycle.WaitForStartOutcome(g2) == netfw::LifecycleResult::Ok);

    // Stop 推进 generation 后，已经记录的本轮 Ok 必须仍能被 Start(wait=true) 读到。
    const auto g3 = lifecycle.AdvanceGeneration();
    lifecycle.ResetStartOutcomeLocked(g3);
    (void)lifecycle.AdvanceGeneration();
    lifecycle.MarkStartFinished(g3, netfw::LifecycleResult::Ok);
    CHECK(lifecycle.WaitForStartOutcome(g3) == netfw::LifecycleResult::Ok);
}

// 边界/加固类修复的回归：int32 消费计数、keepalive 转换、默认上限、日志回显。
void TestHardeningHelpers()
{
    const auto i32_max = (std::numeric_limits<std::int32_t>::max)();
    CHECK(netfw::detail::DeliveredLengthToConsumed(0) == 0);
    CHECK(netfw::detail::DeliveredLengthToConsumed(
              static_cast<std::size_t>(i32_max)) == i32_max);
    CHECK(netfw::detail::DeliveredLengthToConsumed(
              static_cast<std::size_t>(i32_max) + 1) == -1);
    CHECK(netfw::detail::DeliveredLengthToConsumed(
              (std::numeric_limits<std::size_t>::max)()) == -1);

    // 秒 -> 毫秒必须在 64 位上计算：4294968 * 1000 在 32 位下会回绕成 704。
    CHECK(netfw::detail::ClampKeepAliveSeconds(
              4294968u, 1000, (std::numeric_limits<std::uint64_t>::max)()) ==
          4294968000ull);
    CHECK(netfw::detail::ClampKeepAliveSeconds(100u, 1000, 50000ull) == 50000ull);
    CHECK(netfw::detail::ClampKeepAliveSeconds(4000000000u, 1, 2147483647ull) ==
          2147483647ull);
    // 乘积溢出 64 位时必须钳到上限，而不是回绕后得到小于上限的值。
    CHECK(netfw::detail::ClampKeepAliveSeconds(
              4000000000u, 10000000000ull, 999ull) == 999ull);
    CHECK(netfw::detail::ClampKeepAliveSeconds(123u, 0, 42ull) == 0ull);

    // 越界 LogLevel 按最近端钳制：低于 Trace 启用全部，高于 Error 禁用全部。
    netfw::SetLogLevel(static_cast<netfw::LogLevel>(-1));
    CHECK(netfw::GetLogLevel() == netfw::LogLevel::Trace);
    netfw::SetLogLevel(static_cast<netfw::LogLevel>(99));
    CHECK(netfw::GetLogLevel() == netfw::LogLevel::Error);
    netfw::SetLogLevel(netfw::LogLevel::Info);

    FakeLingerSocket fake;
    CHECK(netfw::detail::SocketComponent<netfw::asio::ip::tcp::socket>::SetLinger(
        fake, true, -5));
    CHECK(fake.enabled);
    CHECK(fake.timeout == 0);
    CHECK(netfw::detail::SocketComponent<netfw::asio::ip::tcp::socket>::SetLinger(
        fake, true, 7));
    CHECK(fake.timeout == 7);

    CHECK(netfw::detail::kDefaultMaxSendBytes > 0);
    CHECK(netfw::SanitizeForLog("host\r\n\x1b[2mfoo") == "host???[2mfoo");
    CHECK(netfw::SanitizeForLog("plain-host-1") == "plain-host-1");
}

} // namespace

int main()
{
    return testfw::RunMain("pool_and_compat", [] {
        TestLogging();
        TestLoggingSnapshotAndConcurrency();
        TestLoggingInstanceOverrideTransitions();
        TestPool();
        TestAllocator();
        TestLifecycleOutcomeGeneration();
        TestHardeningHelpers();
    });
}
