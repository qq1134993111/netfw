#pragma once

#include "detail/asio_compat.hpp"
#include "log.hpp"

#include <atomic>
#include <cstddef>
#include <exception>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace netfw
{

// 线程池：每个工作线程独占驱动一个 io_context。
// io_context 与 work guard 在构造时按线程数一次性创建，此后 Size() 与上下文地址固定不变，
// 因此 GetNextIoContext()/GetIoContext()/Size()/IsRunning() 都不需要加锁。
// Start/Stop/Join 三个生命周期接口不应彼此并发调用；其余接口可在任意线程并发调用。
class IoContextPool
{
public:
    // 按 thread_count 创建全部 io_context 与 work guard；0 表示 hardware_concurrency()（为 0 时回退 1）。
    // 资源准备失败（如 thread_count 过大）时构造函数抛 std::bad_alloc / std::length_error。
    explicit IoContextPool(std::size_t thread_count = 0)
        : thread_count_(ResolveThreadCount(thread_count))
    {
        contexts_.reserve(thread_count_);
        for (std::size_t i = 0; i < thread_count_; ++i)
        {
            contexts_.push_back(CreateIoContext());
        }
        guards_.reserve(thread_count_);
        for (auto& context : contexts_)
        {
            guards_.push_back(MakeWorkGuard(*context));
        }
    }

    ~IoContextPool()
    {
        Stop();
        Join();
    }

    IoContextPool(const IoContextPool&) = delete;
    IoContextPool& operator=(const IoContextPool&) = delete;
    IoContextPool(IoContextPool&&) = delete;
    IoContextPool& operator=(IoContextPool&&) = delete;

    // 启动全部工作线程。已启动时幂等返回 true；Stop() 之后不可重启，返回 false。
    // 线程创建失败时清理已创建的线程并恢复到可重试状态，返回 false。
    [[nodiscard]] bool Start()
    {
        State expected = State::Constructed;
        if (!state_.compare_exchange_strong(expected, State::Running,
                                            std::memory_order_acq_rel))
        {
            if (expected == State::Running)
            {
                return true;
            }
            NETFW_LOG_ERROR(nullptr, "IoContextPool::Start: cannot restart after Stop()");
            return false;
        }

        try
        {
            threads_.reserve(thread_count_);
            for (std::size_t i = 0; i < thread_count_; ++i)
            {
                threads_.emplace_back([this, i] { WorkerLoop(i); });
            }
            return true;
        }
        catch (const std::exception& error)
        {
            CleanupFailedStart();
            NETFW_LOG_ERROR(
                nullptr,
                std::string("IoContextPool::Start failed: ") + error.what());
            return false;
        }
        catch (...)
        {
            CleanupFailedStart();
            NETFW_LOG_ERROR(nullptr, "IoContextPool::Start failed: unknown exception");
            return false;
        }
    }

    // 幂等：只有第一次调用（从 Constructed/Running 切到 Stopped 的线程）执行实际停止。
    void Stop()
    {
        State expected = state_.load(std::memory_order_relaxed);
        if (expected == State::Stopped)
        {
            return;
        }
        while (!state_.compare_exchange_weak(expected, State::Stopped,
                                             std::memory_order_acq_rel))
        {
            if (expected == State::Stopped)
            {
                return;
            }
        }
        for (auto& context : contexts_)
        {
            context->stop();
        }
        guards_.clear();
    }

    // 幂等：join 并清空线程列表；重复调用无副作用。
    void Join()
    {
        for (auto& thread : threads_)
        {
            if (thread.joinable())
            {
                thread.join();
            }
        }
        threads_.clear();
    }

    IoContextType& GetNextIoContext() noexcept
    {
        const std::size_t index =
            next_.fetch_add(1, std::memory_order_relaxed) % contexts_.size();
        return *contexts_[index];
    }

    IoContextType& GetIoContext(std::size_t index)
    {
        return *contexts_.at(index);
    }

    std::size_t Size() const noexcept
    {
        return contexts_.size();
    }

    bool IsRunning() const noexcept
    {
        return state_.load(std::memory_order_acquire) == State::Running;
    }

    // 只要调用线程属于本池的任一工作线程，即为“回调/执行上下文内”。
    bool IsCurrentThreadWorker() const noexcept
    {
        return ThreadContext::owner_pool == this;
    }

private:
    enum class State
    {
        Constructed,
        Running,
        Stopped,
    };

    static std::size_t ResolveThreadCount(std::size_t requested) noexcept
    {
        if (requested != 0)
        {
            return requested;
        }
        const std::size_t detected = std::thread::hardware_concurrency();
        return detected == 0 ? 1 : detected;
    }

    // Start 期间线程创建失败时调用。不向外抛异常：
    // 先让已启动的 worker 退出并回收，再重置 io_context、重建 work guard 恢复到可重试状态。
    void CleanupFailedStart() noexcept
    {
        state_.store(State::Stopped, std::memory_order_release);
        // join()/stop()/RestartIoContext 都可能抛异常；整个回收段必须在
        // noexcept 边界内被拦住，否则会 std::terminate 而不是保持可重试状态。
        try
        {
            for (auto& context : contexts_)
            {
                context->stop();
            }
            guards_.clear();
            for (auto& thread : threads_)
            {
                if (thread.joinable())
                {
                    thread.join();
                }
            }
            threads_.clear();
            for (auto& context : contexts_)
            {
                if (context->stopped())
                {
                    RestartIoContext(*context);
                }
            }
        }
        catch (...)
        {
            guards_.clear();
            state_.store(State::Stopped, std::memory_order_release);
            return;
        }
        try
        {
            guards_.reserve(thread_count_);
            for (auto& context : contexts_)
            {
                guards_.push_back(MakeWorkGuard(*context));
            }
            state_.store(State::Constructed, std::memory_order_release);
        }
        catch (...)
        {
            // 重建 work guard 失败：保持 Stopped，后续 Start 返回 false。
            guards_.clear();
        }
    }

    void WorkerLoop(std::size_t index) noexcept
    {
        IoContextType& context = *contexts_[index];
        ThreadContextGuard marker(&context, this);
        for (;;)
        {
            try
            {
                context.run();
            }
            catch (const std::exception& error)
            {
                NETFW_LOG_NOEXCEPT(
                    ::netfw::LogLevel::Error, nullptr,
                    std::string("IoContextPool worker caught exception: ") +
                        error.what());
            }
            catch (...)
            {
                NETFW_LOG_NOEXCEPT(::netfw::LogLevel::Error, nullptr,
                                   "IoContextPool worker caught unknown exception");
            }

            if (state_.load(std::memory_order_acquire) == State::Stopped)
            {
                break;
            }
            // 单个 handler 抛出异常只会中断本轮 run()；恢复后继续隔离运行。
            if (context.stopped())
            {
                RestartIoContext(context);
                if (state_.load(std::memory_order_acquire) == State::Stopped)
                {
                    context.stop();
                    break;
                }
            }
        }
    }

    const std::size_t thread_count_;
    std::atomic<State> state_{State::Constructed};
    std::vector<std::unique_ptr<IoContextType>> contexts_;
    std::vector<std::unique_ptr<WorkGuardType>> guards_;
    std::vector<std::thread> threads_;
    std::atomic<std::size_t> next_{0};
};

} // namespace netfw
