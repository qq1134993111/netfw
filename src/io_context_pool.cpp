// netfw/io_context_pool.cpp - io_context 线程池实现
#include "netfw/io_context_pool.hpp"

#include "netfw/log.hpp"

#include <algorithm>
#include <exception>

namespace netfw {

IoContextPool::IoContextPool(std::size_t threads) {
    if (threads == 0) {
        threads = std::thread::hardware_concurrency();
        if (threads == 0) threads = 2;
    }
    contexts_.reserve(threads);
    for (std::size_t i = 0; i < threads; ++i)
        contexts_.push_back(std::make_unique<PoolContext>());
}

IoContextPool::~IoContextPool() {
    Stop();
    // 两阶段销毁（见 io_context_pool.hpp 中 PoolContext 的说明）。
    // ~io_context 的语义是"shutdown 销毁队列中的 handler，destroy 释放
    // service"。逐个析构时，先死的上下文已经释放了 socket service，而后死
    // 的上下文才在 shutdown 里销毁队列中的清理任务——这些任务持有
    // Server/Client 析构时 post 出来的 acceptor、定时器、resolver、会话
    //（可能还包括 SessionManager），释放它们会连带析构 socket，而 socket
    // 的归属上下文由 DoAccept 轮询选定，可能正是前者，于是访问到已释放
    // 的 service。这里先把所有上下文的 handler 统统销毁（此阶段 service 都
    // 还活着），再统一释放 service。
    // 第二阶段之后各上下文的 service 链表已空，随后 ~io_context 再次调用
    // shutdown()/destroy() 都是 no-op。
#if defined(NETFW_BOOST_ASIO_162)
    // 1.62 没有两阶段销毁接口：Stop() 已 join 所有 worker，这里直接释放
    // io_service（其析构会销毁队列中的 handler）。
    contexts_.clear();
#else
    for (auto& ctx : contexts_)
        ctx->shutdown();
    for (auto& ctx : contexts_)
        ctx->destroy();
#endif
}

void IoContextPool::Start() {
    std::lock_guard<std::mutex> guard(mutex_);
    if (running_.exchange(true))
        return; // 已在运行
    workers_.clear();
    guards_.clear();
    guards_.reserve(contexts_.size());
    // Stop() 会对每个上下文调用 stop()；再次 Start() 必须先清除 stopped
    // 状态（io_context::restart() / io_service::reset()），否则新线程里的
    // run() 会立即返回，表现为 Running()==true 但 handler 不再执行。
    for (auto& ctx : contexts_) {
#if defined(NETFW_BOOST_ASIO_162)
        ctx->reset();
#else
        ctx->restart();
#endif
    }
    for (std::size_t i = 0; i < contexts_.size(); ++i) {
        netfw::IoContext* ctx = contexts_[i].get();
#if defined(NETFW_BOOST_ASIO_162)
        guards_.push_back(std::make_unique<netfw::IoContext::work>(*ctx));
#else
        guards_.push_back(net::make_work_guard(*ctx));
#endif
    }
    for (std::size_t i = 0; i < contexts_.size(); ++i) {
        netfw::IoContext* ctx = contexts_[i].get();
        workers_.emplace_back([this, ctx] { RunContext(*ctx); });
    }
}

void IoContextPool::Stop() {
    // 整个 stop（含 join/clear）都在 mutex_ 内完成：Start() 会在锁内
    // clear + emplace_back workers_/guards_，并发 start/stop 时不能同时
    // 读写这些 vector，也不能析构正在被 join 的 std::thread。
    // worker 线程不获取 mutex_，锁内 join 不会死锁；但 Start()/Stop()
    // 不能从 io worker 的 handler 里调用（会自 join）。
    std::lock_guard<std::mutex> guard(mutex_);
    if (!running_.exchange(false))
        return;
    for (auto& ctx : contexts_)
        ctx->stop();
    for (auto& worker : workers_)
        if (worker.joinable())
            worker.join();
    workers_.clear();
    guards_.clear(); // 线程 join 之后再释放 work
}

void IoContextPool::RunContext(netfw::IoContext& ctx) {
    while (running_.load()) {
        try {
            ctx.run();
            break; // io_context 已请求停止或已排空：不要空转
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "io_context worker caught exception: "
                << e.what()
                << (running_.load() ? ", resuming io_context" : ", pool stopped"));
            if (!running_.load())
                break; // Stop() 与异常竞争：此时应展开栈退出而非恢复运行
            // 恢复 io_context：继续处理剩余 handler 以及之后 post 的任务。
            continue;
        } catch (...) {
            NETFW_LOG(LogLevel::Error, "io_context worker caught unknown exception"
                << (running_.load() ? ", resuming io_context" : ", pool stopped"));
            if (!running_.load())
                break;
            continue;
        }
    }
}

netfw::IoContext& IoContextPool::Next() {
    return *contexts_[NextIndex()];
}

std::size_t IoContextPool::NextIndex() {
    const std::size_t n = contexts_.size();
    std::size_t idx = cursor_.fetch_add(1, std::memory_order_relaxed) % n;
    return idx;
}

netfw::IoContext& IoContextPool::At(std::size_t index) {
    return *contexts_[index % contexts_.size()];
}

} // namespace netfw