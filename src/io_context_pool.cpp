// netfw/io_context_pool.cpp - io_context 线程池实现
#include "netfw/io_context_pool.hpp"

#include "netfw/log.hpp"

#include <algorithm>
#include <exception>

namespace netfw {

io_context_pool::io_context_pool(std::size_t threads) {
    if (threads == 0) {
        threads = std::thread::hardware_concurrency();
        if (threads == 0) threads = 2;
    }
    contexts_.reserve(threads);
    for (std::size_t i = 0; i < threads; ++i)
        contexts_.push_back(std::make_unique<net::io_context>());
}

io_context_pool::~io_context_pool() {
    stop();
}

void io_context_pool::start() {
    std::lock_guard<std::mutex> guard(mutex_);
    if (running_.exchange(true))
        return; // 已在运行
    workers_.clear();
    guards_.clear();
    guards_.reserve(contexts_.size());
    for (std::size_t i = 0; i < contexts_.size(); ++i) {
        net::io_context* ctx = contexts_[i].get();
#if defined(NETFW_BOOST_ASIO_162)
        guards_.push_back(std::make_unique<net::io_context::work>(*ctx));
#else
        guards_.push_back(net::make_work_guard(*ctx));
#endif
    }
    for (std::size_t i = 0; i < contexts_.size(); ++i) {
        net::io_context* ctx = contexts_[i].get();
        workers_.emplace_back([this, ctx] { run_context(*ctx); });
    }
}

void io_context_pool::stop() {
    {
        std::lock_guard<std::mutex> guard(mutex_);
        if (!running_.exchange(false))
            return;
        for (auto& ctx : contexts_)
            ctx->stop();
    }
    for (auto& worker : workers_)
        if (worker.joinable())
            worker.join();
    workers_.clear();
    guards_.clear(); // 线程 join 之后再释放 work
}

void io_context_pool::run_context(net::io_context& ctx) {
    while (running_.load()) {
        try {
            ctx.run();
            break; // io_context 已请求停止或已排空：不要空转
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "io_context worker caught exception: "
                << e.what()
                << (running_.load() ? ", resuming io_context" : ", pool stopped"));
            if (!running_.load())
                break; // stop() 与异常竞争：此时应展开栈退出而非恢复运行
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

net::io_context& io_context_pool::next() {
    return *contexts_[next_index()];
}

std::size_t io_context_pool::next_index() {
    const std::size_t n = contexts_.size();
    std::size_t idx = cursor_.fetch_add(1, std::memory_order_relaxed) % n;
    return idx;
}

net::io_context& io_context_pool::at(std::size_t index) {
    return *contexts_[index % contexts_.size()];
}

} // namespace netfw