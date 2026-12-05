// netfw/io_context_pool.hpp - io_context thread pool (design doc 1.1)
#pragma once

#include "netfw/compat.hpp"

#include <atomic>
#include <cstddef>
#include <mutex>
#include <thread>
#include <vector>

namespace netfw {

// A pool of io_context, one worker thread per context. Client/server network
// IO is spread over the pool (round robin) to reuse threads and balance load.
class io_context_pool {
public:
    explicit io_context_pool(std::size_t threads = 0); // 0 -> hardware_concurrency
    ~io_context_pool();

    io_context_pool(const io_context_pool&) = delete;
    io_context_pool& operator=(const io_context_pool&) = delete;

    // Start all worker threads (no-op if already running).
    void start();

    // Stop all io_contexts and join threads. start() may be called again.
    void stop();

    bool running() const { return running_.load(); }

    std::size_t size() const { return contexts_.size(); }

    // Round-robin pick of the next io_context.
    net::io_context& next();
    std::size_t next_index();

    net::io_context& at(std::size_t index);

private:
    std::vector<std::unique_ptr<net::io_context>> contexts_;
    // Work guards keep each io_context alive (run() would otherwise return
    // immediately when no task is pending, killing the worker thread).
#if defined(NETFW_BOOST_ASIO_162)
    std::vector<std::unique_ptr<net::io_context::work>> guards_;
#else
    std::vector<net::executor_work_guard<net::io_context::executor_type>> guards_;
#endif
    std::vector<std::thread> workers_;
    std::atomic<std::size_t> cursor_{0};
    std::atomic<bool> running_{false};
    std::mutex mutex_;
};

} // namespace netfw