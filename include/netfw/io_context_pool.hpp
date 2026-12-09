// netfw/io_context_pool.hpp - IO 上下文线程池（设计文档 1.1）
#pragma once

#include "netfw/compat.hpp"

#include <atomic>
#include <cstddef>
#include <mutex>
#include <thread>
#include <vector>

namespace netfw {

// io_context 池，每个 io_context 配一个工作线程。客户端/服务端网络 IO 以
// 轮询（round robin）方式分散到池中，复用线程并均衡负载。
//
// 不变量：每个 io_context 在其整个生命周期内只被恰好一个工作线程 run()。
// Session 依赖这一点：会话的所有异步工作都绑定在同一个 io_context 上，
// asio 在运行线程上派发 completion handler，从而在没有 strand 的情况下
// 串行化了会话的内部状态。如果将来从多个线程 run 同一个 io_context
// （或添加第二次 run() 调用），Session 的无锁状态假设就会被打破——
// 届时必须重新引入会话级串行化（strand 或 mutex）。
class IoContextPool {
public:
    explicit IoContextPool(std::size_t threads = 0); // 0 -> hardware_concurrency
    ~IoContextPool();

    IoContextPool(const IoContextPool&) = delete;
    IoContextPool& operator=(const IoContextPool&) = delete;

    // 启动全部工作线程（已在运行则不做任何事）。
    void Start();

    // 停止全部 io_context 并 join 线程。可以再次调用 Start()。
    void Stop();

    bool Running() const { return running_.load(); }

    std::size_t Size() const { return contexts_.size(); }

    // 轮询选取下一个 io_context。
    netfw::IoContext& Next();
    std::size_t NextIndex();

    netfw::IoContext& At(std::size_t index);

private:
    // 池内 io_context 的包装：把 execution_context 的 protected
    // shutdown() / destroy() 提升为 public，供 ~IoContextPool 做两阶段
    // 销毁（见 io_context_pool.cpp）。直接按容器顺序逐个析构 io_context 是
    // 不安全的：~io_context 是"shutdown（销毁队列中的 handler）+ destroy
    // （释放 service）"，而队列里的 handler 可能持有 Server/Client 在析构时
    // post 出来的清理任务（acceptor、定时器、resolver、会话）——那些 asio
    // 对象可能属于另一个已经被销毁的上下文，析构时就会访问已释放的 service。
#if defined(NETFW_BOOST_ASIO_162)
    // Boost 1.62 的 io_service 是单体类，没有 execution_context 的
    // shutdown()/destroy()；析构顺序由 io_service 自己处理。
    class PoolContext : public netfw::IoContext {};
#else
    class PoolContext : public netfw::IoContext {
    public:
        using netfw::IoContext::shutdown;
        using netfw::IoContext::destroy;
    };
#endif

    // 在调用方（工作线程）上运行一个 io_context。asio 通常会把异常拦在
    // completion handler 内部（io_context::catch_and_dispatch 会在 run()
    // 调用点重新抛出），因此 run() 在这里可能抛异常。捕获并记录日志，
    // 避免单个坏 handler 终止整个进程，然后继续运行——除非在展开栈期间
    // 池已被停止。
    void RunContext(netfw::IoContext& ctx);

    std::vector<std::unique_ptr<PoolContext>> contexts_;
    // work guard 保持每个 io_context 存活（否则没有待处理任务时 run()
    // 会立即返回，工作线程随之退出）。
#if defined(NETFW_BOOST_ASIO_162)
    std::vector<std::unique_ptr<netfw::IoContext::work>> guards_;
#else
    std::vector<net::executor_work_guard<netfw::IoContext::executor_type>> guards_;
#endif
    std::vector<std::thread> workers_;
    std::atomic<std::size_t> cursor_{0};
    std::atomic<bool> running_{false};
    std::mutex mutex_;
};

} // namespace netfw