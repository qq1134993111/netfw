// netfw/detail/send_core.hpp - 跨连接复用的异步发送队列（内部）
#pragma once

#include "netfw/compat.hpp"

#include <deque>
#include <functional>
#include <mutex>
#include <string>

namespace netfw {
namespace detail {

// 线程安全的发送队列。生命周期独立于单次连接：Client 创建并持有它，Session
// 每次连接 attach/detach。这样 Client::send() 只碰这把队列锁，不需要再对
// session 的 shared_ptr 做 atomic load。
//
// 队列在连接切换时不会被清空：正在 async_write 的队首必须留到完成回调，
// 换连接后由新的 Session 接着排空。
class send_core {
public:
    // 任意线程：入队。当前没有 attach 的连接时返回 false（消息丢弃）。
    bool enqueue(std::string data);
    bool enqueue(const std::uint8_t* data, std::size_t len);

    // io 线程：连接就绪时绑定 owner 与 kick；断开时解绑。
    // owner 用来区分"是不是本会话发起的写"；kick 在锁外调用，负责把
    // do_write 切回会话自己的 io 线程。
    void attach(const void* owner, std::function<void()> kick);
    void detach(const void* owner);

    // io 线程：取出队首开始写。owner 不是当前连接、或没有消息时返回 nullptr。
    const std::string* begin_write(const void* owner);

    // io 线程：写完成。owner 仍是当前连接且队列还有消息时返回 true（调用方
    // 直接继续 do_write）；否则返回 false，必要时已在锁外触发新连接的 kick。
    bool finish_write(const void* owner);

    // 任意线程：队列是否为空（用于心跳判断是否插队）。
    bool empty() const;

private:
    mutable std::mutex mutex_;
    std::deque<std::string> queue_;
    const void* owner_ = nullptr;
    bool attached_ = false;
    bool writing_ = false;   // 排空在途：kick 已投递或 async_write 正在进行
    bool in_flight_ = false; // 正在等 async_write 的 completion
    std::function<void()> kick_;
};

} // namespace detail
} // namespace netfw
