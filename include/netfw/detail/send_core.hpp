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
// 消息一旦被 take_front 取走就离开队列（在飞缓冲区由会话自己持有），所以
// 连接切换时队列里只有未写消息，detach 可以无条件清空。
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

    // io 线程：把队首 move 到 out 并从队列移除。owner 不是当前连接、或
    // 没有消息时返回 false。
    bool take_front(const void* owner, std::string& out);

    // 任意线程：队列是否为空（用于心跳判断是否插队）。
    bool empty() const;

private:
    mutable std::mutex mutex_;
    std::deque<std::string> queue_;
    const void* owner_ = nullptr;
    bool attached_ = false;
    bool writing_ = false; // 排空在途：kick 已投递或 async_write 正在进行
    std::function<void()> kick_;
};

} // namespace detail
} // namespace netfw
