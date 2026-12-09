// netfw/detail/send_queue.cpp - 跨连接发送队列实现（内部）
#include "netfw/detail/send_queue.hpp"

namespace netfw {
namespace detail {

bool send_queue::enqueue(std::string data) {
    std::unique_lock<std::mutex> lock(mutex_);
    if (!attached_)
        return false;
    queue_.emplace_back(std::move(data));
    if (writing_)
        return true; // 已有排空在途，不需要 kick

    writing_ = true;
    // 锁内复制一份 kick，锁外调用：kick 可能就地 dispatch 到 do_write，
    // 而 do_write 会再次进入本锁，不能在持锁时调用。
    const std::function<void()> kick = kick_;
    lock.unlock();

    if (kick)
        kick();
    return true;
}

bool send_queue::enqueue(const void* data, std::size_t len) {
    return enqueue(std::string(reinterpret_cast<const char*>(data), len));
}

bool send_queue::empty() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return queue_.empty();
}

void send_queue::attach(const void* owner, std::function<void()> kick) {
    std::unique_lock<std::mutex> lock(mutex_);
    // 旧连接没来得及 detach 就被新连接接管：它的未写消息直接丢弃
    //（在飞的那条不在队列里，由旧会话自己的 handler 持有）。
    if (attached_ && owner_ != owner) {
        queue_.clear();
        writing_ = false;
    }
    owner_ = owner;
    attached_ = true;
    kick_ = std::move(kick);
    if (writing_ || queue_.empty())
        return; // 没有需要立即排空的消息

    writing_ = true;
    // 同 enqueue：锁内复制一份，锁外调用（kick 可能重入队列锁）。
    const std::function<void()> kick_now = kick_;
    lock.unlock();

    if (kick_now)
        kick_now();
}

void send_queue::detach(const void* owner) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!attached_ || owner_ != owner)
        return;
    attached_ = false;
    owner_ = nullptr;
    kick_ = nullptr;
    // 在飞消息不在队列里（已被 take_front 取走），这里可以放心清空。
    queue_.clear();
    writing_ = false;
}

bool send_queue::take_front(const void* owner, std::string& out) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!attached_ || owner_ != owner)
        return false; // 旧会话的迟到 kick：不能碰新连接的队列状态
    if (queue_.empty()) {
        writing_ = false;
        return false;
    }
    out = std::move(queue_.front());
    queue_.pop_front();
    return true; // writing_ 保持 true，直到下一次队列为空
}

} // namespace detail
} // namespace netfw
