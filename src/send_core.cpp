// netfw/detail/send_core.cpp - 跨连接发送队列实现（内部）
#include "netfw/detail/send_core.hpp"

namespace netfw {
namespace detail {

bool send_core::enqueue(std::string data) {
    std::function<void()> kick;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!attached_)
            return false;
        queue_.emplace_back(std::move(data));
        if (!writing_) {
            writing_ = true;
            kick = kick_;
        }
    }
    if (kick)
        kick(); // 锁外执行，避免回调里重入队列锁
    return true;
}

bool send_core::enqueue(const std::uint8_t* data, std::size_t len) {
    return enqueue(std::string(reinterpret_cast<const char*>(data), len));
}

bool send_core::empty() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return queue_.empty();
}

void send_core::attach(const void* owner, std::function<void()> kick) {
    std::function<void()> kick_now;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        // 旧连接没来得及 detach 就被新连接接管：丢掉它的未写消息；正在
        // async_write 的队首仍要留给完成回调。
        if (attached_ && owner_ != owner) {
            if (in_flight_) {
                if (!queue_.empty())
                    queue_.erase(queue_.begin() + 1, queue_.end());
            } else {
                queue_.clear();
                writing_ = false;
            }
        }
        owner_ = owner;
        attached_ = true;
        kick_ = std::move(kick);
        if (!writing_ && !queue_.empty()) {
            writing_ = true;
            kick_now = kick_;
        }
    }
    if (kick_now)
        kick_now();
}

void send_core::detach(const void* owner) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!attached_ || owner_ != owner)
        return;
    attached_ = false;
    owner_ = nullptr;
    kick_ = nullptr;
    if (in_flight_) {
        // 队首正被 async_write 引用，只能留给完成回调弹出；丢弃其后的消息。
        if (!queue_.empty())
            queue_.erase(queue_.begin() + 1, queue_.end());
        // writing_ 保持 true，由完成回调收尾
    } else {
        queue_.clear();
        writing_ = false;
    }
}

const std::string* send_core::begin_write(const void* owner) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!attached_ || owner_ != owner)
        return nullptr; // 旧会话的迟到 kick：不能碰新连接的队列状态
    if (queue_.empty()) {
        writing_ = false;
        return nullptr;
    }
    in_flight_ = true;
    return &queue_.front();
}

bool send_core::finish_write(const void* owner) {
    std::function<void()> kick;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!queue_.empty())
            queue_.pop_front();
        in_flight_ = false;
        if (queue_.empty() || !attached_) {
            writing_ = false;
        } else if (owner_ == owner) {
            return true; // 同一连接：调用方直接继续 do_write
        } else {
            kick = kick_; // 连接已换：交给新会话继续
        }
    }
    if (kick)
        kick();
    return false;
}

} // namespace detail
} // namespace netfw
