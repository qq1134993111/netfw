// netfw/detail/write_pump.hpp - 会话写循环（内部）
#pragma once

#include "netfw/compat.hpp"

#include <functional>
#include <memory>
#include <string>

namespace netfw {
namespace detail {

class Transport;
class SendQueue;

// 写循环：从 SendQueue 取队首、async_write、完成后继续排空。
//
// 线程约定：所有方法只在会话 io 线程上调用。buf_ 是当前在飞消息的缓冲区
// （成员，地址稳定）；handler 持有调用方传入的 keepalive（shared_ptr<
// Session>），保证 asio 操作完成前 Session/transport 不会被销毁。
class WritePump {
public:
    explicit WritePump(std::shared_ptr<SendQueue> queue)
        : queue_(std::move(queue)) {}

    void SetOnError(std::function<void(const error_code&)> callback) {
        on_error_ = std::move(callback);
    }

    // 绑定 transport；owner 是 SendQueue 的 owner key（Session this）。
    void Attach(Transport& transport, const void* owner,
                std::weak_ptr<void> alive);

    // 断开 transport（在飞消息的 buffer 仍保留到 completion）。
    void Detach();

    // 排空发送队列；keepalive 会被移进挂起的写操作。
    void Write(std::shared_ptr<void> keepalive);

private:
    std::shared_ptr<SendQueue> queue_;
    Transport* transport_ = nullptr;
    const void* owner_ = nullptr;
    std::weak_ptr<void> alive_;
    std::string buf_;
    std::function<void(const error_code&)> on_error_;
};

} // namespace detail
} // namespace netfw
