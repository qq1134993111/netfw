// netfw/detail/write_pump.cpp - 会话写循环实现（内部）
#include "netfw/detail/write_pump.hpp"

#include "netfw/detail/send_queue.hpp"
#include "netfw/detail/transport.hpp"

#include <utility>

namespace netfw {
namespace detail {

void WritePump::Attach(Transport& transport, const void* owner,
                        std::weak_ptr<void> alive) {
    transport_ = &transport;
    owner_ = owner;
    alive_ = std::move(alive);
}

void WritePump::Detach() {
    transport_ = nullptr;
    owner_ = nullptr;
    alive_.reset();
}

void WritePump::Write(std::shared_ptr<void> keepalive) {
    if (!transport_)
        return;
    // 把队首 move 到 buf_ 并从队列移除：完成回调里不再需要队列锁。
    // buf_ 是成员、地址稳定，asio 的 async_write 可以一直引用它。
    if (!queue_->TakeFront(owner_, buf_))
        return;

    transport_->AsyncWrite(
        net::const_buffer(buf_.data(), buf_.size()),
        [this, keep = std::move(keepalive)](const error_code& ec) {
            if (ec && ec != net::error::operation_aborted) {
                if (on_error_)
                    on_error_(ec);
                return;
            }
            Write(std::move(keep)); // 继续排空；detach 后这里会安全返回
        });
}

} // namespace detail
} // namespace netfw
