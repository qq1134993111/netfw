// netfw/detail/reconnect_timer.cpp - 客户端重连等待定时器实现（内部）
#include "netfw/detail/reconnect_timer.hpp"

#include <utility>

namespace netfw {
namespace detail {

bool reconnect_timer::start(net::io_context& io, int wait_ms,
                            std::weak_ptr<void> owner) {
    if (wait_ms < 0)
        wait_ms = 0; // 负间隔（配置错误）按立即重连处理
    return timer_.arm(
        io, wait_ms, [this, owner = std::move(owner)](const error_code& ec) {
            if (ec)
                return; // 已取消 / 客户端已析构
            // 保存 lock 结果：临时 shared_ptr 在 if 条件结束后就析构。
            if (auto keep = owner.lock()) {
                if (on_timeout_)
                    on_timeout_();
            }
        });
}

} // namespace detail
} // namespace netfw
