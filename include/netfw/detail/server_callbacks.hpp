// netfw/detail/server_callbacks.hpp - 服务端回调集合（内部）
#pragma once

#include "netfw/session.hpp"

#include <functional>
#include <mutex>

namespace netfw {
namespace detail {

// 四个服务端回调 + 一把锁。
// setter 可从任意线程调用；分发路径锁内取快照、锁外调用用户代码，
// 避免持锁执行用户回调（也避免用户回调里重入 setter 死锁）。
class server_callbacks {
public:
    using accept_fn = std::function<void(const session_ptr&)>;
    using connect_fn = std::function<void(const session_ptr&)>;
    using handshake_fn =
        std::function<void(const error_code&, const session_ptr&)>;
    using close_fn =
        std::function<void(const error_code&, const session_ptr&)>;

    struct snapshot {
        accept_fn on_accept;
        handshake_fn on_tls_handshake;
        connect_fn on_connect;
        close_fn on_close;
    };

    void set_on_accept(accept_fn callback) {
        std::lock_guard<std::mutex> lock(mutex_);
        cbs_.on_accept = std::move(callback);
    }

    void set_on_tls_handshake(handshake_fn callback) {
        std::lock_guard<std::mutex> lock(mutex_);
        cbs_.on_tls_handshake = std::move(callback);
    }

    void set_on_connect(connect_fn callback) {
        std::lock_guard<std::mutex> lock(mutex_);
        cbs_.on_connect = std::move(callback);
    }

    void set_on_close(close_fn callback) {
        std::lock_guard<std::mutex> lock(mutex_);
        cbs_.on_close = std::move(callback);
    }

    // 锁内复制一份快照，调用方在锁外使用。
    snapshot get() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return cbs_;
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mutex_);
        cbs_ = {};
    }

private:
    mutable std::mutex mutex_;
    snapshot cbs_;
};

} // namespace detail
} // namespace netfw
