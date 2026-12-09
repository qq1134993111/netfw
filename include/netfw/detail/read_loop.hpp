// netfw/detail/read_loop.hpp - 会话读取/解码循环（内部）
#pragma once

#include "netfw/compat.hpp"
#include "netfw/detail/shrink_policy.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>

namespace netfw {

namespace detail {

class Transport;

// 读循环：streambuf 管理、stream/包模式、解码交付、半包保留、单包上限、
// 缓冲区收缩。
//
// 线程约定：set_* 配置在 start() 前设置；start()/stop() 及所有回调只在
// 会话 io 线程上执行。异步 handler 捕获 weak owner：会话析构后迟到的
// 回调安全地变成 no-op。
class read_loop {
public:
    // 交付数据，返回消费字节数（语义同 Session::on_data）。
    using data_fn =
        std::function<std::int32_t(const std::uint8_t*, std::size_t)>;
    // 需要关闭会话（错误/解码失败）。
    using close_fn = std::function<void(const error_code&)>;
    // 读到数据（用于接收超时计时重置）。
    using activity_fn = std::function<void()>;

    read_loop();

    void set_data_handler(data_fn handler) { data_ = std::move(handler); }
    void set_close_handler(close_fn handler) { close_ = std::move(handler); }
    void set_activity_handler(activity_fn handler) {
        activity_ = std::move(handler);
    }

    void set_matcher(matcher_fn matcher) { matcher_ = std::move(matcher); }
    void set_read_chunk(std::size_t bytes) noexcept {
        read_chunk_.store(bytes, std::memory_order_relaxed);
    }
    std::size_t read_chunk() const noexcept {
        return read_chunk_.load(std::memory_order_relaxed);
    }
    void set_shrink_policy(std::size_t threshold, int below_count) noexcept {
        shrink_.configure(threshold, below_count);
    }

    // io 线程：绑定 transport 并开始读循环。keepalive 会被移进每个挂起的
    // 读操作（asio 的 SSL 操作在完成前引用 stream，必须由它保活会话）。
    void start(Transport& transport, std::shared_ptr<void> keepalive,
               std::uint64_t session_id);
    // io 线程：停止循环并断开 transport；迟到的 handler 会因 weak 失效而
    // 变成 no-op。
    void stop();

private:
    void do_read(std::shared_ptr<void> keepalive);
    void on_read_some_done(const error_code& ec, std::size_t n,
                           std::shared_ptr<void> keepalive);
    void on_read_until_done(const error_code& ec, std::size_t matched,
                            std::shared_ptr<void> keepalive);
    void deliver(const std::uint8_t* ptr, std::size_t len,
                 std::shared_ptr<void> keepalive);
    void maybe_shrink(std::size_t delivered);

    Transport* transport_ = nullptr;
    std::unique_ptr<streambuf> buf_;
    std::atomic<std::size_t> read_chunk_;
    matcher_fn matcher_;
    data_fn data_;
    close_fn close_;
    activity_fn activity_;
    shrink_policy shrink_;
    std::uint64_t session_id_ = 0;
    bool started_ = false;
};

} // namespace detail
} // namespace netfw
