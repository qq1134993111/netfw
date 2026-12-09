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
// 线程约定：set_* 配置在 Start() 前设置；Start()/Stop() 及所有回调只在
// 会话 io 线程上执行。异步 handler 捕获 weak owner：会话析构后迟到的
// 回调安全地变成 no-op。
class ReadLoop {
public:
    // 交付数据，返回消费字节数（语义同 Session::on_data）。
    using data_fn =
        std::function<std::int32_t(const std::uint8_t*, std::size_t)>;
    // 需要关闭会话（错误/解码失败）。
    using close_fn = std::function<void(const error_code&)>;
    // 读到数据（用于接收超时计时重置）。
    using activity_fn = std::function<void()>;

    ReadLoop();

    void SetDataHandler(data_fn handler) { data_ = std::move(handler); }
    void SetCloseHandler(close_fn handler) { close_ = std::move(handler); }
    void SetActivityHandler(activity_fn handler) {
        activity_ = std::move(handler);
    }

    void SetMatcher(matcher_fn matcher) { matcher_ = std::move(matcher); }
    void SetReadChunk(std::size_t bytes) noexcept {
        read_chunk_.store(bytes, std::memory_order_relaxed);
    }
    std::size_t ReadChunk() const noexcept {
        return read_chunk_.load(std::memory_order_relaxed);
    }
    void SetShrinkPolicy(std::size_t Threshold, int BelowCount) noexcept {
        shrink_.Configure(Threshold, BelowCount);
    }

    // io 线程：绑定 transport 并开始读循环。keepalive 会被移进每个挂起的
    // 读操作（asio 的 SSL 操作在完成前引用 stream，必须由它保活会话）。
    void Start(Transport& transport, std::shared_ptr<void> keepalive,
               std::uint64_t session_id);
    // io 线程：停止循环并断开 transport；迟到的 handler 会因 weak 失效而
    // 变成 no-op。
    void Stop();

private:
    void DoRead(std::shared_ptr<void> keepalive);
    void OnReadSomeDone(const error_code& ec, std::size_t n,
                           std::shared_ptr<void> keepalive);
    void OnReadUntilDone(const error_code& ec, std::size_t matched,
                            std::shared_ptr<void> keepalive);
    void Deliver(const std::uint8_t* ptr, std::size_t len,
                 std::shared_ptr<void> keepalive);
    void MaybeShrink(std::size_t delivered);

    Transport* transport_ = nullptr;
    std::unique_ptr<streambuf> buf_;
    std::atomic<std::size_t> read_chunk_;
    matcher_fn matcher_;
    data_fn data_;
    close_fn close_;
    activity_fn activity_;
    ShrinkPolicy shrink_;
    std::uint64_t session_id_ = 0;
    bool started_ = false;
};

} // namespace detail
} // namespace netfw
