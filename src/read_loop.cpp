// netfw/detail/read_loop.cpp - 会话读取/解码循环实现（内部）
#include "netfw/detail/read_loop.hpp"

#include "netfw/detail/transport.hpp"
#include "netfw/log.hpp"

#include <limits>
#include <utility>

namespace netfw {
namespace detail {

namespace {

// 包模式下单个包的上限：无分隔符的对端不能无限撑大 streambuf，超过就关闭
// 会话（message_size）。这是"单包"上限，不是缓冲区总量。
constexpr std::size_t kMaxPacketBytes = 16 * 1024 * 1024; // 16 MiB

} // namespace

read_loop::read_loop() : read_chunk_(kDefaultReadChunk) {}

void read_loop::start(Transport& transport, std::shared_ptr<void> keepalive,
                      std::uint64_t session_id) {
    transport_ = &transport;
    session_id_ = session_id;
    started_ = true;
    if (!buf_)
        buf_ = std::make_unique<streambuf>();
    do_read(std::move(keepalive));
}

void read_loop::stop() {
    started_ = false;
    transport_ = nullptr;
}

void read_loop::do_read(std::shared_ptr<void> keepalive) {
    if (!started_ || !transport_)
        return;

    // handler 持有 keepalive（shared_ptr<Session>）：asio 的 SSL 读操作在
    // 完成前引用 stream，必须靠它把 Session/transport 保活到操作结束；
    // 只捕获 weak 会在 close 后让 Session 先析构，留下悬空的操作对象。
    if (matcher_) {
        transport_->async_read_until(*buf_, matcher_,
            [this, keep = keepalive](const error_code& ec, std::size_t n) {
                on_read_until_done(ec, n, keep);
            });
    } else {
        transport_->async_read_some(*buf_,
            [this, keep = std::move(keepalive)](const error_code& ec,
                                                std::size_t n) {
                on_read_some_done(ec, n, keep);
            });
    }
}

void read_loop::on_read_some_done(const error_code& ec, std::size_t n,
                                  std::shared_ptr<void> keepalive) {
    if (!started_)
        return;
    if (ec) {
        if (ec == net::error::operation_aborted)
            return; // 关闭过程中被取消
        NETFW_LOG(LogLevel::Warn, "session " << session_id_
            << " read error: " << ec.message());
        if (close_)
            close_(ec);
        return;
    }
    if (n == 0) {
        if (close_)
            close_(net::error::eof);
        return;
    }
    // async_read_some 不会自动 commit；把刚读到的字节移入 get 区。
    buf_->commit(n);
    if (activity_)
        activity_();

    const std::size_t len = buf_->size();
    if (len > static_cast<std::size_t>(std::numeric_limits<std::int32_t>::max())) {
        NETFW_LOG(LogLevel::Error, "session " << session_id_
            << " buffered data exceeds int32 limit (" << len << " bytes), "
            << "closing");
        if (close_)
            close_(net::error::message_size);
        return;
    }

    auto bufs = buf_->data();
    const std::uint8_t* ptr =
        net::buffer_cast<const std::uint8_t*>(bufs);
    deliver(ptr, len, std::move(keepalive));
}

void read_loop::on_read_until_done(const error_code& ec, std::size_t matched,
                                   std::shared_ptr<void> keepalive) {
    if (!started_)
        return;
    if (ec) {
        if (ec == net::error::operation_aborted)
            return;
        if (ec == net::error::not_found) {
            NETFW_LOG(LogLevel::Error, "session " << session_id_
                << " matcher overflow: no complete packet within buffer limit");
            if (close_)
                close_(ec);
            return;
        }
        NETFW_LOG(LogLevel::Warn, "session " << session_id_
            << " read error: " << ec.message());
        if (close_)
            close_(ec);
        return;
    }
    if (matched == 0) {
        if (close_)
            close_(net::error::eof);
        return;
    }
    if (activity_)
        activity_();

    // matched 来自 asio，ptr 指向 get 区起点；钳制到 buf->size()，避免
    // 上一轮残留/短消费时 [ptr, ptr+matched) 越过已提交字节读到未初始化内存。
    const std::size_t avail = buf_->size();
    if (matched > avail) {
        NETFW_LOG(LogLevel::Warn, "session " << session_id_
            << " read_until matched " << matched << " > buffered " << avail
            << ", clamping (possible desync)");
        matched = avail;
    }
    if (matched > kMaxPacketBytes) {
        NETFW_LOG(LogLevel::Error, "session " << session_id_
            << " packet exceeds limit (" << matched << " > " << kMaxPacketBytes
            << "), closing");
        if (close_)
            close_(net::error::message_size);
        return;
    }

    auto bufs = buf_->data();
    const std::uint8_t* ptr =
        net::buffer_cast<const std::uint8_t*>(bufs);
    deliver(ptr, matched, std::move(keepalive));
}

void read_loop::deliver(const std::uint8_t* ptr, std::size_t len,
                        std::shared_ptr<void> keepalive) {
    std::int32_t ret;
    if (data_) {
        try {
            ret = data_(ptr, len);
        } catch (const std::exception& e) {
            NETFW_LOG(LogLevel::Error, "session " << session_id_
                << " on_data threw: " << e.what());
            ret = -1;
        } catch (...) {
            ret = -1;
        }
    } else {
        ret = static_cast<std::int32_t>(len);
    }

    if (ret < 0) {
        NETFW_LOG(LogLevel::Warn, "session " << session_id_
            << " closed by decode error (on_data < 0)");
        if (close_)
            close_(net::error::invalid_argument);
        return;
    }

    const std::size_t consume_n =
        ret > 0 ? std::min<std::size_t>(static_cast<std::size_t>(ret), len) : 0;
    if (consume_n > 0)
        buf_->consume(consume_n);
    maybe_shrink(len);

    // on_data 返回 0（半包）时不消费、保留 get 区数据，立刻继续读：
    // async_read_some 只在内核收到新字节时才完成，对端没有新数据就挂起，
    // 不会忙循环。
    do_read(std::move(keepalive));
}

void read_loop::maybe_shrink(std::size_t delivered) {
    if (!shrink_.observe(delivered))
        return;
    if (!buf_ || buf_->size() != 0)
        return; // 还有残留数据；保留分配
    const std::size_t old_capacity = buf_->capacity();
    buf_ = std::make_unique<streambuf>();
    NETFW_LOG(LogLevel::Info, "session " << session_id_
        << " streambuf shrunk: shrink_threshold=" << shrink_.threshold()
        << ", shrink_below_count=" << shrink_.below_count()
        << ", capacity " << old_capacity << " -> " << buf_->capacity()
        << " bytes");
}

} // namespace detail
} // namespace netfw
