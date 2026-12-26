#pragma once

#include "asio_compat.hpp"
#include "component_read_shrink.hpp"
#include "allocator.hpp"
#include "../error.hpp"
#include "../log.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <utility>

namespace netfw
{
namespace detail
{

inline constexpr std::size_t kDefaultReadChunkBytes = 8192;

// 读缓冲默认上限（4 MiB）：流模式下 OnData 可以返回 0 表示"等更多数据"，
// 若没有上界，未认证对端持续灌入字节即可稳定耗尽内存。可由
// SetMaxReadBufferBytes 调整（0 表示不限制，不推荐）。
inline constexpr std::size_t kDefaultMaxReadBufferBytes = 4 * 1024 * 1024;

// 单次 prepare 的硬上限：即使调用方把 SetReadChunk 配得很大，DoRead 也只会
// 在 max_read_buffer_bytes_ 内裁剪预算；这里再夹一道，让配置值本身可预测。
inline constexpr std::size_t kMaxReadChunkBytes = 4 * 1024 * 1024;

// OnData 的消费计数是 std::int32_t，而交付长度是 std::size_t。统一在边界做
// 检查：超限时返回 -1（协议错误），避免出现实现定义的窄化/回绕值流入
// recv_buf_->consume() 与读状态机。
inline std::int32_t DeliveredLengthToConsumed(std::size_t len) noexcept
{
    if (len > static_cast<std::size_t>((std::numeric_limits<std::int32_t>::max)()))
    {
        return -1;
    }
    return static_cast<std::int32_t>(len);
}

// 按完整分隔符（例如 "\r\n\r\n"）切包的 match condition，供读组件与客户端复用。
// 空分隔符返回空条件，表示回退到流模式。
inline BuffersMatchCondition MakeDelimiterMatchCondition(std::string delimiter)
{
    if (delimiter.empty())
    {
        return nullptr;
    }
    return [delimiter = std::move(delimiter)](BuffersConstIter begin,
                                              BuffersConstIter end) -> BuffersMatchResult {
        auto found = std::search(begin, end, delimiter.begin(), delimiter.end());
        if (found != end)
        {
            return {found + delimiter.size(), true};
        }
        // 未匹配时保留可能是分隔符前缀的后缀，遵循 Asio 的
        // pair<iterator,bool> 部分匹配语义，避免跨块分隔符漏检。
        const std::size_t max_keep =
            (std::min)(delimiter.size() - 1, static_cast<std::size_t>(end - begin));
        for (std::size_t keep = max_keep; keep > 0; --keep)
        {
            if (std::equal(delimiter.begin(), delimiter.begin() + keep,
                           end - static_cast<std::ptrdiff_t>(keep)))
            {
                return {end - static_cast<std::ptrdiff_t>(keep), false};
            }
        }
        return {end, false};
    };
}

// CRTP 读组件：
// 流模式使用 async_read_some；包模式使用 async_read_until + match_condition。
// 所有回调都在连接 strand 上执行，streambuf 的指针与容量不会在异步读
// 尚未完成时被收缩替换。
template <typename Derived>
class ReadComponent : public ReadBufferShrinkPolicy<Derived>
{
public:
    using MatchResult = BuffersMatchResult;
    using MatchCondition = BuffersMatchCondition;

    // 设置包模式匹配条件；参数与返回值语义见 detail::BuffersMatchCondition 注释。
    // 传入空条件等价于 ClearMatchCondition（回退到流模式）。
    void SetMatchCondition(MatchCondition condition)
    {
        match_condition_ = std::move(condition);
        packet_mode_.store(static_cast<bool>(match_condition_), std::memory_order_release);
    }

    // 便捷匹配器：按完整分隔符（例如 "\r\n\r\n"）切包。
    void SetDelimiter(std::string delimiter)
    {
        if (delimiter.empty())
        {
            ClearMatchCondition();
            return;
        }
        SetMatchCondition(MakeDelimiterMatchCondition(std::move(delimiter)));
    }

    void ClearMatchCondition()
    {
        match_condition_ = nullptr;
        packet_mode_.store(false, std::memory_order_release);
    }

    // 读缓冲收缩仅在包模式下生效：完整包交付后，若缓冲区大小曾达到阈值、
    // 随后连续 streak 次交付前的缓冲量都低于阈值，则重建 streambuf。
    // threshold 为 0 或 streak 为 0 时关闭收缩；流模式当前不做缓冲收缩。
    void SetShrinkPolicy(std::size_t threshold_bytes, std::size_t streak_count)
    {
        this->SetPolicy(threshold_bytes, streak_count);
    }

    // 单次 async_read_some 预留的缓冲区大小；0 被忽略，超过 kMaxReadChunkBytes
    // 的值夹到上限，避免本地配置失误造成每次连接的大额分配。
    void SetReadChunk(std::size_t bytes) noexcept
    {
        if (bytes > 0)
        {
            read_chunk_bytes_ = (std::min)(bytes, kMaxReadChunkBytes);
        }
    }

    std::size_t GetReadChunk() const noexcept
    {
        return read_chunk_bytes_;
    }

    // 读缓冲上限，流模式与包模式共用；0 表示不限制。
    // 达到上限时不再预留新的读缓冲，并按协议错误关闭连接。
    void SetMaxReadBufferBytes(std::size_t bytes) noexcept
    {
        max_read_buffer_bytes_ = bytes;
    }

    std::size_t GetMaxReadBufferBytes() const noexcept
    {
        return max_read_buffer_bytes_;
    }

    void StartRead()
    {
        if (read_active_.exchange(true, std::memory_order_acq_rel))
        {
            return;
        }
        DoRead();
    }

    void StopRead() noexcept
    {
        read_active_.store(false, std::memory_order_release);
    }

    std::size_t GetBufferedReadBytes() const noexcept
    {
        return buffered_read_bytes_.load(std::memory_order_acquire);
    }

    std::size_t GetReadShrinkCount() const noexcept
    {
        return this->GetShrinkCount();
    }

    bool IsPacketMode() const noexcept
    {
        return packet_mode_.load(std::memory_order_acquire);
    }

protected:
    ReadComponent() = default;
    ~ReadComponent() = default;

private:
    void DoRead()
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (!read_active_.load(std::memory_order_acquire) || !derived.IsReadable())
        {
            return;
        }

        auto self = derived.shared_from_this();
        if (!recv_buf_)
        {
            recv_buf_ = std::make_unique<ReceiveBuffer>();
        }
        if (!packet_mode_)
        {
            const std::size_t buffered = recv_buf_->size();
            if (max_read_buffer_bytes_ != 0 && buffered >= max_read_buffer_bytes_)
            {
                // OnData 一直不消费：不再预留缓冲，直接终止读循环并关闭连接。
                const std::string reason =
                    "stream read buffer limit reached before prepare: buffered=" +
                    std::to_string(buffered) + ", limit=" +
                    std::to_string(max_read_buffer_bytes_);
                NETFW_LOG_WARN(derived.GetLogSink(),
                               std::string("ReadComponent protocol error: ") + reason);
                FailReadOnProtocolError();
                return;
            }
            // 单次 prepare 也不得越过上限，避免 SetReadChunk 配得过大时
            // 一次性分配超额内存（即使 OnData 会消费）。
            const std::size_t budget =
                max_read_buffer_bytes_ == 0
                    ? read_chunk_bytes_
                    : (std::min)(read_chunk_bytes_,
                                 max_read_buffer_bytes_ - buffered);
            auto target = recv_buf_->prepare(budget);
            derived.Stream().async_read_some(
                target,
                BindToStrand(
                    derived.Strand(),
                    MakeAllocHandler(
                        [self](const ErrorCode& ec, std::size_t bytes) {
                            self->HandleSomeRead(ec, bytes);
                        })));
        }
        else
        {
            AsyncReadUntilMatch(
                derived.Stream(), *recv_buf_, match_condition_,
                BindToStrand(
                    derived.Strand(),
                    MakeAllocHandler(
                        [self](const ErrorCode& ec, std::size_t bytes) {
                            self->HandleUntilRead(ec, bytes);
                        })));
        }
    }

    void HandleSomeRead(const ErrorCode& ec, std::size_t bytes)
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (!read_active_.load(std::memory_order_acquire) || !derived.IsReadable())
        {
            return;
        }
        if (ec)
        {
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent stream read error: ") + ec.message());
            FailReadOnProtocolError(ec);
            return;
        }
        // commit 只推进 streambuf 指针，不分配内存，也不会抛异常。
        recv_buf_->commit(bytes);
        buffered_read_bytes_.store(recv_buf_->size(),
                                   std::memory_order_release);
        if (max_read_buffer_bytes_ != 0 &&
            recv_buf_->size() > max_read_buffer_bytes_)
        {
            const std::string reason =
                "stream read buffer limit exceeded after read: buffered=" +
                std::to_string(recv_buf_->size()) + ", limit=" +
                std::to_string(max_read_buffer_bytes_);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }
        if (bytes > 0)
        {
            derived.ResetReadTimeout();
        }
        ProcessBufferedStream();
    }

    void HandleUntilRead(const ErrorCode& ec, std::size_t bytes)
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (!read_active_.load(std::memory_order_acquire) || !derived.IsReadable())
        {
            return;
        }
        if (ec)
        {
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent packet read error: ") + ec.message());
            FailReadOnProtocolError(ec);
            return;
        }
        if (bytes > 0)
        {
            derived.ResetReadTimeout();
        }
        if (!recv_buf_ || !match_condition_)
        {
            NETFW_LOG_WARN(derived.GetLogSink(),
                           "ReadComponent protocol error: packet read state missing receive buffer or match condition");
            FailReadOnProtocolError();
            return;
        }
        if (max_read_buffer_bytes_ != 0 &&
            recv_buf_->size() > max_read_buffer_bytes_)
        {
            // 自定义 match_condition 可以长时间不匹配，交付前先兜住缓冲上界。
            const std::string reason =
                "packet read buffer limit exceeded before delivery: buffered=" +
                std::to_string(recv_buf_->size()) + ", limit=" +
                std::to_string(max_read_buffer_bytes_);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }

        // async_read_until 的 bytes 是匹配条件实际消费到的位置
        // （从 streambuf 当前输入序列开头算起），即首个完整包的字节数；
        // recv_buf_->size() 可能还包含本次读完但属于后续包的数据。
        const std::size_t matched = bytes;
        if (matched == 0 || matched > recv_buf_->size())
        {
            // 零长度包（如匹配条件返回 {begin, true} 且 begin 为缓冲区开头）
            // 或非法长度：按解包失败关闭连接。
            const std::string reason =
                "packet read matched invalid length: matched=" +
                std::to_string(matched) + ", buffered=" +
                std::to_string(recv_buf_->size());
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }
        ProcessBufferedPacket(matched);
    }

    // 流模式：把当前缓冲中全部可用字节一次性交给 OnData；剩余字节留在
    // recv_buf_ 中，等下一次 socket 读取后再与新字节一起交付（业务侧自行解包）。
    // 流模式不做读缓冲收缩。
    void ProcessBufferedStream()
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (!read_active_.load(std::memory_order_acquire) || !derived.IsReadable())
        {
            return;
        }
        if (!recv_buf_ || recv_buf_->size() == 0)
        {
            ContinueReading();
            return;
        }

        const std::size_t available = recv_buf_->size();
        const std::int32_t consumed = DeliverBuffered(available);
        if (consumed < 0 || static_cast<std::size_t>(consumed) > available)
        {
            const std::string reason =
                "stream OnData returned invalid consumption: consumed=" +
                std::to_string(consumed) + ", delivered=" +
                std::to_string(available);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }
        if (consumed == 0)
        {
            // 流模式保留数据，等下一次 socket 读取后与新数据一起交付。
            ContinueReading();
            return;
        }

        recv_buf_->consume(static_cast<std::size_t>(consumed));
        buffered_read_bytes_.store(recv_buf_->size(),
                                   std::memory_order_release);
        ContinueReading();
    }

    // 包模式：一次交付一个完整包（ready_bytes 为匹配条件实际消费到的位置，
    // 从 recv_buf_ 输入序列开头算起）。剩余字节可能已经包含下一包，
    // 投递到 strand 队尾后再继续匹配/读取。
    void ProcessBufferedPacket(std::size_t ready_bytes)
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (!read_active_.load(std::memory_order_acquire) || !derived.IsReadable())
        {
            return;
        }
        if (ready_bytes == 0)
        {
            // 零长度包没有可交付的数据，直接按解包失败关闭，不调用 OnData。
            NETFW_LOG_WARN(derived.GetLogSink(),
                           "ReadComponent protocol error: packet read got a zero-length packet");
            FailReadOnProtocolError();
            return;
        }
        if (!recv_buf_ || recv_buf_->size() == 0)
        {
            ContinueReading();
            return;
        }

        const std::size_t available = recv_buf_->size();
        const std::size_t deliver = (std::min)(ready_bytes, available);
        const std::int32_t consumed = DeliverBuffered(deliver);
        // 只有包模式统计收缩水位：完整包交付后按策略重建缓冲区。
        this->Track(available);
        // 包模式必须整包消费：返回 0 或部分消费会把同一包的尾部重新匹配为新包。
        if (consumed <= 0 || static_cast<std::size_t>(consumed) != deliver)
        {
            const std::string reason =
                "packet OnData must consume the whole packet: consumed=" +
                std::to_string(consumed) + ", delivered=" +
                std::to_string(deliver);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }

        recv_buf_->consume(static_cast<std::size_t>(consumed));
        buffered_read_bytes_.store(recv_buf_->size(),
                                   std::memory_order_release);
        if (this->ShrinkBufferIfNeeded(recv_buf_))
        {
            buffered_read_bytes_.store(recv_buf_->size(),
                                       std::memory_order_release);
        }
        // 继续处理剩余数据或发起下一次读取：当前已在 strand 上，直接续读。
        // 若缓冲区里仍有完整包，async_read_until 不会同步回调，而是把完成
        // 投递回 io_context，因此这里不会形成同步递归。
        ContinueReading();
    }

    // 调用业务 OnData 回调；回调抛异常按 -1（错误）处理。
    // deliver 为本次交付字节数，data 指向 recv_buf_ 输入序列起始处。
    std::int32_t DeliverBuffered(std::size_t deliver)
    {
        // 消费计数为 int32，交付长度超出可表示范围时直接按协议错误关闭，
        // 不让任何 InvokeDataCallback 看到会被窄化的 len。
        if (deliver > static_cast<std::size_t>(
                          (std::numeric_limits<std::int32_t>::max)()))
        {
            return -1;
        }
        Derived& derived = *static_cast<Derived*>(this);
        const std::uint8_t* data = nullptr;
        if (deliver > 0)
        {
            BuffersConstIter begin = netfw::asio::buffers_begin(recv_buf_->data());
            data = reinterpret_cast<const std::uint8_t*>(std::addressof(*begin));
        }

        std::int32_t consumed = -1;
        try
        {
            consumed = derived.InvokeDataCallback(data, deliver);
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(derived.GetLogSink(),
                            std::string("OnData callback threw: ") + error.what());
            consumed = -1;
        }
        catch (...)
        {
            NETFW_LOG_ERROR(derived.GetLogSink(),
                            "OnData callback threw unknown exception");
            consumed = -1;
        }
        return consumed;
    }

    // 读/协议错误统一出口：停止读循环并按 ec 进入连接错误关闭流程。
    // 调用方在调用前以 WARN 记录原因；本函数自身不写日志。
    // 协议错误的默认错误码仍为 fault；异步读错误可直接传入读取到的 ec。
    void FailReadOnProtocolError(
        const ErrorCode& ec = MakeErrorCode(netfw::asio::error::fault))
    {
        read_active_.store(false, std::memory_order_release);
        static_cast<Derived*>(this)->HandleReadError(ec);
    }

    // 当前已在 strand 上，直接发起下一次异步读；对象已关闭或停止读时退出。
    // 流模式不做缓冲收缩；包模式的收缩在 ProcessBufferedPacket 中完成。
    void ContinueReading()
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (derived.IsReadable() &&
            read_active_.load(std::memory_order_acquire))
        {
            DoRead();
        }
    }

    std::unique_ptr<ReceiveBuffer> recv_buf_;
    std::atomic<bool> read_active_{false};

    std::atomic<bool> packet_mode_{false};
    MatchCondition match_condition_;
    std::size_t read_chunk_bytes_ = kDefaultReadChunkBytes;
    std::size_t max_read_buffer_bytes_ = kDefaultMaxReadBufferBytes;

    std::atomic<std::size_t> buffered_read_bytes_{0};
};

} // namespace detail
} // namespace netfw
