#pragma once

#include "asio_compat.hpp"
#include "component_read_shrink.hpp"
#include "length_prefixed_codec.hpp"
#include "match_condition.hpp"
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
#include <type_traits>
#include <utility>

namespace netfw
{

// ReadComponent 的三种互斥读模式。Stream 为逐次 async_read_some；Packet 为
// async_read_until + match_condition（含 SetDelimiter）；LengthPrefixed 为固定头模式。
enum class ReadMode : std::uint8_t
{
    Stream = 0,
    Packet = 1,
    LengthPrefixed = 2,
};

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
inline MatchConditionPtr MakeDelimiterMatchCondition(std::string delimiter)
{
    if (delimiter.empty())
    {
        return nullptr;
    }
    return MakeMatchCondition([delimiter = std::move(delimiter)](
                                  BuffersConstIter begin,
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
    });
}

// CRTP 读组件：
// 流模式使用 async_read_some；包模式使用 async_read_until + match_condition；
// 固定头模式先收 header，由 parser 填 HeaderT 并返回还差的 body 字节数，
// 然后再收 body 并以整包调用 OnData。
// 所有回调都在连接 strand 上执行，streambuf 的指针与容量不会在异步读
// 尚未完成时被收缩替换。
template <typename Derived>
class ReadComponent : public ReadBufferShrinkPolicy<Derived>
{
public:
    using MatchResult = BuffersMatchResult;
    using MatchCondition = MatchConditionPtr;

    // 设置包模式匹配条件；参数与返回值语义见 detail::BuffersMatchCondition 注释。
    // 传入空条件等价于 ClearMatchCondition（回退到流模式）。
    template <typename MatchFn>
    void SetMatchCondition(MatchFn&& match_fn)
    {
        if (RejectReadConfigChangeIfReading("SetMatchCondition"))
        {
            return;
        }
        SetMatchCondition(MakeMatchCondition(std::forward<MatchFn>(match_fn)));
    }

    void SetMatchCondition(std::nullptr_t)
    {
        ClearMatchCondition();
    }

    // 读循环一旦启动（StartRead），读模式配置即冻结：在途异步读可能正引用
    // 当前匹配条件/codec，运行期替换会造成悬空或状态错乱。此后的设置调用
    // 一律拒绝并记录 WARN 日志，保持原有读模式不变。
    void SetMatchCondition(MatchCondition condition)
    {
        if (RejectReadConfigChangeIfReading("SetMatchCondition"))
        {
            return;
        }
        match_condition_ = std::move(condition);
        match_adapter_.descriptor =
            match_condition_ ? match_condition_.get() : nullptr;
        // 三种读模式互斥：设置 delimiter/match 条件即退出固定头模式。
        length_prefixed_codec_.reset();
        length_prefixed_header_state_.reset();
        read_mode_.store(match_condition_ ? ReadMode::Packet : ReadMode::Stream,
                         std::memory_order_release);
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
        SetMatchCondition(MatchConditionPtr{});
    }

    // 固定长度消息头模式：header_size 为固定头长度；parser 被调用时收到完整的
    // header 和连接私有的 HeaderT 对象，必须填充字段并返回“后续还需要接收的
    // 字节数”（不含 header）：返回 <0 按协议错误关闭连接，返回 0 表示无 body、
    // 头部即完整帧，不再接收 body 部分。解析只做一次，
    // 成功收到完整帧后 OnData 仍收到整包地址和长度，可在回调内用
    // netfw::GetCurrentFrameHeader<HeaderT>() 取到解析好的同一份 HeaderT。
    template <typename HeaderT, typename HeaderParser>
    void SetLengthPrefixed(std::int32_t header_size, HeaderParser&& header_parser)
    {
        if (header_size <= 0)
        {
            ClearLengthPrefixed();
            return;
        }
        SetLengthPrefixedCodec(detail::MakeLengthPrefixedCodec<HeaderT>(
            static_cast<std::size_t>(header_size), std::forward<HeaderParser>(header_parser)));
    }

    // 内部/快照传播用：直接接受类型擦除后的 codec，并为当前连接创建专属 HeaderT。
    void SetLengthPrefixedCodec(detail::LengthPrefixedCodecPtr codec)
    {
        if (!codec)
        {
            ClearLengthPrefixed();
            return;
        }
        if (RejectReadConfigChangeIfReading("SetLengthPrefixed"))
        {
            return;
        }
        // 先准备好新 codec 与专属 HeaderT 状态，再做成员替换：make_header_state
        // 抛异常时不会留下“旧条件已清空、新 codec 未生效”的中间状态。
        LengthPrefixedHeaderStatePtr new_state(
            codec->make_header_state(), codec->delete_header_state);
        match_condition_ = nullptr;
        match_adapter_.descriptor = nullptr;
        length_prefixed_codec_ = std::move(codec);
        length_prefixed_header_state_ = std::move(new_state);
        read_mode_.store(ReadMode::LengthPrefixed, std::memory_order_release);
    }

    void ClearLengthPrefixed() noexcept
    {
        if (RejectReadConfigChangeIfReading("ClearLengthPrefixed"))
        {
            return;
        }
        match_condition_ = nullptr;
        match_adapter_.descriptor = nullptr;
        length_prefixed_codec_.reset();
        length_prefixed_header_state_.reset();
        read_mode_.store(ReadMode::Stream, std::memory_order_release);
    }

    ReadMode GetReadMode() const noexcept
    {
        return read_mode_.load(std::memory_order_acquire);
    }

    bool IsLengthPrefixedMode() const noexcept
    {
        return GetReadMode() == ReadMode::LengthPrefixed;
    }

    // 读缓冲收缩在三种模式下都生效：每次 OnData 交付后，若缓冲区大小曾达到阈值、
    // 随后连续 streak 次交付前的缓冲量都低于阈值，则重建 streambuf 并保留未消费字节。
    // threshold 为 0 或 streak 为 0 时关闭收缩。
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

    // 读缓冲上限，三种读模式共用；固定头模式下也用作整帧（头+体）上限；0 表示不限制。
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
        return GetReadMode() == ReadMode::Packet;
    }

protected:
    ReadComponent() = default;
    ~ReadComponent() = default;

private:
    // 读循环已启动时拒绝修改读模式配置，并记录 WARN 日志。
    // 返回 true 表示调用方应直接放弃本次设置。noexcept：日志路径异常被吞掉，
    // 避免穿过 ClearLengthPrefixed 的 noexcept 边界触发 terminate。
    bool RejectReadConfigChangeIfReading(const char* operation) noexcept
    {
        if (!read_active_.load(std::memory_order_acquire))
        {
            return false;
        }
        Derived& derived = *static_cast<Derived*>(this);
        NETFW_LOG_NOEXCEPT(netfw::LogLevel::Warn, derived.GetLogSink(),
                           std::string("ReadComponent: ") + operation +
                               " ignored: reading has already started, read mode "
                               "cannot be changed after StartRead");
        return true;
    }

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
        const ReadMode mode = GetReadMode();

        if (mode == ReadMode::Stream)
        {
            const std::size_t buffered = recv_buf_->size();
            if (NETFW_UNLIKELY(max_read_buffer_bytes_ != 0 &&
                                buffered >= max_read_buffer_bytes_))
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
        else if (mode == ReadMode::Packet)
        {
            // 适配器在 SetMatchCondition 时已按描述符裸指针提前构造好，
            // 发起读时只按值拷贝这个成员（一次指针拷贝，不触碰 shared_ptr
            // 引用计数）。读循环启动后读模式配置被冻结，match_condition_
            // 在整个读期间不变，描述符始终有效。
            AsyncReadUntilMatch(
                derived.Stream(), *recv_buf_, match_adapter_,
                BindToStrand(
                    derived.Strand(),
                    MakeAllocHandler(
                        [self](const ErrorCode& ec, std::size_t bytes) {
                            self->HandleUntilRead(ec, bytes);
                        })));
        }
        else if (mode == ReadMode::LengthPrefixed)
        {
            DoLengthPrefixedHeaderRead();
        }
    }

    void HandleSomeRead(const ErrorCode& ec, std::size_t bytes)
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (!read_active_.load(std::memory_order_acquire) || !derived.IsReadable())
        {
            return;
        }
        if (NETFW_UNLIKELY(ec))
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
        if (NETFW_UNLIKELY(max_read_buffer_bytes_ != 0 &&
                           recv_buf_->size() > max_read_buffer_bytes_))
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
        if (NETFW_UNLIKELY(ec))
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
        if (NETFW_UNLIKELY(!recv_buf_ || !match_condition_))
        {
            NETFW_LOG_WARN(derived.GetLogSink(),
                           "ReadComponent protocol error: packet read state missing receive buffer or match condition");
            FailReadOnProtocolError();
            return;
        }
        if (NETFW_UNLIKELY(max_read_buffer_bytes_ != 0 &&
                           recv_buf_->size() > max_read_buffer_bytes_))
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
        if (NETFW_UNLIKELY(matched == 0 || matched > recv_buf_->size()))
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

    // 固定长度头模式：参考 asio::async_read + asio::transfer_exactly 的两段读法。
    // DoLengthPrefixedHeaderRead 精确读 header_size 字节，完成回调 HandleHeaderRead
    // 解析出 body_size：< 0 按协议错误关闭；== 0 时头部即完整帧，不读 body
    // 直接交付；> 0 时调用 DoLengthPrefixedBodyRead 精确读 body_size 字节，
    // 完成回调 HandleBodyRead 交付整包并 ContinueReading 进入下一帧。
    // 不保存整帧长度状态：body_size 由函数参数与回调闭包传递。两段读取都直接用
    // asio::transfer_exactly(header_size) / asio::transfer_exactly(body_size)。
    void DoLengthPrefixedHeaderRead()
    {
        Derived& derived = *static_cast<Derived*>(this);

        const std::size_t header_size = length_prefixed_codec_->header_size;
        if (NETFW_UNLIKELY(header_size == 0 ||
                           header_size >
                               static_cast<std::size_t>((std::numeric_limits<std::int32_t>::max)())))
        {
            const std::string reason =
                "fixed-header size invalid: header=" + std::to_string(header_size);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }
        if (NETFW_UNLIKELY(max_read_buffer_bytes_ != 0 &&
                           header_size > max_read_buffer_bytes_))
        {
            const std::string reason =
                "fixed-header size exceeds max read buffer: header=" +
                std::to_string(header_size) + ", limit=" +
                std::to_string(max_read_buffer_bytes_);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }

        auto self = derived.shared_from_this();
        IssueLengthPrefixedRead(
            header_size,
            [self](const ErrorCode& ec, std::size_t bytes) {
                self->HandleHeaderRead(ec, bytes);
            });
    }

    void HandleHeaderRead(const ErrorCode& ec, std::size_t bytes)
    {
        // body > 0 时只在 HandleBodyRead 成功收完整帧后重置读超时；
        // body == 0 时头部本身就是完整帧，在下方直接交付并重置。
        Derived& derived = *static_cast<Derived*>(this);
        if (!read_active_.load(std::memory_order_acquire) || !derived.IsReadable())
        {
            return;
        }
        if (NETFW_UNLIKELY(ec))
        {
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent length-prefixed read error: ") +
                               ec.message());
            FailReadOnProtocolError(ec);
            return;
        }
        // asio::async_read 已把字节提交到 *recv_buf_，这里不能再次 commit。
        buffered_read_bytes_.store(recv_buf_->size(), std::memory_order_release);

        const std::size_t header_size = length_prefixed_codec_->header_size;
        if (NETFW_UNLIKELY(header_size == 0 ||
                           header_size >
                               static_cast<std::size_t>((std::numeric_limits<std::int32_t>::max)())))
        {
            // 0 长度时 buffers_begin 的 end 迭代器会被解引用；> INT32_MAX
            // 时下面 INT32_MAX - header_size 会下溢。codec 可被内部路径
            // 直接替换，故这里不能只依赖 DoLengthPrefixedHeaderRead 的检查。
            const std::string reason =
                "fixed-header size invalid: header=" + std::to_string(header_size);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }
        if (NETFW_UNLIKELY(recv_buf_->size() < header_size))
        {
            const std::string reason =
                "fixed-header exact read incomplete: buffered=" +
                std::to_string(recv_buf_->size()) + ", expected=" +
                std::to_string(header_size);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }

        BuffersConstIter begin = netfw::asio::buffers_begin(recv_buf_->data());
        const char* header = reinterpret_cast<const char*>(std::addressof(*begin));
        std::int32_t body_bytes = 0;
        try
        {
            body_bytes = length_prefixed_codec_->parse_header(
                length_prefixed_codec_->context, header,
                length_prefixed_header_state_.get());
        }
        catch (const std::exception& error)
        {
            const std::string reason =
                std::string("fixed-header parser threw: ") + error.what();
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }
        catch (...)
        {
            NETFW_LOG_WARN(derived.GetLogSink(),
                           "ReadComponent protocol error: fixed-header parser threw unknown exception");
            FailReadOnProtocolError();
            return;
        }
        if (NETFW_UNLIKELY(body_bytes < 0))
        {
            const std::string reason =
                "fixed-header parser returned invalid body length: " +
                std::to_string(body_bytes);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }
        if (body_bytes == 0)
        {
            // 无 body：头部即完整帧，不再发起 body 读取，直接交付
            // header_size 字节并继续读下一帧。头部已由
            // transfer_exactly(header_size) 完整收齐，bytes > 0。
            derived.ResetReadTimeout();
            DeliverLengthPrefixedFrameAndContinue(header_size);
            return;
        }

        const std::size_t body_size = static_cast<std::size_t>(body_bytes);
        if (NETFW_UNLIKELY(body_size >
                           static_cast<std::size_t>(
                               (std::numeric_limits<std::int32_t>::max)()) -
                               header_size))
        {
            const std::string reason =
                "fixed-header total frame length exceeds int32 limit: header=" +
                std::to_string(header_size) + ", body=" + std::to_string(body_size);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }
        const std::size_t total = header_size + body_size;
        if (NETFW_UNLIKELY(max_read_buffer_bytes_ != 0 &&
                           total > max_read_buffer_bytes_))
        {
            const std::string reason =
                "fixed-header total frame exceeds max read buffer: total=" +
                std::to_string(total) + ", limit=" +
                std::to_string(max_read_buffer_bytes_);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }
        DoLengthPrefixedBodyRead(body_size);
    }

    void DoLengthPrefixedBodyRead(std::size_t body_size)
    {
        Derived& derived = *static_cast<Derived*>(this);
        auto self = derived.shared_from_this();
        IssueLengthPrefixedRead(
            body_size,
            [self, body_size](const ErrorCode& ec, std::size_t bytes) {
                self->HandleBodyRead(ec, bytes, body_size);
            });
    }

    void HandleBodyRead(const ErrorCode& ec, std::size_t bytes,
                        std::size_t body_size)
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (!read_active_.load(std::memory_order_acquire) || !derived.IsReadable())
        {
            return;
        }
        if (NETFW_UNLIKELY(ec))
        {
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent length-prefixed read error: ") +
                               ec.message());
            FailReadOnProtocolError(ec);
            return;
        }
        // asio::async_read 已把 body 字节提交到 *recv_buf_，不能再次 commit。
        buffered_read_bytes_.store(recv_buf_->size(), std::memory_order_release);
        if (bytes > 0)
        {
            derived.ResetReadTimeout();
        }

        const std::size_t header_size = length_prefixed_codec_->header_size;
        const std::size_t frame_bytes = header_size + body_size;
        if (NETFW_UNLIKELY(recv_buf_->size() < frame_bytes))
        {
            const std::string reason =
                "fixed-header body read incomplete: buffered=" +
                std::to_string(recv_buf_->size()) + ", expected=" +
                std::to_string(frame_bytes);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }

        DeliverLengthPrefixedFrameAndContinue(frame_bytes);
    }

    // 交付一整帧（调用前已确认 recv_buf_ 至少含 frame_bytes 字节）：
    // OnData 必须整帧消费，否则按协议错误关闭；消费后回到头部阶段
    // 继续读下一帧。HandleHeaderRead 的 body == 0 路径与 HandleBodyRead
    // 共用本函数，避免两处交付/消费逻辑漂移。
    void DeliverLengthPrefixedFrameAndContinue(std::size_t frame_bytes)
    {
        Derived& derived = *static_cast<Derived*>(this);
        const std::size_t available = recv_buf_->size();
        const std::int32_t consumed = DeliverLengthPrefixedFrame(
            frame_bytes, length_prefixed_header_state_.get(),
            length_prefixed_codec_->type_token);
        this->Track(available);
        if (NETFW_UNLIKELY(consumed <= 0 ||
                           static_cast<std::size_t>(consumed) != frame_bytes))
        {
            const std::string reason =
                "fixed-header OnData must consume the whole frame: consumed=" +
                std::to_string(consumed) + ", delivered=" + std::to_string(frame_bytes);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }

        recv_buf_->consume(frame_bytes);
        buffered_read_bytes_.store(recv_buf_->size(), std::memory_order_release);
        if (this->ShrinkBufferIfNeeded(recv_buf_))
        {
            buffered_read_bytes_.store(recv_buf_->size(), std::memory_order_release);
        }

        // 整帧已消费；recv_buf_ 为空。回到头部阶段，继续读下一帧。
        ContinueReading();
    }

    template <typename Handler>
    void IssueLengthPrefixedRead(std::size_t expected_bytes, Handler handler)
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (NETFW_UNLIKELY(max_read_buffer_bytes_ != 0 &&
                           (recv_buf_->size() > max_read_buffer_bytes_ ||
                            expected_bytes > max_read_buffer_bytes_ - recv_buf_->size())))
        {
            const std::string reason =
                "fixed-header exact read exceeds max read buffer: buffered=" +
                std::to_string(recv_buf_->size()) + ", expected=" +
                std::to_string(expected_bytes) + ", limit=" +
                std::to_string(max_read_buffer_bytes_);
            NETFW_LOG_WARN(derived.GetLogSink(),
                           std::string("ReadComponent protocol error: ") + reason);
            FailReadOnProtocolError();
            return;
        }

        // 本阶段直接用 asio::transfer_exactly(expected_bytes) 精确读取。
        // async_read 的完成回调是具名的 HandleHeaderRead / HandleBodyRead。
        // transfer_exactly 只在整段读完后回调，没有逐块进度可挂钩；
        // 读超时由对应 handler 在该段成功完成后的 ResetReadTimeout 统一重置。
        netfw::asio::async_read(
            derived.Stream(), *recv_buf_,
            netfw::asio::transfer_exactly(expected_bytes),
            BindToStrand(derived.Strand(), MakeAllocHandler(std::move(handler))));
    }

    // 流模式：把当前缓冲中全部可用字节一次性交给 OnData；剩余字节留在
    // recv_buf_ 中，等下一次 socket 读取后再与新字节一起交付（业务侧自行解包）。
    // 与包模式一样，每次 OnData 返回后按收缩策略统计并在安全点重建缓冲。
    void ProcessBufferedStream()
    {
        Derived& derived = *static_cast<Derived*>(this);
        if (!read_active_.load(std::memory_order_acquire) || !derived.IsReadable())
        {
            return;
        }
        if (NETFW_UNLIKELY(!recv_buf_ || recv_buf_->size() == 0))
        {
            ContinueReading();
            return;
        }

        const std::size_t available = recv_buf_->size();
        const std::int32_t consumed = DeliverBuffered(available);
        this->Track(available);
        if (NETFW_UNLIKELY(consumed < 0 ||
                           static_cast<std::size_t>(consumed) > available))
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
            if (this->ShrinkBufferIfNeeded(recv_buf_))
            {
                buffered_read_bytes_.store(recv_buf_->size(),
                                           std::memory_order_release);
            }
            ContinueReading();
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
        if (NETFW_UNLIKELY(ready_bytes == 0))
        {
            // 零长度包没有可交付的数据，直接按解包失败关闭，不调用 OnData。
            NETFW_LOG_WARN(derived.GetLogSink(),
                           "ReadComponent protocol error: packet read got a zero-length packet");
            FailReadOnProtocolError();
            return;
        }
        if (NETFW_UNLIKELY(!recv_buf_ || recv_buf_->size() == 0))
        {
            ContinueReading();
            return;
        }

        const std::size_t available = recv_buf_->size();
        const std::size_t deliver = (std::min)(ready_bytes, available);
        const std::int32_t consumed = DeliverBuffered(deliver);
        // 每次交付后按收缩策略统计水位：满足条件时在完整包消费后重建缓冲区。
        this->Track(available);
        // 包模式必须整包消费：返回 0 或部分消费会把同一包的尾部重新匹配为新包。
        if (NETFW_UNLIKELY(consumed <= 0 ||
                           static_cast<std::size_t>(consumed) != deliver))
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

    // 固定头模式专用：仅在这一条交付路径上短暂设置线程局部 HeaderT 上下文；
    // 流/包模式调用 DeliverBuffered 时不写线程局部、不走任何额外分支。
    std::int32_t DeliverLengthPrefixedFrame(std::size_t deliver,
                                             const void* frame_header,
                                             const void* frame_header_type)
    {
        CurrentFrameHeaderScope current_header_scope(frame_header_type, frame_header);
        return DeliverBuffered(deliver);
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
    // 流模式在 ProcessBufferedStream 中消费后收缩；包模式在 ProcessBufferedPacket 中收缩。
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
    detail::LengthPrefixedCodecPtr length_prefixed_codec_;
    LengthPrefixedHeaderStatePtr length_prefixed_header_state_{nullptr, nullptr};

    std::atomic<ReadMode> read_mode_{ReadMode::Stream};
    MatchCondition match_condition_;
    // 包模式适配器：在 SetMatchCondition 时按描述符裸指针提前构造一次，
    // 发起读时只按值拷贝（所有权仍归 match_condition_）。读循环启动后读模式
    // 配置被冻结（设置入口拒绝修改），因此描述符在读期间始终有效。
    MatchConditionAdapter match_adapter_;
    std::size_t read_chunk_bytes_ = kDefaultReadChunkBytes;
    std::size_t max_read_buffer_bytes_ = kDefaultMaxReadBufferBytes;

    std::atomic<std::size_t> buffered_read_bytes_{0};
};

} // namespace detail

} // namespace netfw
