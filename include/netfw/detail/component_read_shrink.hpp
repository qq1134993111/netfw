#pragma once

#include "asio_compat.hpp"
#include "../log.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>

namespace netfw
{
namespace detail
{

template <typename T, typename = void>
struct HasGetIdMethod : std::false_type
{
};

template <typename T>
struct HasGetIdMethod<T, std::void_t<decltype(std::declval<const T&>().GetId())>>
    : std::true_type
{
};

// 读缓冲收缩策略：决定何时收缩，并负责重建 streambuf、保留未消费字节。
template <typename Derived>
class ReadBufferShrinkPolicy
{
public:
    void SetPolicy(std::size_t threshold_bytes, std::size_t streak_count) noexcept
    {
        threshold_bytes_ = threshold_bytes;
        streak_count_ = streak_count;
        high_water_reached_ = false;
        below_threshold_streak_ = 0;
        shrink_pending_ = false;
    }

    // 三种读模式下每次 OnData 返回后调用，available_bytes 为本次交付前的缓冲区大小。
    void Track(std::size_t available_bytes) noexcept
    {
        if (threshold_bytes_ == 0 || streak_count_ == 0)
        {
            return;
        }
        if (available_bytes >= threshold_bytes_)
        {
            high_water_reached_ = true;
            below_threshold_streak_ = 0;
            return;
        }
        if (high_water_reached_)
        {
            ++below_threshold_streak_;
            if (below_threshold_streak_ >= streak_count_)
            {
                high_water_reached_ = false;
                below_threshold_streak_ = 0;
                shrink_pending_ = true;
            }
        }
    }

    // 达到收缩条件时重建 buffer；分配失败或 prepare 超限直接向上抛出。
    bool ShrinkBufferIfNeeded(std::unique_ptr<ReceiveBuffer>& buffer)
    {
        if (!buffer || !TakeShrinkRequest())
        {
            return false;
        }
        Derived& derived = *static_cast<Derived*>(this);
        const LogSink* log = derived.GetLogSink();
        std::string old_capacity = "n/a";
        std::string new_capacity = "n/a";
        std::size_t new_size = 0;
        const std::size_t remaining = buffer->size();
#if !NETFW_USE_ASIO_STANDALONE && NETFW_LEGACY_BOOST_ASIO
        old_capacity = "n/a";
#else
        old_capacity = std::to_string(buffer->capacity());
#endif
        auto replacement = std::make_unique<ReceiveBuffer>();
        if (remaining > 0)
        {
            auto destination = replacement->prepare(remaining);
            BuffersConstIter source = netfw::asio::buffers_begin(buffer->data());
            auto output = netfw::asio::buffers_begin(destination);
            std::copy(source, source + remaining, output);
            replacement->commit(remaining);
        }
        buffer = std::move(replacement);
        MarkShrunk();
        new_size = buffer->size();
#if !NETFW_USE_ASIO_STANDALONE && NETFW_LEGACY_BOOST_ASIO
        new_capacity = "n/a";
#else
        new_capacity = std::to_string(buffer->capacity());
#endif
        // 每次成功收缩都会触发一次；默认 Info 下高频包模式的日志本身和
        // 快照锁都会成为热点，因此这条诊断日志降为 Debug。
        NETFW_LOG_DEBUG(
            log,
            "streambuf shrunk: session_id=" +
                std::to_string(GetShrinkLogSessionId()) +
                " threshold_bytes=" + std::to_string(threshold_bytes_) +
                " streak_count=" + std::to_string(streak_count_) +
                " old_capacity=" + old_capacity +
                " new_size=" + std::to_string(new_size) +
                " new_capacity=" + new_capacity);
        return true;
    }

    std::size_t GetShrinkCount() const noexcept
    {
        return shrink_count_.load(std::memory_order_acquire);
    }

private:
    bool TakeShrinkRequest() noexcept
    {
        if (!shrink_pending_)
        {
            return false;
        }
        shrink_pending_ = false;
        return true;
    }

    void MarkShrunk() noexcept
    {
        shrink_count_.fetch_add(1, std::memory_order_release);
    }

    std::uint64_t GetShrinkLogSessionId() const noexcept
    {
        if constexpr (HasGetIdMethod<Derived>::value)
        {
            return static_cast<std::uint64_t>(
                static_cast<const Derived*>(this)->GetId());
        }
        else
        {
            return 0;
        }
    }

    std::size_t threshold_bytes_ = 0;
    std::size_t streak_count_ = 0;
    bool high_water_reached_ = false;
    std::size_t below_threshold_streak_ = 0;
    bool shrink_pending_ = false;
    std::atomic<std::size_t> shrink_count_{0};
};

} // namespace detail
} // namespace netfw
