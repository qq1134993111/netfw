#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace netfw
{

// 小对象线程局部缓存池。释放线程可以与分配线程不同：
// 每个块都来自全局 operator new，释放时进入“当前线程”的缓存，
// 因此不会出现跨线程把内存归还给已退出线程的问题。
// 空闲块用侵入式单链表串起来：next 指针直接写在空闲块的前 sizeof(void*) 字节，
// 每箱只保留链表头与已缓存字节数，不再有 std::vector 扩容带来的冷路径分配。
class ThreadLocalBytePool
{
public:
    static constexpr std::size_t kAlignment = alignof(std::max_align_t);
    static constexpr std::size_t kMaxPooledBytes = 640;
    static constexpr std::size_t kBinCount = kMaxPooledBytes / kAlignment;
    // 每箱字节预算：块小则多缓存、块大则少缓存，避免固定块数在“同尺寸高并发”
    // 下过早就退化，也避免大块把内存上界撑高。
    static constexpr std::size_t kMaxBytesPerBin = 32 * 1024;

    // 侵入式 next 指针要写进块的前 sizeof(void*) 字节，块最小是 kAlignment。
    static_assert(kAlignment >= sizeof(void*),
                  "pooled block must hold an intrusive next pointer");

    void* Allocate(std::size_t bytes, std::size_t alignment)
    {
        if (alignment > kAlignment || bytes == 0 || bytes > kMaxPooledBytes)
        {
            return nullptr;
        }
        const std::size_t bin = BinFor(bytes);
        Bin& b = bins_[bin];
        if (void* ptr = b.head)
        {
            b.head = *static_cast<void**>(ptr);
            b.bytes -= (bin + 1) * kAlignment;
            return ptr;
        }
        return ::operator new((bin + 1) * kAlignment);
    }

    bool Deallocate(void* ptr, std::size_t bytes, std::size_t alignment) noexcept
    {
        if (ptr == nullptr)
        {
            return true;
        }
        if (alignment > kAlignment || bytes == 0 || bytes > kMaxPooledBytes)
        {
            return false;
        }
        const std::size_t bin = BinFor(bytes);
        const std::size_t block_bytes = (bin + 1) * kAlignment;
        Bin& b = bins_[bin];
        if (b.bytes + block_bytes > kMaxBytesPerBin)
        {
            // 超过每箱预算直接归还 OS，保持 noexcept 且不让缓存无限增长。
            ::operator delete(ptr);
            return true;
        }
        *static_cast<void**>(ptr) = b.head;
        b.head = ptr;
        b.bytes += block_bytes;
        return true;
    }

    ~ThreadLocalBytePool()
    {
        for (Bin& b : bins_)
        {
            void* ptr = b.head;
            while (ptr != nullptr)
            {
                void* next = *static_cast<void**>(ptr);
                ::operator delete(ptr);
                ptr = next;
            }
            b.head = nullptr;
            b.bytes = 0;
        }
    }

private:
    struct Bin
    {
        void* head = nullptr;
        std::size_t bytes = 0;
    };

    static std::size_t BinFor(std::size_t bytes) noexcept
    {
        return (bytes - 1) / kAlignment;
    }

    std::array<Bin, kBinCount> bins_;
};

inline ThreadLocalBytePool& GetThreadLocalBytePool() noexcept
{
    thread_local ThreadLocalBytePool pool;
    return pool;
}

template <typename T>
class PoolAllocator
{
public:
    using value_type = T;
    using size_type = std::size_t;
    using difference_type = std::ptrdiff_t;
    using propagate_on_container_move_assignment = std::true_type;
    using is_always_equal = std::true_type;
    using propagate_on_container_copy_assignment = std::true_type;
    using propagate_on_container_swap = std::true_type;

    template <typename U>
    struct rebind
    {
        using type = PoolAllocator<U>;
    };

    PoolAllocator() noexcept = default;

    template <typename U>
    PoolAllocator(const PoolAllocator<U>&) noexcept
    {
    }

    template <typename U>
    PoolAllocator select_on_container_copy_construction(const PoolAllocator<U>&) const noexcept
    {
        return *this;
    }

    T* allocate(std::size_t count)
    {
        if (count == 0)
        {
            return nullptr;
        }
        if (count > (std::numeric_limits<std::size_t>::max)() / sizeof(T))
        {
            // 标准 Allocator 合约要求分配失败时抛 std::bad_alloc；
            // 这里只表达请求超出可表示大小，不额外捕获或转换。
            throw std::bad_alloc();
        }
        const std::size_t bytes = count * sizeof(T);
        if (void* ptr = GetThreadLocalBytePool().Allocate(bytes, alignof(T)))
        {
            return static_cast<T*>(ptr);
        }
        if (alignof(T) > alignof(std::max_align_t))
        {
            return static_cast<T*>(
                ::operator new(bytes, std::align_val_t(alignof(T))));
        }
        return static_cast<T*>(::operator new(bytes));
    }

    void deallocate(T* ptr, std::size_t count) noexcept
    {
        if (ptr == nullptr)
        {
            return;
        }
        // 与 allocate 使用同一溢出守卫：deallocate 的 count 必须能还原出
        // 分配时的字节数，否则 Deallocate 会用回绕后的 bytes 选错空闲箱。
        if (count > (std::numeric_limits<std::size_t>::max)() / sizeof(T))
        {
            // 违反 Allocator 合约（deallocate 的 count 必须与 allocate 一致）。
            // 此时 bytes 不可信，放弃回收比把块放错空闲箱更安全。
            return;
        }
        const std::size_t bytes = count * sizeof(T);
        if (GetThreadLocalBytePool().Deallocate(ptr, bytes, alignof(T)))
        {
            return;
        }
        if (alignof(T) > alignof(std::max_align_t))
        {
            ::operator delete(ptr, std::align_val_t(alignof(T)));
            return;
        }
        ::operator delete(ptr);
    }

    template <typename U>
    bool operator==(const PoolAllocator<U>&) const noexcept
    {
        return true;
    }

    template <typename U>
    bool operator!=(const PoolAllocator<U>&) const noexcept
    {
        return false;
    }
};

// Asio handler 分配器适配：作为 AllocHandler::allocator_type 被
// associated_allocator 发现，Asio 可以复用 handler 控制块的内存。
template <typename T>
class HandlerAllocator : public PoolAllocator<T>
{
public:
    using PoolAllocator<T>::PoolAllocator;

    template <typename U>
    struct rebind
    {
        using type = HandlerAllocator<U>;
    };
};

template <typename Handler,
          typename Allocator = HandlerAllocator<std::byte>>
class AllocHandler
{
public:
    using allocator_type = Allocator;
    using handler_type = Handler;

    explicit AllocHandler(Handler handler) : handler_(std::move(handler))
    {
    }

    AllocHandler(const AllocHandler&) = default;
    AllocHandler(AllocHandler&&) noexcept(
        std::is_nothrow_move_constructible<Handler>::value) = default;
    AllocHandler& operator=(const AllocHandler&) = default;
    AllocHandler& operator=(AllocHandler&&) noexcept(
        std::is_nothrow_move_assignable<Handler>::value) = default;

    template <typename... Args>
    auto operator()(Args&&... args) &
        -> decltype(std::declval<Handler&>()(std::forward<Args>(args)...))
    {
        return handler_(std::forward<Args>(args)...);
    }

    template <typename... Args>
    auto operator()(Args&&... args) const&
        -> decltype(std::declval<const Handler&>()(std::forward<Args>(args)...))
    {
        return handler_(std::forward<Args>(args)...);
    }

    template <typename... Args>
    auto operator()(Args&&... args) &&
        -> decltype(std::declval<Handler>()(std::forward<Args>(args)...))
    {
        return std::move(handler_)(std::forward<Args>(args)...);
    }

    Allocator get_allocator() const noexcept
    {
        return Allocator();
    }

    Handler& handler() noexcept
    {
        return handler_;
    }

    const Handler& handler() const noexcept
    {
        return handler_;
    }

private:
    Handler handler_;
};

template <typename Handler,
          typename Allocator = HandlerAllocator<std::byte>>
inline AllocHandler<std::decay_t<Handler>, Allocator>
MakeAllocHandler(Handler&& handler)
{
    return AllocHandler<std::decay_t<Handler>, Allocator>(
        std::forward<Handler>(handler));
}

} // namespace netfw
