#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <type_traits>
#include <utility>

namespace netfw
{

// 固定长度消息头模式：解析器收到完整 header，填充 HeaderT，并返回“后续还需要
// 接收的字节数”（不含已收到的 header）。返回 <0 按协议错误关闭连接；
// 返回 0 表示无 body，头部即完整帧。
// SetLengthPrefixed<HeaderT>(header_size, header_parser) 直接保存调用方的具体
// HeaderParser 类型，不要求 std::function；codec 不使用虚函数，只用静态 thunk
// 函数指针完成运行时类型擦除。回调在连接 strand 上执行，必须快速返回；只解析
// 一次，结果保存在当前连接的 HeaderT 状态中，OnData 回调期间可通过
// netfw::GetCurrentFrameHeader<HeaderT>() 读取。

namespace detail
{

// HeaderT 的编译期类型令牌：不依赖 RTTI，也能在 netfw::GetCurrentFrameHeader<T>()
// 中做运行时类型匹配。inline constexpr 变量在 C++17 下每个 T 只有一个地址。
template <typename HeaderT>
inline constexpr char kHeaderTypeToken = 0;

// 非多态 codec 描述符。header_size/type_token 为普通字段；context 指向与它
// 同处一次分配里的具体 HeaderParser 存储。parse_header 以及 HeaderT 状态的
// 创建/销毁都是按 HeaderT + HeaderParser 生成的静态 thunk。
struct LengthPrefixedCodec
{
    std::size_t header_size = 0;
    const void* type_token = nullptr;
    const void* context = nullptr;
    std::int32_t (*parse_header)(const void*, const char*, void*) = nullptr;
    void* (*make_header_state)() = nullptr;
    void (*delete_header_state)(void*) = nullptr;
};

// 每个 HeaderT + 具体 HeaderParser 类型对应一份无虚函数存储，并且把
// LengthPrefixedCodec 描述符放在同一份分配里。MakeLengthPrefixedCodec 返回
// 指向 codec 成员的 alias shared_ptr；控制块拥有整个 Storage，因此只分配一次。
template <typename HeaderT, typename HeaderParser>
struct LengthPrefixedCodecStorage
{
    HeaderParser parser;
    LengthPrefixedCodec codec;

    explicit LengthPrefixedCodecStorage(HeaderParser parser_value)
        : parser(std::move(parser_value))
    {
    }

    static std::int32_t Parse(const void* storage, const char* header,
                              void* header_state)
    {
        const auto& self = *static_cast<const LengthPrefixedCodecStorage*>(storage);
        return self.parser(header, *static_cast<HeaderT*>(header_state));
    }

    static void* MakeHeaderState()
    {
        static_assert(std::is_default_constructible<HeaderT>::value,
                      "netfw fixed-header HeaderT must be default constructible");
        return new HeaderT();
    }

    static void DeleteHeaderState(void* header_state) noexcept
    {
        delete static_cast<HeaderT*>(header_state);
    }
};

// 类型擦除后的长度头配置。所有连接共享同一个不可变的 codec/parser；每个连接
// 通过 make_header_state 独占自己的 HeaderT 对象，避免并发回调互相覆盖。
using LengthPrefixedCodecPtr = std::shared_ptr<const LengthPrefixedCodec>;

// 每条连接独占的 HeaderT 状态。make/delete 函数指针来自共享 codec；用 unique_ptr
// 代替 shared_ptr，省去逐连接的控制块与引用计数。
using LengthPrefixedHeaderStatePtr = std::unique_ptr<void, void (*)(void*)>;

template <typename HeaderT, typename HeaderParser>
inline LengthPrefixedCodecPtr MakeLengthPrefixedCodec(std::size_t header_size,
                                                       HeaderParser&& header_parser)
{
    using HeaderParserT = typename std::decay<HeaderParser>::type;
    static_assert(std::is_invocable_r<std::int32_t, const HeaderParserT&, const char*,
                                      HeaderT&>::value,
                  "netfw::SetLengthPrefixed<HeaderT> header parser must be callable as "
                  "std::int32_t(const char*, HeaderT&) const");
    using Storage = LengthPrefixedCodecStorage<HeaderT, HeaderParserT>;

    auto holder = std::make_shared<Storage>(std::forward<HeaderParser>(header_parser));
    holder->codec.header_size = header_size;
    holder->codec.type_token = &kHeaderTypeToken<HeaderT>;
    holder->codec.context = holder.get();
    holder->codec.parse_header = &Storage::Parse;
    holder->codec.make_header_state = &Storage::MakeHeaderState;
    holder->codec.delete_header_state = &Storage::DeleteHeaderState;
    // alias shared_ptr: 控制块拥有整个 Storage，返回指针指向其中的 codec 成员。
    return LengthPrefixedCodecPtr(holder, &holder->codec);
}

// 只在 OnData 回调执行期间有效的线程局部上下文。用栈式 previous 支持重入。
struct CurrentFrameHeaderContext
{
    const void* type_token = nullptr;
    const void* header = nullptr;
    const CurrentFrameHeaderContext* previous = nullptr;
};

inline thread_local const CurrentFrameHeaderContext* g_current_frame_header_context = nullptr;

class CurrentFrameHeaderScope
{
public:
    CurrentFrameHeaderScope(const void* type_token, const void* header) noexcept
    {
        context_.type_token = type_token;
        context_.header = header;
        context_.previous = g_current_frame_header_context;
        g_current_frame_header_context = &context_;
    }

    ~CurrentFrameHeaderScope()
    {
        g_current_frame_header_context = context_.previous;
    }

    CurrentFrameHeaderScope(const CurrentFrameHeaderScope&) = delete;
    CurrentFrameHeaderScope& operator=(const CurrentFrameHeaderScope&) = delete;

private:
    CurrentFrameHeaderContext context_;
};

} // namespace detail

// 当前 OnData 回调对应的、由 SetLengthPrefixed<HeaderT> 解析好的 HeaderT。
// 仅在该回调执行期间、固定头模式且模板类型匹配时返回非空；流模式、包模式、
// 回调外或类型不匹配一律返回 nullptr。指针借用至本次 OnData 返回为止。
template <typename HeaderT>
const HeaderT* GetCurrentFrameHeader() noexcept
{
    const detail::CurrentFrameHeaderContext* context =
        detail::g_current_frame_header_context;
    if (context == nullptr ||
        context->type_token != &detail::kHeaderTypeToken<HeaderT>)
    {
        return nullptr;
    }
    return static_cast<const HeaderT*>(context->header);
}

} // namespace netfw
