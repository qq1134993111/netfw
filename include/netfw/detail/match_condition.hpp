#pragma once

#include "asio_compat.hpp"

#include <memory>
#include <type_traits>
#include <utility>

namespace netfw
{
namespace detail
{

// 包模式匹配条件：不使用 std::function，改用静态 thunk + 一次分配。
// 描述符与具体可调用对象同处一次 shared 分配（alias shared_ptr），
// 所有连接共享同一份不可变存储；热路径只读普通字段，不做虚调用。
struct MatchConditionDescriptor
{
    const void* context = nullptr;
    BuffersMatchResult (*match)(const void*, BuffersConstIter,
                                BuffersConstIter) = nullptr;
};

using MatchConditionPtr = std::shared_ptr<const MatchConditionDescriptor>;

template <typename MatchFn>
struct MatchConditionStorage
{
    MatchFn fn;
    MatchConditionDescriptor descriptor;

    explicit MatchConditionStorage(MatchFn fn_value) : fn(std::move(fn_value))
    {
    }

    static BuffersMatchResult Match(const void* storage, BuffersConstIter begin,
                                    BuffersConstIter end)
    {
        const auto& self =
            *static_cast<const MatchConditionStorage*>(storage);
        return self.fn(begin, end);
    }
};

template <typename MatchFn>
inline MatchConditionPtr MakeMatchCondition(MatchFn&& match_fn)
{
    using MatchFnT = typename std::decay<MatchFn>::type;
    static_assert(std::is_invocable_r<BuffersMatchResult, const MatchFnT&,
                                      BuffersConstIter,
                                      BuffersConstIter>::value,
                  "match condition must be callable as "
                  "BuffersMatchResult(BuffersConstIter, BuffersConstIter) const");
    using Storage = MatchConditionStorage<MatchFnT>;
    auto holder = std::make_shared<Storage>(std::forward<MatchFn>(match_fn));
    holder->descriptor.context = holder.get();
    holder->descriptor.match = &Storage::Match;
    // alias shared_ptr：控制块拥有整个 Storage，返回指针指向其中的描述符。
    return MatchConditionPtr(holder, &holder->descriptor);
}

// Asio async_read_until 需要可按值拷贝进异步操作对象的可调用对象。
// 适配器只持有 MatchConditionPtr 拷贝，待完成的操作期间存储不会被释放。
struct MatchConditionAdapter
{
    // Asio 用 is_match_condition（is_function 或 has_result_type）判别
    // 可调用对象，函数对象必须带 result_type。
    using result_type = BuffersMatchResult;
    MatchConditionPtr descriptor;

    BuffersMatchResult operator()(BuffersConstIter begin,
                                  BuffersConstIter end) const
    {
        return descriptor->match(descriptor->context, begin, end);
    }
};

} // namespace detail
} // namespace netfw