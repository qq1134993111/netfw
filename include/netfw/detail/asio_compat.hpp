#pragma once

#include "../config.hpp"

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <utility>

#if NETFW_USE_ASIO_STANDALONE
#  ifndef ASIO_STANDALONE
#    define ASIO_STANDALONE 1
#  endif
#  include <asio.hpp>
#  include <asio/steady_timer.hpp>
#  if NET_HAS_TLS
#    include <asio/ssl.hpp>
#    include <asio/ssl/host_name_verification.hpp>
#  endif
#else
#  include <boost/version.hpp>
#  include <boost/asio.hpp>
#  include <boost/asio/steady_timer.hpp>
#  if NET_HAS_TLS
#    include <boost/asio/ssl.hpp>
#    if BOOST_VERSION >= 106600
#      include <boost/asio/ssl/host_name_verification.hpp>
#    else
#      include <boost/asio/ssl/rfc2818_verification.hpp>
#    endif
#  endif
#endif

namespace netfw
{
#if NETFW_USE_ASIO_STANDALONE
namespace asio = ::asio;
using ErrorCode = ::asio::error_code;
using SystemError = ::asio::system_error;
#  if defined(ASIO_VERSION)
inline constexpr long AsioVersion = ASIO_VERSION;
#  else
inline constexpr long AsioVersion = 0;
#  endif
inline constexpr bool kLegacyBoostAsio = false;
#  define NETFW_LEGACY_BOOST_ASIO 0
#else
namespace asio = ::boost::asio;
using ErrorCode = ::boost::system::error_code;
using SystemError = ::boost::system::system_error;
inline constexpr long AsioVersion = BOOST_ASIO_VERSION;
#  if BOOST_VERSION < 106600
inline constexpr bool kLegacyBoostAsio = true;
#    define NETFW_LEGACY_BOOST_ASIO 1
#  else
inline constexpr bool kLegacyBoostAsio = false;
#    define NETFW_LEGACY_BOOST_ASIO 0
#  endif
#endif

#if NETFW_USE_ASIO_STANDALONE || !NETFW_LEGACY_BOOST_ASIO
using IoContextType = netfw::asio::io_context;
#else
using IoContextType = netfw::asio::io_service;
#endif
using TimerType = netfw::asio::steady_timer;

#if NETFW_USE_ASIO_STANDALONE || !NETFW_LEGACY_BOOST_ASIO
using StrandType = netfw::asio::strand<IoContextType::executor_type>;
using WorkGuardType = netfw::asio::executor_work_guard<IoContextType::executor_type>;
#else
using StrandType = IoContextType::strand;
using WorkGuardType = IoContextType::work;
#endif

using BuffersConstIter =
    netfw::asio::buffers_iterator<netfw::asio::streambuf::const_buffers_type>;
using ReceiveBuffer = netfw::asio::streambuf;

inline std::unique_ptr<IoContextType> CreateIoContext()
{
#if NETFW_USE_ASIO_STANDALONE || !NETFW_LEGACY_BOOST_ASIO
    return std::make_unique<IoContextType>(1);
#else
    return std::make_unique<IoContextType>();
#endif
}

inline void RestartIoContext(IoContextType& io)
{
#if NETFW_USE_ASIO_STANDALONE || !NETFW_LEGACY_BOOST_ASIO
    io.restart();
#else
    io.reset();
#endif
}

template <typename Resolver>
inline auto ResolveTcp(Resolver& resolver, const std::string& host,
                       const std::string& service, ErrorCode& ec)
{
#if !NETFW_USE_ASIO_STANDALONE && NETFW_LEGACY_BOOST_ASIO
    return resolver.resolve(typename Resolver::query(host, service), ec);
#else
    return resolver.resolve(host, service, ec);
#endif
}

template <typename Resolver, typename Handler>
inline void AsyncResolveTcp(Resolver& resolver, const std::string& host,
                            const std::string& service, Handler&& handler)
{
#if !NETFW_USE_ASIO_STANDALONE && NETFW_LEGACY_BOOST_ASIO
    resolver.async_resolve(typename Resolver::query(host, service),
                           std::forward<Handler>(handler));
#else
    resolver.async_resolve(host, service, std::forward<Handler>(handler));
#endif
}

inline ErrorCode MakeErrorCode(netfw::asio::error::basic_errors value)
{
    return netfw::asio::error::make_error_code(value);
}

inline ErrorCode OperationAborted()
{
    return MakeErrorCode(netfw::asio::error::operation_aborted);
}

inline ErrorCode TimedOut()
{
    return MakeErrorCode(netfw::asio::error::timed_out);
}

inline StrandType MakeStrand(IoContextType& io)
{
#if NETFW_USE_ASIO_STANDALONE || !NETFW_LEGACY_BOOST_ASIO
    return StrandType(io.get_executor());
#else
    return StrandType(io);
#endif
}

inline std::unique_ptr<WorkGuardType> MakeWorkGuard(IoContextType& io)
{
#if NETFW_USE_ASIO_STANDALONE || !NETFW_LEGACY_BOOST_ASIO
    return std::make_unique<WorkGuardType>(netfw::asio::make_work_guard(io));
#else
    return std::make_unique<WorkGuardType>(io);
#endif
}

inline void SetTimerExpiry(TimerType& timer, std::uint32_t milliseconds)
{
    const auto duration = std::chrono::milliseconds(milliseconds);
#if NETFW_USE_ASIO_STANDALONE || !NETFW_LEGACY_BOOST_ASIO
    timer.expires_after(duration);
#else
    timer.expires_from_now(duration);
#endif
}

template <typename Handler>
inline auto BindToStrand(StrandType& strand, Handler&& handler)
{
#if NETFW_USE_ASIO_STANDALONE || !NETFW_LEGACY_BOOST_ASIO
    return netfw::asio::bind_executor(strand, std::forward<Handler>(handler));
#else
    return strand.wrap(std::forward<Handler>(handler));
#endif
}

template <typename Function>
inline void PostToStrand(StrandType& strand, Function&& function)
{
#if NETFW_USE_ASIO_STANDALONE || !NETFW_LEGACY_BOOST_ASIO
    netfw::asio::post(strand, std::forward<Function>(function));
#else
    strand.post(std::forward<Function>(function));
#endif
}

template <typename Function>
inline void DispatchToStrand(StrandType& strand, Function&& function)
{
#if NETFW_USE_ASIO_STANDALONE || !NETFW_LEGACY_BOOST_ASIO
    netfw::asio::dispatch(strand, std::forward<Function>(function));
#else
    strand.dispatch(std::forward<Function>(function));
#endif
}

template <typename Stream, typename MatchCondition, typename Handler>
inline void AsyncReadUntilMatch(Stream& stream, ReceiveBuffer& buffer,
                                MatchCondition&& match_condition, Handler&& handler)
{
    // Boost 1.62 到 1.90 以及独立 Asio 1.30 均接受
    // pair<buffers_iterator,bool> 形式的 match condition。
    netfw::asio::async_read_until(stream, buffer,
                                  std::forward<MatchCondition>(match_condition),
                                  std::forward<Handler>(handler));
}

// 线程局部执行上下文标记：池工作线程进入 io_context::run() 时写入，
// 同步启停接口据此识别“回调线程内禁止阻塞等待”。
struct ThreadContext
{
    inline static thread_local const IoContextType* current_io = nullptr;
    inline static thread_local const void* owner_pool = nullptr;
};

class ThreadContextGuard
{
public:
    ThreadContextGuard(const IoContextType* io, const void* pool) noexcept
        : previous_io_(ThreadContext::current_io),
          previous_pool_(ThreadContext::owner_pool)
    {
        ThreadContext::current_io = io;
        ThreadContext::owner_pool = pool;
    }

    ~ThreadContextGuard()
    {
        ThreadContext::current_io = previous_io_;
        ThreadContext::owner_pool = previous_pool_;
    }

    ThreadContextGuard(const ThreadContextGuard&) = delete;
    ThreadContextGuard& operator=(const ThreadContextGuard&) = delete;

private:
    const IoContextType* previous_io_;
    const void* previous_pool_;
};

} // namespace netfw

namespace netfw
{
namespace detail
{
using netfw::MakeErrorCode;
using netfw::TimedOut;
using netfw::AsyncResolveTcp;
using netfw::ResolveTcp;
using netfw::CreateIoContext;
using netfw::RestartIoContext;
using netfw::BuffersConstIter;

// 包模式匹配条件（Asio async_read_until 的 match condition 协议）的返回值：
//   first ：匹配位置迭代器（含义随 second 变化，见下）；
//   second：是否已经找到完整包。
using BuffersMatchResult = std::pair<BuffersConstIter, bool>;

// 包模式（async_read_until）匹配条件回调，读组件与客户端共用同一类型。
//
// 签名：BuffersMatchResult(BuffersConstIter begin, BuffersConstIter end)
// 调用时机：async_read_until 发起时以及每次缓冲区提交新数据后，在连接 strand 上调用。
//
// 参数：
//   begin：本次允许搜索的起点迭代器。通常是 recv_buf_ 输入序列开头；若上次返回
//          second=false 且保留了部分数据，则 begin 指向被保留数据的起点
//          （之前的字节已确认不可能参与匹配，不再传入）。
//   end  ：输入序列末尾迭代器；本次搜索区间为半开区间 [begin, end)。
//
// 返回值 std::pair<BuffersConstIter, bool>：
//   second == true ：已找到完整包，本次 async_read_until 完成，完成回调收到的
//                    bytes 等于“缓冲区输入序列开头到 first 的距离”，即一个完整包
//                    的长度。此时 first 指向包尾之后（exclusive），包内容为
//                    [缓冲区开头, first)。例如分隔符匹配应返回 {found + 分隔符长度, true}。
//                    要求 first 严格大于 begin（包长度至少 1 字节）；返回 {begin, true}
//                    （零长度包，导致包模式收到 0 字节）按解包失败处理：不调用
//                    OnData，直接以 fault 关闭连接。
//   second == false：数据还不够，继续异步读取。此时 first 指向“下次需要保留并重新
//                    搜索的数据”的起点：区间 [begin, first) 视为已排除，[first, end)
//                    会与后续新读到的字节拼在一起再次调用本回调；返回 end 表示当前
//                    数据全部无需保留。注意 first 必须落在 [begin, end] 内。
//                    例如分隔符未命中时返回 {end - 可能的前缀长度, false}，避免跨读
//                    的半个分隔符被漏检。
//
// 约定：
//   - 必须可拷贝（Asio 会按值复制进异步操作对象，见 detail::MatchConditionAdapter）；
//   - 不得阻塞、不得修改缓冲区或调用网络接口，只做区间查找；
//   - 为空（nullptr MatchConditionPtr）表示关闭包模式，回退到流模式；
//   - 返回 {begin, true}（first == begin 且 second == true）表示零长度包，包模式
//     收到 0 字节时按解包失败处理，直接以 fault 关闭连接；
//   - 包模式要求 OnData 整包消费（返回值必须等于交付长度），否则连接按 fault 关闭。
// 具体类型（函数指针、lambda、std::function）由 MakeMatchCondition 做类型擦除，
// 见 detail/match_condition.hpp。
} // namespace detail
} // namespace netfw
