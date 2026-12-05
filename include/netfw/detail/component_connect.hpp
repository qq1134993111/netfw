#pragma once

#include "asio_compat.hpp"
#include "allocator.hpp"
#include "../log.hpp"

#include <cstdint>
#include <exception>
#include <string>
#include <type_traits>
#include <utility>

namespace netfw
{
namespace detail
{

// 客户端连接组件：拥有 resolver，负责异步解析、取消及连接底层 socket。
template <typename Derived>
class ConnectComponent
{
public:
#if !NETFW_USE_ASIO_STANDALONE && NETFW_LEGACY_BOOST_ASIO
    using ResolveResults = netfw::asio::ip::tcp::resolver::iterator;
    using Endpoint = netfw::asio::ip::tcp::resolver::iterator;
#else
    using ResolveResults = netfw::asio::ip::tcp::resolver::results_type;
    using Endpoint = netfw::asio::ip::tcp::endpoint;
#endif
    explicit ConnectComponent(IoContextType& io)
        : resolver_(io)
    {
    }

    ConnectComponent(const ConnectComponent&) = delete;
    ConnectComponent& operator=(const ConnectComponent&) = delete;

    // 异步解析主机名。
    // handler 签名：void(const ErrorCode& ec, ResolveResults results)，解析结束时在连接 strand 上调用一次；
    //   - ec 为空：results 为解析结果；ec 非空：解析失败。
    // handler 会被 Asio 拷贝进 handler，必须可拷贝（捕获 shared_ptr/weak_ptr 的 lambda 直接满足）。
    // 用法：conn.ResolveAsync(host, port, [self](const ErrorCode& ec, auto results) { ... });
    template <typename Handler>
    void ResolveAsync(const std::string& host, std::uint16_t port, Handler&& handler)
    {
        using HandlerType = std::decay_t<Handler>;
        static_assert(std::is_copy_constructible<HandlerType>::value,
                      "resolve handler must be copy constructible: Asio copies handlers");
        static_assert(
            std::is_invocable<HandlerType&, const ErrorCode&, ResolveResults>::value,
            "resolve handler must be callable as void(const ErrorCode&, ResolveResults)");

        Derived& derived = *static_cast<Derived*>(this);
        AsyncResolveTcp(
            resolver_, host, std::to_string(port),
            BindToStrand(derived.Strand(),
                         MakeAllocHandler(std::forward<Handler>(handler))));
    }

    void CancelResolve() noexcept
    {
        Derived& derived = *static_cast<Derived*>(this);
        // Asio 的 basic_resolver::cancel() 没有 error_code 重载，只能捕获异常。
        try
        {
            resolver_.cancel();
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_NOEXCEPT(::netfw::LogLevel::Info, derived.GetLogSink(),
                               std::string("resolver cancel failed: ") + error.what());
        }
        catch (...)
        {
            NETFW_LOG_NOEXCEPT(::netfw::LogLevel::Info, derived.GetLogSink(),
                               "resolver cancel failed: unknown exception");
        }
    }

    // 异步连接已解析的端点列表。
    // handler 签名：void(const ErrorCode& ec, const Endpoint& endpoint)，连接完成时在连接 strand 上调用一次。
    // 其余约束同 ResolveAsync（必须可拷贝、按签名可调用）。
    // 用法：conn.ConnectAsync(endpoints, [self](const ErrorCode& ec, const auto& ep) { ... });
    template <typename Endpoints, typename Handler>
    void ConnectAsync(Endpoints&& endpoints, Handler&& handler)
    {
        using HandlerType = std::decay_t<Handler>;
        static_assert(std::is_copy_constructible<HandlerType>::value,
                      "connect handler must be copy constructible: Asio copies handlers");
        static_assert(
            std::is_invocable<HandlerType&, const ErrorCode&, const Endpoint&>::value,
            "connect handler must be callable as void(const ErrorCode&, const Endpoint&)");

        Derived& derived = *static_cast<Derived*>(this);
        netfw::asio::async_connect(
            derived.Stream().lowest_layer(), std::forward<Endpoints>(endpoints),
            BindToStrand(derived.Strand(),
                         MakeAllocHandler(std::forward<Handler>(handler))));
    }

private:
    netfw::asio::ip::tcp::resolver resolver_;
};

} // namespace detail
} // namespace netfw
