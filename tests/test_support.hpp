#pragma once

#include "netfw/detail/asio_compat.hpp"

#include <chrono>
#include <cstdlib>
#include <exception>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

namespace testfw
{

inline void Check(bool condition, const char* expression, const char* file, int line)
{
    if (!condition)
    {
        std::ostringstream message;
        message << file << ':' << line << ": CHECK failed: " << expression;
        throw std::runtime_error(message.str());
    }
}

inline bool WaitFor(const std::function<bool()>& predicate,
                    std::chrono::milliseconds timeout,
                    std::chrono::milliseconds poll = std::chrono::milliseconds(5))
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;)
    {
        if (predicate())
        {
            return true;
        }
        if (std::chrono::steady_clock::now() >= deadline)
        {
            return false;
        }
        std::this_thread::sleep_for(poll);
    }
}

template <typename Function>
inline void PostIo(netfw::IoContextType& io, Function&& function)
{
#if !NETFW_USE_ASIO_STANDALONE && NETFW_LEGACY_BOOST_ASIO
    io.post(std::forward<Function>(function));
#else
    netfw::asio::post(io, std::forward<Function>(function));
#endif
}

inline int RunMain(const char* name, const std::function<void()>& body)
{
    try
    {
        body();
        std::cout << "[PASS] " << name << '\n';
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        return 1;
    }
    catch (...)
    {
        std::cerr << "[FAIL] " << name << ": unknown exception\n";
        return 1;
    }
}

} // namespace testfw

#define CHECK(expression) \
    ::testfw::Check(static_cast<bool>(expression), #expression, __FILE__, __LINE__)

#define WAIT_FOR(expression, timeout_ms)                                             \
    ::testfw::WaitFor([&]() { return static_cast<bool>(expression); },              \
                      std::chrono::milliseconds(timeout_ms))
