#pragma once

// netfw 能力与版本配置。
//
// NETFW_USE_STANDALONE_ASIO 由构建系统定义，用于选择独立 Asio；
// 未定义时使用 Boost.Asio。NET_HAS_TLS 应由构建系统在探测到
// OpenSSL 后定义为 1；未定义时安全降级为无 TLS。

#define NETFW_VERSION_MAJOR 2
#define NETFW_VERSION_MINOR 2
#define NETFW_VERSION_PATCH 0

#ifndef NET_HAS_TLS
#define NET_HAS_TLS 0
#endif

#ifndef NETFW_LIFECYCLE_WAIT_TIMEOUT_MS
#define NETFW_LIFECYCLE_WAIT_TIMEOUT_MS 30000
#endif

// ASIO_STANDALONE 必须判值：=0 时不应推导为 standalone。
// NETFW_USE_STANDALONE_ASIO / NET_HAS_TLS 只接受整数 0 或 1。
#if defined(ASIO_STANDALONE) && ASIO_STANDALONE && !defined(NETFW_USE_STANDALONE_ASIO)
#define NETFW_USE_STANDALONE_ASIO 1
#endif

#if defined(NETFW_USE_STANDALONE_ASIO) && NETFW_USE_STANDALONE_ASIO
#define NETFW_USE_ASIO_STANDALONE 1
#else
#define NETFW_USE_ASIO_STANDALONE 0
#endif

// 分支预测提示：读写热路径上的错误/异常分支用 NETFW_UNLIKELY 包裹，帮助
// 编译器把冷路径移出主流程（GCC/Clang 用 __builtin_expect 并影响代码布局）。
// MSVC 在 C++17 下没有等价内建（__builtin_expect 不可用，[[unlikely]] 需要
// C++20），退化为普通条件，布局由 PGO 负责。提示只影响优化，不改变语义。
#if defined(__GNUC__) || defined(__clang__)
#define NETFW_LIKELY(expr) (__builtin_expect(!!(expr), 1))
#define NETFW_UNLIKELY(expr) (__builtin_expect(!!(expr), 0))
#else
#define NETFW_LIKELY(expr) (expr)
#define NETFW_UNLIKELY(expr) (expr)
#endif
