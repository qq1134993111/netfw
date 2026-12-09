cmake_minimum_required(VERSION 3.20)
project(netfw VERSION 1.0.0 LANGUAGES CXX DESCRIPTION "Async TCP/TLS client-server framework built on Asio")

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(NETFW_BUILD_TESTS    "Build unit/integration tests" ON)
option(NETFW_BUILD_EXAMPLES "Build example programs"       ON)
set(NETFW_ASIO_BACKEND "standalone" CACHE STRING "Asio backend: standalone | boost | boost162")
set(NETFW_WITH_TLS "auto" CACHE STRING "TLS support: auto | on | off (auto = detect OpenSSL)")

# ---------------------------------------------------------------------------
# TLS compile-time auto detection (design doc 1.2)
# ---------------------------------------------------------------------------
set(NETFW_TLS_FOUND FALSE)
if(NETFW_WITH_TLS STREQUAL "on" OR NETFW_WITH_TLS STREQUAL "auto")
    find_package(OpenSSL QUIET)
    if(OpenSSL_FOUND)
        set(NETFW_TLS_FOUND TRUE)
    elseif(NETFW_WITH_TLS STREQUAL "on")
        message(FATAL_ERROR "NETFW_WITH_TLS=on but OpenSSL not found")
    endif()
endif()

if(NETFW_TLS_FOUND)
    message(STATUS "netfw: TLS support ENABLED (OpenSSL ${OPENSSL_VERSION})")
else()
    message(STATUS "netfw: TLS support DISABLED (plain TCP only)")
endif()

# ---------------------------------------------------------------------------
# Library
# ---------------------------------------------------------------------------
add_library(netfw
    src/log.cpp
    src/io_context_pool.cpp
    src/socket_options.cpp
    src/transport.cpp
    src/send_core.cpp
    src/recv_timeout.cpp
    src/heartbeat.cpp
    src/accept_loop.cpp
    src/connect_flow.cpp
    src/reconnect_policy.cpp
    src/reconnect_timer.cpp
    src/read_loop.cpp
    src/write_pump.cpp
    src/session_bootstrap.cpp
    src/session.cpp
    src/session_manager.cpp
    src/client.cpp
    src/server.cpp
)
target_include_directories(netfw PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_compile_features(netfw PUBLIC cxx_std_17)

if(NETFW_ASIO_BACKEND STREQUAL "standalone")
    find_package(asio REQUIRED)
    target_link_libraries(netfw PUBLIC asio::asio)
    target_compile_definitions(netfw PUBLIC NETFW_USE_STANDALONE_ASIO=1)
elseif(NETFW_ASIO_BACKEND STREQUAL "boost" OR NETFW_ASIO_BACKEND STREQUAL "boost162")
    find_package(Boost REQUIRED CONFIG)
    target_link_libraries(netfw PUBLIC Boost::headers)
    target_compile_definitions(netfw PUBLIC NETFW_USE_BOOST_ASIO=1)
    if(NETFW_ASIO_BACKEND STREQUAL "boost162")
        target_compile_definitions(netfw PUBLIC NETFW_BOOST_ASIO_162=1)
    endif()
else()
    message(FATAL_ERROR "Unknown NETFW_ASIO_BACKEND: ${NETFW_ASIO_BACKEND}")
endif()

if(NETFW_TLS_FOUND)
    target_link_libraries(netfw PUBLIC OpenSSL::SSL OpenSSL::Crypto)
    target_compile_definitions(netfw PUBLIC NETFW_HAS_TLS=1)
endif()

if(WIN32)
    target_link_libraries(netfw PUBLIC ws2_32 mswsock)
endif()

# /utf-8 必须对 netfw 自身及其所有下游目标生效（PUBLIC）：源码注释含
# UTF-8 中文，若消费方（examples/tests）缺少该选项，MSVC 会按代码页
# 936 解码并报 C4819/C2059 错误。
if(MSVC)
    target_compile_options(netfw PUBLIC /W4 /utf-8)
else()
    target_compile_options(netfw PRIVATE -Wall -Wextra)
endif()

# ---------------------------------------------------------------------------
# Examples
# ---------------------------------------------------------------------------
if(NETFW_BUILD_EXAMPLES)
    add_executable(tcp_echo_server examples/tcp_echo_server.cpp)
    target_link_libraries(tcp_echo_server PRIVATE netfw)

    add_executable(tcp_echo_client examples/tcp_echo_client.cpp)
    target_link_libraries(tcp_echo_client PRIVATE netfw)

    if(NETFW_TLS_FOUND)
        add_executable(tls_echo_server examples/tls_echo_server.cpp)
        target_link_libraries(tls_echo_server PRIVATE netfw)

        add_executable(tls_echo_client examples/tls_echo_client.cpp)
        target_link_libraries(tls_echo_client PRIVATE netfw)
    endif()
endif()

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
if(NETFW_BUILD_TESTS)
    enable_testing()
    add_executable(netfw_tests tests/test_main.cpp tests/test_cert.hpp)
    target_link_libraries(netfw_tests PRIVATE netfw)
    if(NETFW_TLS_FOUND)
        target_link_libraries(netfw_tests PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(MSVC)
        target_compile_options(netfw_tests PRIVATE /W4 /utf-8)
    endif()
    add_test(NAME netfw_tests COMMAND netfw_tests)
    set_tests_properties(netfw_tests PROPERTIES TIMEOUT 180)

    # 长稳/压力测试工具（手动运行；默认 300 秒、4 个客户端）。
    add_executable(netfw_stress_5min tests/stress_5min.cpp tests/test_cert.hpp)
    target_link_libraries(netfw_stress_5min PRIVATE netfw)
    if(NETFW_TLS_FOUND)
        target_link_libraries(netfw_stress_5min
            PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()

    # 断线自动重连演示（服务端每收 5 条主动断开）。
    add_executable(netfw_reconnect_demo tests/reconnect_demo.cpp tests/test_cert.hpp)
    target_link_libraries(netfw_reconnect_demo PRIVATE netfw)
    if(NETFW_TLS_FOUND)
        target_link_libraries(netfw_reconnect_demo
            PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
endif()