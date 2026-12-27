cmake_minimum_required(VERSION 3.16)

project(netfw VERSION 2.2.0 LANGUAGES CXX)

option(NETFW_USE_STANDALONE_ASIO "Use standalone Asio instead of Boost.Asio" OFF)
option(NETFW_ENABLE_TLS "Enable OpenSSL TLS facades when OpenSSL is found" ON)
option(NETFW_BUILD_TESTS "Build netfw tests" ON)
option(NETFW_BUILD_EXAMPLES "Build netfw examples" ON)
set(NETFW_SANITIZE "" CACHE STRING
    "Sanitizer list, for example: address,undefined or thread (GCC/Clang)")
set(NETFW_BOOST_INCLUDE_DIR "" CACHE PATH
    "Optional explicit Boost headers directory (for multi-version compatibility tests)")

find_package(Threads REQUIRED)

if(NETFW_ENABLE_TLS)
    find_package(OpenSSL QUIET)
endif()

add_library(netfw INTERFACE)
add_library(netfw::netfw ALIAS netfw)
target_compile_features(netfw INTERFACE cxx_std_17)
target_include_directories(netfw INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_link_libraries(netfw INTERFACE Threads::Threads)
target_compile_definitions(netfw INTERFACE
    $<$<PLATFORM_ID:Windows>:_WIN32_WINNT=0x0A00>
    $<$<PLATFORM_ID:Windows>:NOMINMAX>
    $<$<PLATFORM_ID:Windows>:WIN32_LEAN_AND_MEAN>)

if(NETFW_USE_STANDALONE_ASIO)
    find_path(ASIO_INCLUDE_DIR NAMES asio.hpp REQUIRED)
    target_include_directories(netfw INTERFACE ${ASIO_INCLUDE_DIR})
    target_compile_definitions(netfw INTERFACE
        NETFW_USE_STANDALONE_ASIO=1
        ASIO_STANDALONE=1)
else()
    if(NETFW_BOOST_INCLUDE_DIR)
        target_include_directories(netfw BEFORE INTERFACE ${NETFW_BOOST_INCLUDE_DIR})
        set(BOOST_FROM_EXPLICIT_PATH TRUE)
    else()
        # vcpkg 与新版发行版提供 BoostConfig.cmake；没有 config 的旧环境
        # 回退到 CMake 的 FindBoost 模块。显式 NETFW_BOOST_INCLUDE_DIR
        # 可绕过系统 Boost，专门验证旧版头文件。
        find_package(Boost CONFIG QUIET)
        if(NOT Boost_FOUND)
            find_package(Boost REQUIRED)
        endif()
        if(NOT Boost_INCLUDE_DIRS AND TARGET Boost::headers)
            get_target_property(Boost_INCLUDE_DIRS Boost::headers INTERFACE_INCLUDE_DIRECTORIES)
        endif()
        # 直接传播头文件目录。vcpkg 的 imported target 在 MSVC 下会把
        # 其 include 标成 /external:I，部分 VS 版本下无法用于同目录内
        # 的嵌套 include；普通 -I 对 header-only 使用方式最稳定。
        target_include_directories(netfw INTERFACE ${Boost_INCLUDE_DIRS})
        message(STATUS "netfw: Boost headers at ${Boost_INCLUDE_DIRS}")
    endif()
    target_compile_definitions(netfw INTERFACE
        BOOST_ERROR_CODE_HEADER_ONLY
        # Boost 1.62 still emits MSVC auto-link pragmas for Boost.System.
        # netfw consumes Boost header-only, so do not ask the linker for a
        # prebuilt boost_system library (no such library is needed on GCC).
        BOOST_ALL_NO_LIB
        NETFW_USE_STANDALONE_ASIO=0)
endif()

if(NETFW_ENABLE_TLS AND OpenSSL_FOUND)
    set(NET_HAS_TLS 1)
    target_compile_definitions(netfw INTERFACE
        NET_HAS_TLS=1
        $<$<BOOL:${NETFW_USE_STANDALONE_ASIO}>:ASIO_HAS_OPENSSL=1>)
    target_link_libraries(netfw INTERFACE OpenSSL::SSL OpenSSL::Crypto)
    message(STATUS "netfw: TLS enabled (${OPENSSL_VERSION})")
else()
    set(NET_HAS_TLS 0)
    target_compile_definitions(netfw INTERFACE NET_HAS_TLS=0)
    message(STATUS "netfw: TLS disabled")
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(netfw INTERFACE
        -Wall -Wextra -Wpedantic
        $<$<CXX_COMPILER_ID:GNU>:-fcoroutines>)
    # SocketConfigComponent 用 std::atomic<SocketOptions> 存整份配置，
    # 该类型超过机器字长时需要 libatomic 提供的 __atomic_* 内建。
    if(NOT APPLE)
        target_link_libraries(netfw INTERFACE atomic)
    endif()
endif()

if(MSVC)
    # 模板实例化（多后端/多连接类型）在单个对象里可能超过 COFF 的
    # 节数限制，MSVC 会报 C1128；/bigobj 解除该限制。
    target_compile_options(netfw INTERFACE /utf-8 /bigobj)
    if(NETFW_USE_STANDALONE_ASIO AND ASIO_INCLUDE_DIR)
        target_compile_options(netfw INTERFACE "/I${ASIO_INCLUDE_DIR}")
    elseif(Boost_INCLUDE_DIRS)
        # Boost/vcpkg may classify its include root as an external include
        # because OpenSSL::SSL shares the same directory. Pass a literal /I
        # as well so nested Boost headers are always found.
        target_compile_options(netfw INTERFACE "/I${Boost_INCLUDE_DIRS}")
    endif()
endif()

if(NETFW_SANITIZE)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        message(FATAL_ERROR "NETFW_SANITIZE is supported with GCC/Clang only")
    endif()
    string(REPLACE "," ";" NETFW_SANITIZE_LIST "${NETFW_SANITIZE}")
    set(NETFW_SANITIZE_FLAGS "")
    foreach(san IN LISTS NETFW_SANITIZE_LIST)
        list(APPEND NETFW_SANITIZE_FLAGS "-fsanitize=${san}")
    endforeach()
    list(APPEND NETFW_SANITIZE_FLAGS -fno-omit-frame-pointer -g)
    separate_arguments(NETFW_SANITIZE_FLAGS_LIST UNIX_COMMAND "${NETFW_SANITIZE_FLAGS}")
    add_compile_options(${NETFW_SANITIZE_FLAGS_LIST})
    add_link_options(${NETFW_SANITIZE_FLAGS_LIST})
    message(STATUS "netfw: sanitizers ${NETFW_SANITIZE}")
endif()

# Windows + vcpkg：把实际链接到的 OpenSSL 运行时 DLL 放到可执行文件旁，
# 使示例与测试不依赖调用者手动修改 PATH。
function(netfw_stage_windows_runtime target)
    if(WIN32 AND DEFINED VCPKG_INSTALLED_DIR)
        file(GLOB _netfw_openssl_runtime_dlls
            "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin/libssl*.dll"
            "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin/libcrypto*.dll"
            "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/debug/bin/libssl*.dll"
            "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/debug/bin/libcrypto*.dll")
        if(_netfw_openssl_runtime_dlls)
            add_custom_command(TARGET ${target} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    ${_netfw_openssl_runtime_dlls}
                    "$<TARGET_FILE_DIR:${target}>"
                VERBATIM)
        endif()
    endif()
endfunction()

function(netfw_configure_ctest_runtime name timeout_seconds)
    set_tests_properties(${name} PROPERTIES TIMEOUT ${timeout_seconds})
    if(WIN32 AND DEFINED VCPKG_INSTALLED_DIR)
        # OpenSSL 的 Debug/Release DLL 位于 vcpkg installed bin；显式补充
        # PATH，避免 ctest 启动测试时因缺少运行时 DLL 卡在系统提示框。
        set(_netfw_test_path
            "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/debug/bin;${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin;$ENV{PATH}")
        string(REPLACE ";" "\\;" _netfw_test_path_escaped "${_netfw_test_path}")
        set_tests_properties(${name} PROPERTIES
            ENVIRONMENT "PATH=${_netfw_test_path_escaped}")
    endif()
endfunction()

if(NETFW_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(NETFW_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()
