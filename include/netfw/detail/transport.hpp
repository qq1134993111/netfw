// netfw/detail/transport.hpp - 内部 socket/TLS 抽象（非公共 API）
#pragma once

#include "netfw/compat.hpp"

#include <functional>
#include <memory>

namespace netfw {
namespace detail {

// 单次异步读最多向 streambuf 准备多少字节（仅流模式）。
// 注意：包模式走 asio::async_read_until，读取量由 asio 自己算
//（impl/read_until.hpp：min(max(512, 剩余容量), min(65536, 上限))），
// 不受这个值影响。
inline constexpr std::size_t kDefaultReadChunk = 64 * 1024;
inline constexpr std::size_t kMinReadChunk = 512;
inline constexpr std::size_t kMaxReadChunk = 1024 * 1024;

// 把外部设置的值收敛到 [kMinReadChunk, kMaxReadChunk]；0 表示恢复默认。
inline std::size_t clamp_read_chunk(std::size_t bytes) {
    if (bytes == 0)
        return kDefaultReadChunk;
    if (bytes < kMinReadChunk)
        return kMinReadChunk;
    if (bytes > kMaxReadChunk)
        return kMaxReadChunk;
    return bytes;
}

// 对纯 TCP 流与 TLS 流的轻量抽象，使 Session 可以是单一的非模板类
// （session_ptr = shared_ptr<Session>）。
class Transport {
public:
    virtual ~Transport() = default;

    using read_handler = std::function<void(const error_code&, std::size_t)>;
    using write_handler = std::function<void(const error_code&)>;
    using handshake_handler = std::function<void(const error_code&)>;

    virtual net::ip::tcp::socket& socket() = 0;
    virtual bool is_tls() const = 0;

    // 设置流模式下单次读的块大小。只影响之后发起的读操作（在飞的读
    // 用的是发起时的值）。调用方负责夹紧到 [kMinReadChunk, kMaxReadChunk]；
    // 这里再兜一层，避免 0 或超大值导致 prepare() 行为退化。
    virtual void set_read_chunk(std::size_t bytes) = 0;

    // 流模式：读取当前可用的数据，commit 到 buf 的 get 区。
    virtual void async_read_some(streambuf& buf, read_handler handler) = 0;

    // 包模式：读到用户的 matcher 报告有完整包为止。
    // 成功时 handler 收到 (success, matched_bytes)；已匹配的字节仍留在
    // buf 中（由应用决定何时消费），与 asio 的 async_read_until
    // match-condition 语义一致。
    virtual void async_read_until(streambuf& buf, const matcher_fn& matcher,
                                  read_handler handler) = 0;

    virtual void async_write(const net::const_buffer& buffer,
                             write_handler handler) = 0;

    // 默认实现：不支持该操作（纯传输）。
    virtual void async_handshake(handshake_handler handler) {
        if (handler)
            handler(net::error::operation_not_supported);
    }

    virtual void shutdown_and_close() = 0;
};

std::unique_ptr<Transport> make_plain_transport(net::ip::tcp::socket&& socket);

#ifdef NETFW_HAS_TLS
// as_client 选择 TLS 握手角色。
std::unique_ptr<Transport> make_tls_transport(
    net::ip::tcp::socket&& socket, std::unique_ptr<net::ssl::context> context,
    bool as_client);
#endif

} // namespace detail
} // namespace netfw