// netfw/socket_options.hpp - socket 选项与 TLS 配置（设计文档 6）
#pragma once

#include "netfw/compat.hpp"

#include <string>
#include <vector>

namespace netfw {

// 客户端和服务端通用的 socket 选项。
// 零值 / false 表示"保持操作系统默认值不变"。
struct socket_options {
    int  recv_buffer_size = 0;   // SO_RCVBUF
    int  send_buffer_size = 0;   // SO_SNDBUF
    bool tcp_nodelay      = false; // TCP_NODELAY
    bool keep_alive       = false; // SO_KEEPALIVE

    // 平台相关的 keepalive 参数（Windows: SIO_KEEPALIVE_VALS，
    // Linux: TCP_KEEPIDLE/TCP_KEEPINTVL/TCP_KEEPCNT）。0 = 保持默认。
    std::uint32_t keepalive_idle_ms     = 0;
    std::uint32_t keepalive_interval_ms = 0;
    std::uint32_t keepalive_count       = 0;

    // 将选项应用到一个已打开（不一定已连接）的 socket。
    // 某个选项应用失败时返回 false（记 WARN 日志）。
    static bool apply(net::ip::tcp::socket& socket, const socket_options& opts);
};

// TLS 配置。该结构体始终存在，使用户代码无论有没有 TLS 库都能编译；
// 构建没有 NETFW_HAS_TLS 时，请求 TLS 会优雅降级（返回 false / 记警告日志）。
struct tls_config {
    bool enabled = false;

    // 客户端侧：用于校验服务端证书的信任锚。
    std::string ca_file;

    // 额外的信任锚（PEM 文件），与 ca_file 累加（等价于把所有文件拼成
    // bundle 后交给 ca_file）。保留 ca_file 单值字段只为向后兼容。
    // 语义：空字符串元素跳过；任一文件加载失败 → make_context 返回 nullptr
    //（fail-closed，日志带路径）；重复文件幂等；证书链中任一 CA 命中即视为
    // 可信。按客户端身份做授权需业务层依据 CN/SAN 另行判断。
    std::vector<std::string> ca_files;

    // 身份（服务端侧，或双向 TLS 的客户端侧）。
    std::string cert_file;
    std::string key_file;
    // 是否校验对端证书（客户端校验服务端；服务端提供了 ca_file 时
    // 可以校验客户端）。
    bool verify_peer = true;
    // 用于证书校验 / SNI 的主机名。
    std::string server_name;

    // TLS 版本策略：false = 用库支持的最高版本（tlsv1_*，含 TLS 1.3）；
    // true = 钉在 TLS 1.2（tlsv12_*，用于与只支持 1.2 的对端互操作）。
    // 若链接的 OpenSSL 禁用了 TLS 1.0-1.1（现代发行版常见），tlsv1_* 可能
    // 报 "no protocols available"，此时应设 pin_tls12 = true。
    bool pin_tls12 = false;

#ifdef NETFW_HAS_TLS
    // 根据此配置构建 asio ssl::context。
    // 失败时返回 nullptr（已记错误日志）。
    std::unique_ptr<net::ssl::context> make_context(
        net::ssl::context::method /*side*/) const;
#endif
};

} // namespace netfw