// netfw/socket_options.cpp - socket 选项与 TLS 配置实现
#include "netfw/socket_options.hpp"
#include "netfw/log.hpp"

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <mstcpip.h>
#else
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#endif

#ifdef NETFW_HAS_TLS
#  include <filesystem>
#  include <openssl/ssl.h>
#  include <openssl/x509.h>
#  include <openssl/x509v3.h>
#endif

namespace netfw {

namespace {

// 单选项应用失败：记 WARN 并返回 false，由 Apply() 汇总结果。
bool set_or_warn(net::ip::tcp::socket& socket, const net::socket_base::receive_buffer_size& so) {
    error_code ec;
    socket.set_option(so, ec);
    if (ec) {
        NETFW_LOG(LogLevel::Warn, "set SO_RCVBUF failed: " << ec.message());
        return false;
    }
    return true;
}

bool set_or_warn(net::ip::tcp::socket& socket, const net::socket_base::send_buffer_size& so) {
    error_code ec;
    socket.set_option(so, ec);
    if (ec) {
        NETFW_LOG(LogLevel::Warn, "set SO_SNDBUF failed: " << ec.message());
        return false;
    }
    return true;
}

} // namespace

bool SocketOptions::Apply(net::ip::tcp::socket& socket, const SocketOptions& opts) {
    using net::socket_base;
    bool ok = true;

    // 参数摘要：一次 Apply 记一行，便于对照"配置了什么"与"哪里失败"。
    // 每个连接都会调用 Apply，故用 Debug：默认 logger 不输出，只有安装
    // 了自定义 logger 的应用才会看到，避免常规运行刷屏。
    // 后续每个具体选项的失败仍单独记 WARN。
    NETFW_LOG(LogLevel::Debug, "SocketOptions::Apply: recv_buffer_size="
        << opts.recv_buffer_size << " send_buffer_size=" << opts.send_buffer_size
        << " tcp_nodelay=" << (opts.tcp_nodelay ? 1 : 0)
        << " keep_alive=" << (opts.keep_alive ? 1 : 0)
        << " keepalive_idle_ms=" << opts.keepalive_idle_ms
        << " keepalive_interval_ms=" << opts.keepalive_interval_ms
        << " keepalive_count=" << opts.keepalive_count);

    if (opts.recv_buffer_size > 0 &&
        !set_or_warn(socket, socket_base::receive_buffer_size(opts.recv_buffer_size)))
        ok = false;
    if (opts.send_buffer_size > 0 &&
        !set_or_warn(socket, socket_base::send_buffer_size(opts.send_buffer_size)))
        ok = false;

    if (opts.tcp_nodelay) {
        error_code ec;
        socket.set_option(net::ip::tcp::no_delay(true), ec);
        if (ec) {
            NETFW_LOG(LogLevel::Warn, "set TCP_NODELAY failed: " << ec.message());
            ok = false;
        }
    }

    if (opts.keep_alive) {
        error_code ec;
        socket.set_option(socket_base::keep_alive(true), ec);
        if (ec) {
            NETFW_LOG(LogLevel::Warn, "set SO_KEEPALIVE failed: " << ec.message());
            ok = false;
        }
    }

#ifdef _WIN32
    if (opts.keepalive_idle_ms > 0 || opts.keepalive_interval_ms > 0) {
        tcp_keepalive vals{};
        vals.onoff = opts.keep_alive ? 1 : 0;
        vals.keepalivetime = opts.keepalive_idle_ms;
        vals.keepaliveinterval = opts.keepalive_interval_ms;
        DWORD bytes_returned = 0;
        (void)bytes_returned;
        SOCKET raw = static_cast<SOCKET>(socket.native_handle());
        if (::ioctlsocket(raw, SIO_KEEPALIVE_VALS,
                          reinterpret_cast<u_long*>(&vals)) == SOCKET_ERROR) {
            NETFW_LOG(LogLevel::Warn, "set keepalive values failed: "
                << ::WSAGetLastError());
            ok = false;
        }
    }
#else
    // setsockopt() 接收 int 描述符；Asio 若改变 native_handle() 的类型，
    // 必须显式适配，不能悄悄截断。
    static_assert(sizeof(decltype(socket.native_handle())) <= sizeof(int),
                  "asio socket native_handle must fit in int: "
                  "setsockopt() takes an int descriptor");

    int raw = static_cast<int>(socket.native_handle());
    auto set_int = [&](int level, int optname, std::uint32_t value, const char* name) {
        if (value == 0) return;
        int v = static_cast<int>(value);
        if (::setsockopt(raw, level, optname, &v, sizeof(v)) != 0) {
            NETFW_LOG(LogLevel::Warn, "set " << name << " failed");
            ok = false;
        }
    };
    set_int(IPPROTO_TCP, TCP_KEEPIDLE, opts.keepalive_idle_ms / 1000, "TCP_KEEPIDLE");
    set_int(IPPROTO_TCP, TCP_KEEPINTVL, opts.keepalive_interval_ms / 1000, "TCP_KEEPINTVL");
    set_int(IPPROTO_TCP, TCP_KEEPCNT, opts.keepalive_count, "TCP_KEEPCNT");
#endif

    return ok;
}

#ifdef NETFW_HAS_TLS
namespace {

// 跨平台 ASCII 大小写无关比较（主机名按 RFC 6125 大小写不敏感）。
int HostnameIcmp(const char* a, const char* b) {
#ifdef _WIN32
    return _stricmp(a, b);
#else
    return strcasecmp(a, b);
#endif
}

// 检查证书是否匹配期望主机名（SAN dNSName 优先，回退 CN）。
// 通配符证书：仅支持 "*." 前缀匹配单级标签（如 *.example.com 匹配
// a.example.com，不匹配 a.b.example.com）。
bool CheckCertHostname(X509* cert, const std::string& expected) {
    if (expected.empty() || !cert)
        return false;

    bool matched = false;
    bool has_san_dns = false; // 证书是否含 dNSName 类型的 SAN

    // 1) SAN dNSName（RFC 6125 首选）。
    GENERAL_NAMES* names = static_cast<GENERAL_NAMES*>(
        X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
    if (names) {
        for (int i = 0; i < sk_GENERAL_NAME_num(names) && !matched; ++i) {
            GENERAL_NAME* gen = sk_GENERAL_NAME_value(names, i);
            if (gen->type != GEN_DNS || !gen->d.dNSName)
                continue;
            has_san_dns = true;
            const unsigned char* ascii =
                ASN1_STRING_get0_data(gen->d.dNSName);
            int len = ASN1_STRING_length(gen->d.dNSName);
            if (!ascii || len <= 0)
                continue;
            std::string dns(reinterpret_cast<const char*>(ascii),
                            static_cast<std::size_t>(len));
            if (dns.size() == expected.size() &&
                HostnameIcmp(dns.c_str(), expected.c_str()) == 0) {
                matched = true;
                break;
            }
            // 通配符只匹配一个完整标签（RFC 6125）："*.example.com" 可以，
            // "*.com" 这类覆盖公共后缀的过宽证书拒绝。
            if (dns.size() >= 4 && dns[0] == '*' && dns[1] == '.') {
                const std::string base = dns.substr(2); // "example.com"
                // base 必须含点：拒绝 "*.com"。
                if (!base.empty() && base.find('.') != std::string::npos) {
                    const std::string suffix = "." + base;
                    if (expected.size() > suffix.size() &&
                        expected.compare(expected.size() - suffix.size(),
                                         suffix.size(), suffix) == 0) {
                        const std::string label =
                            expected.substr(0, expected.size() - suffix.size());
                        if (!label.empty() &&
                            label.find('.') == std::string::npos) {
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }
        GENERAL_NAMES_free(names);
    }

    // 2) 回退到 CN：仅当证书没有任何 dNSName 类型的 SAN 时。
    // RFC 6125 规定存在 SAN dNSName 就只检查 SAN；否则 SAN=attacker.com
    // 而 CN=localhost 的证书能被伪装成 localhost。
    if (!matched && !has_san_dns) {
        X509_NAME* subj = X509_get_subject_name(cert);
        if (subj) {
            char cn[256];
            int n = X509_NAME_get_text_by_NID(subj, NID_commonName, cn,
                                              static_cast<int>(sizeof(cn)));
            if (n > 0) {
                cn[n] = '\0';
                if (std::string(cn).size() == expected.size() &&
                    HostnameIcmp(cn, expected.c_str()) == 0)
                    matched = true;
            }
        }
    }

    if (!matched) {
        NETFW_LOG(LogLevel::Error, "TLS hostname verification failed: peer "
            "certificate does not match expected hostname '" << expected << "'");
    }
    return matched;
}

// 记录一个配置文件路径的可用性。仅是诊断：真正加载失败仍由 asio 记
// ERROR 并让 MakeContext 返回 nullptr（Fail-closed），这里不改变控制流。
// consequence 用自然语言说明缺失后会发生什么，便于从日志直接定位配置问题。
void warn_if_config_file_missing(const char* field, const std::string& path,
                                 const char* consequence) {
    if (path.empty())
        return;
    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    if (ec) {
        NETFW_LOG(LogLevel::Warn, "TlsConfig." << field << ": cannot stat '"
            << path << "': " << ec.message() << " - " << consequence);
    } else if (!exists) {
        NETFW_LOG(LogLevel::Warn, "TlsConfig." << field
            << ": file does not exist: '" << path << "' - " << consequence);
    }
}

} // namespace

std::unique_ptr<net::ssl::context> TlsConfig::MakeContext(
    net::ssl::context::method side) const {
    // 参数摘要：一次 MakeContext 记一行，列出全部配置字段与文件路径。
    // 用 Debug 避免常规运行刷屏；文件缺失另记 WARN（含后果说明），
    // 具体加载失败仍记 ERROR——这两类异常在默认日志级别下也可见。
    std::string ca_files_str;
    for (const auto& f : ca_files) {
        if (!ca_files_str.empty())
            ca_files_str += ", ";
        ca_files_str += "'" + f + "'";
    }
    NETFW_LOG(LogLevel::Debug, "TlsConfig::MakeContext: method="
        << static_cast<int>(side) << " enabled=" << (enabled ? 1 : 0)
        << " verify_peer=" << (verify_peer ? 1 : 0)
        << " pin_tls12=" << (pin_tls12 ? 1 : 0)
        << " server_name='" << server_name << "'"
        << " ca_file='" << ca_file << "'"
        << " ca_files=[" << ca_files_str << "]"
        << " cert_file='" << cert_file << "'"
        << " key_file='" << key_file << "'");

    warn_if_config_file_missing("ca_file", ca_file,
        "no trust anchor for peer verification; verified peers will Fail");
    for (const auto& f : ca_files)
        warn_if_config_file_missing("ca_files[]", f,
            "no trust anchor for peer verification; verified peers will Fail");
    warn_if_config_file_missing("cert_file", cert_file,
        "local certificate chain cannot be presented; handshake will Fail");
    warn_if_config_file_missing("key_file", key_file,
        "local private key cannot be loaded; handshake will Fail");

    auto ctx = std::make_unique<net::ssl::context>(side);
    error_code ec;
    try {
        if (verify_peer) {
            // 服务端必须同时设置 SSL_VERIFY_FAIL_IF_NO_PEER_CERT：
            // 只设 SSL_VERIFY_PEER 时 OpenSSL 仅发送 CertificateRequest，
            // 客户端不提供证书仍会完成握手——mTLS 形同虚设。
            // 客户端模式下 OpenSSL 会忽略 FAIL_IF_NO_PEER_CERT 位，
            // 因此统一设置不会改变客户端的校验行为。
            const auto mode = static_cast<net::ssl::verify_mode>(
                static_cast<int>(net::ssl::verify_peer) |
                static_cast<int>(net::ssl::verify_fail_if_no_peer_cert));
            ctx->set_verify_mode(mode, ec);
        } else {
            ctx->set_verify_mode(net::ssl::verify_none, ec);
        }
        if (ec) {
            NETFW_LOG(LogLevel::Error, "ssl set_verify_mode failed: " << ec.message());
            return nullptr;
        }
        // 已知差异（Boost 1.62 + OpenSSL 3）：上面的 verify_mode 本身是
        // 生效的（实测 SSL_CTX_get_verify_mode() == SSL_VERIFY_PEER |
        // SSL_VERIFY_FAIL_IF_NO_PEER_CERT），但旧版 Boost.Asio SSL 层与
        // OpenSSL 3 配合时，服务端不会按预期拒绝“客户端不提供证书”或
        // “客户端证书链不受信”的连接。纯 TCP 及现代 Boost.Asio 不受影响；
        // 需要严格 mTLS 时请使用较新的 Boost（详见 README 的 1.62 说明）。
        // 下面的 verify_callback 主机名校验不受该差异影响。
        // 信任锚加载：ca_file（单值，向后兼容）+ ca_files（多值）。
        // SSL_CTX_load_verify_locations 每次调用把文件中的证书追加到
        // X509_STORE，多次调用累积，等价于一个含所有 CA 的 bundle。
        // 空路径跳过；任一文件失败即 Fail-closed（不静默降级信任集）。
        auto load_ca_file = [&](const std::string& path) -> bool {
            if (path.empty())
                return true;
            ctx->load_verify_file(path, ec);
            if (ec) {
                NETFW_LOG(LogLevel::Error, "load_verify_file(" << path
                    << ") failed: " << ec.message());
                return false;
            }
            return true;
        };
        if (!load_ca_file(ca_file))
            return nullptr;
        for (const auto& extra : ca_files) {
            if (!load_ca_file(extra))
                return nullptr;
        }
        if (!cert_file.empty() || !key_file.empty()) {
            // cert/key 必须成对；只设一个时直接报错，避免后续错误指向空文件名。
            if (cert_file.empty() || key_file.empty()) {
                NETFW_LOG(LogLevel::Error,
                    "TlsConfig: cert_file and key_file must be set "
                    "together (cert_file=" << cert_file << ", key_file="
                    << key_file << ")");
                return nullptr;
            }
            ctx->use_certificate_chain_file(cert_file, ec);
            if (ec) {
                NETFW_LOG(LogLevel::Error, "use_certificate_chain_file(" << cert_file
                    << ") failed: " << ec.message());
                return nullptr;
            }
            ctx->use_private_key_file(key_file, net::ssl::context::pem, ec);
            if (ec) {
                NETFW_LOG(LogLevel::Error, "use_private_key_file(" << key_file
                    << ") failed: " << ec.message());
                return nullptr;
            }
        }

        // 主机名校验：verify_peer 且配置了 server_name 时，在链校验之外
        // 额外绑定证书身份。server_name 为空则不强制（向后兼容），只记一条
        // 警告提示部署者显式配置。
        if (verify_peer && !server_name.empty()) {
            const std::string expected = server_name;
            ctx->set_verify_callback(
                [expected](bool preverified, net::ssl::verify_context& vctx) {
                    if (!preverified)
                        return false;
                    X509_STORE_CTX* store = vctx.native_handle();
                    X509* cert = X509_STORE_CTX_get0_cert(store);
                    if (!cert)
                        return false;
                    return CheckCertHostname(cert, expected);
                },
                ec);
            if (ec) {
                NETFW_LOG(LogLevel::Error,
                    "ssl set_verify_callback failed: " << ec.message());
                return nullptr;
            }
        } else if (verify_peer) {
            NETFW_LOG(LogLevel::Warn,
                "TlsConfig::server_name is empty while verify_peer=true: "
                "peer certificate identity will NOT be hostname-checked. "
                "Set server_name to Bind the certificate to a host.");
        }
    } catch (const std::exception& e) {
        NETFW_LOG(LogLevel::Error, "tls context setup exception: " << e.what());
        return nullptr;
    }
    return ctx;
}
#endif

} // namespace netfw