#pragma once

#include "asio_compat.hpp"
#include "allocator.hpp"
#include "../error.hpp"
#include "../log.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace netfw
{

// TLS 握手默认超时（毫秒）：远程对端在 TCP 建连后必须在此时间内完成握手。
// 0 表示不设超时，仅在明确知道风险时通过 SetTlsHandshakeTimeout 关闭。
inline constexpr std::uint32_t kDefaultTlsHandshakeTimeoutMs = 10000;

struct TlsConfig
{
    std::string cert_file;
    std::string key_file;
    std::vector<std::string> ca_files;
    std::string server_name;
    // 结构体默认值；ClientCore 构造时覆盖为 Peer，ServerCore 构造时
    // 覆盖为 PeerFailIfNoCert，门面 SetVerifyMode 可再显式改写。
    TlsVerifyMode verify_mode = TlsVerifyMode::None;
    std::vector<std::string> alpn_protocols;
    std::uint32_t handshake_timeout_ms = kDefaultTlsHandshakeTimeoutMs;
};

namespace detail
{

#if NET_HAS_TLS

inline std::vector<unsigned char> EncodeAlpnWire(const std::vector<std::string>& protocols)
{
    std::vector<unsigned char> wire;
    for (const auto& protocol : protocols)
    {
        if (protocol.empty() || protocol.size() > 255)
        {
            throw std::invalid_argument("ALPN protocol length must be in [1, 255]");
        }
        wire.push_back(static_cast<unsigned char>(protocol.size()));
        wire.insert(wire.end(), protocol.begin(), protocol.end());
    }
    // TLS ALPN 的 ProtocolNameList 长度字段是 16 位，wire 最大 65535 字节；
    // 65536 及以上必须拒绝（> 65535 已排除 65536，不存在 off-by-one）。
    if (wire.size() > 65535)
    {
        throw std::invalid_argument("ALPN protocol list is too large");
    }
    return wire;
}

struct TlsContextBundle
{
    explicit TlsContextBundle(netfw::asio::ssl::context::method method) : context(method)
    {
    }

    netfw::asio::ssl::context context;
    TlsConfig config;
    std::vector<unsigned char> server_alpn_wire;
};

inline int AlpnSelectCallback(SSL* /*ssl*/, const unsigned char** out,
                              unsigned char* outlen, const unsigned char* in,
                              unsigned int inlen, void* argument)
{
    auto* bundle = static_cast<TlsContextBundle*>(argument);
    if (bundle == nullptr || bundle->server_alpn_wire.empty())
    {
        return SSL_TLSEXT_ERR_NOACK;
    }
    if (SSL_select_next_proto(const_cast<unsigned char**>(out), outlen,
                              bundle->server_alpn_wire.data(),
                              static_cast<unsigned int>(bundle->server_alpn_wire.size()),
                              in, inlen) == OPENSSL_NPN_NEGOTIATED)
    {
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

inline std::shared_ptr<TlsContextBundle> BuildTlsContext(const TlsConfig& config,
                                                        bool is_server)
{
#if !NETFW_USE_ASIO_STANDALONE && NETFW_LEGACY_BOOST_ASIO
    // Boost.Asio 1.62 has no generic tls_server/tls_client method enum. The
    // legacy tlsv12_* values are available and, with OpenSSL 1.1+, internally
    // map to TLS_method/TLS_server_method, so no_tlsv1/no_tlsv1_1 below still
    // reject old protocols and TLS 1.3 can still be negotiated.
    const auto method = is_server
                            ? netfw::asio::ssl::context::tlsv12_server
                            : netfw::asio::ssl::context::tlsv12_client;
#else
    const auto method = is_server
                            ? netfw::asio::ssl::context::tls_server
                            : netfw::asio::ssl::context::tls_client;
#endif
    auto bundle = std::make_shared<TlsContextBundle>(method);
    bundle->config = config;
    auto& context = bundle->context;
    long options = netfw::asio::ssl::context::default_workarounds |
                   netfw::asio::ssl::context::no_sslv2 |
                   netfw::asio::ssl::context::no_sslv3;
    // 显式禁用 TLSv1.0/TLSv1.1，避免旧版 OpenSSL 默认安全级别不足时的降级协商。
    // Boost 1.62（Asio 1.10.8）与独立 Asio 1.10.6 起提供对应选项常量；
    // 按 OpenSSL / Asio 版本条件编译以兼顾旧版兼容构建。
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10001000L && \
    (!NETFW_USE_ASIO_STANDALONE || AsioVersion >= 101006)
    options |= netfw::asio::ssl::context::no_tlsv1 |
               netfw::asio::ssl::context::no_tlsv1_1;
#endif
    context.set_options(options);

    const bool has_cert = !config.cert_file.empty();
    const bool has_key = !config.key_file.empty();
    if (has_cert != has_key)
    {
        throw std::invalid_argument("TLS certificate and private key must be configured together");
    }
    if (has_cert)
    {
        context.use_certificate_chain_file(config.cert_file);
        context.use_private_key_file(config.key_file, netfw::asio::ssl::context::pem);
    }
    else if (is_server)
    {
        throw std::invalid_argument("TLS server requires a certificate and private key");
    }

    if (!config.ca_files.empty())
    {
        for (const auto& ca_file : config.ca_files)
        {
            if (!ca_file.empty())
            {
                context.load_verify_file(ca_file);
            }
        }
        if (is_server && config.verify_mode != TlsVerifyMode::None)
        {
            // 让服务端在 CertificateRequest 中提供可接受的 CA 名称，
            // 便于持有对应客户端证书的对端自动选择证书。
            // 所有权：SSL_CTX_set_client_CA_list 是 set0 语义（别名
            // SSL_CTX_set0_CA_list），调用后 STACK 的所有权转移给 SSL_CTX，
            // 由 SSL_CTX_free 释放，调用者不要再 pop_free，否则 double-free；
            // 只有未传给 SSL_CTX 的空 STACK 才需要在这里释放。
            STACK_OF(X509_NAME)* names = sk_X509_NAME_new_null();
            bool names_owned_by_ctx = false;
            if (names != nullptr)
            {
                for (const auto& ca_file : config.ca_files)
                {
                    if (!ca_file.empty())
                    {
                        (void)SSL_add_file_cert_subjects_to_stack(
                            names, ca_file.c_str());
                    }
                }
                if (sk_X509_NAME_num(names) > 0)
                {
                    SSL_CTX_set_client_CA_list(context.native_handle(), names);
                    names_owned_by_ctx = true;
                }
            }
            if (names != nullptr && !names_owned_by_ctx)
            {
                sk_X509_NAME_pop_free(names, X509_NAME_free);
            }
        }
    }

    netfw::asio::ssl::verify_mode verify_mode = netfw::asio::ssl::verify_none;
    if (config.verify_mode == TlsVerifyMode::Peer)
    {
        verify_mode = netfw::asio::ssl::verify_peer;
    }
    else if (config.verify_mode == TlsVerifyMode::PeerFailIfNoCert)
    {
        verify_mode = netfw::asio::ssl::verify_peer |
                      netfw::asio::ssl::verify_fail_if_no_peer_cert;
    }
    context.set_verify_mode(verify_mode);
    context.set_verify_depth(10);

    if (!config.alpn_protocols.empty())
    {
        const auto wire = EncodeAlpnWire(config.alpn_protocols);
        if (is_server)
        {
            bundle->server_alpn_wire = wire;
            // bundle 由 SSL_CTX 对应的所有 stream 共同持有，回调参数在其存活期间有效。
            SSL_CTX_set_alpn_select_cb(context.native_handle(), &AlpnSelectCallback,
                                       bundle.get());
        }
        else
        {
            if (SSL_CTX_set_alpn_protos(context.native_handle(), wire.data(),
                                        static_cast<unsigned int>(wire.size())) != 0)
            {
                throw std::runtime_error("SSL_CTX_set_alpn_protos failed");
            }
        }
    }
    return bundle;
}

inline void ConfigureClientTlsStream(
    netfw::asio::ssl::stream<netfw::asio::ip::tcp::socket>& stream,
    const TlsConfig& config, const std::string& connect_host)
{
    const std::string verify_name =
        config.server_name.empty() ? connect_host : config.server_name;
    // 证书链验证必须与对端身份校验绑定：verify_peer 生效却没有验证名时只校链
    // 不校名，同一 CA 下任意有效证书都能冒充目标服务器（MITM）。宁可拒绝
    // 连接，也不能静默降级为无身份校验的握手。
    if (config.verify_mode != TlsVerifyMode::None && verify_name.empty())
    {
        throw std::invalid_argument(
            "TLS peer verification requires a non-empty server name or connect host");
    }
    if (!verify_name.empty())
    {
        if (SSL_set_tlsext_host_name(stream.native_handle(), verify_name.c_str()) != 1)
        {
            throw std::runtime_error("SSL_set_tlsext_host_name failed");
        }
    }
    if (config.verify_mode != TlsVerifyMode::None)
    {
#if !NETFW_USE_ASIO_STANDALONE && NETFW_LEGACY_BOOST_ASIO
        // Boost 1.62 lacks host_name_verification. Its predecessor
        // rfc2818_verification provides the equivalent hostname check through
        // the verify callback.
        stream.set_verify_callback(
            netfw::asio::ssl::rfc2818_verification(verify_name));
#else
        stream.set_verify_callback(
            netfw::asio::ssl::host_name_verification(verify_name));
#endif
    }
}

inline std::string GetNegotiatedAlpn(
    netfw::asio::ssl::stream<netfw::asio::ip::tcp::socket>& stream)
{
    const unsigned char* data = nullptr;
    unsigned int length = 0;
    SSL_get0_alpn_selected(stream.native_handle(), &data, &length);
    if (data == nullptr || length == 0)
    {
        return {};
    }
    return std::string(reinterpret_cast<const char*>(data), length);
}

#else

struct TlsContextBundle
{
    TlsConfig config;
};

inline std::shared_ptr<TlsContextBundle> BuildTlsContext(const TlsConfig&, bool)
{
    return nullptr;
}

#endif

} // namespace detail

#if NET_HAS_TLS
// CRTP TLS 组件；未启用 TLS 时不定义任何 TLS 门面/连接类型。
template <typename Derived>
class TlsComponent
{
public:
    void LoadCerts(std::string cert_file, std::string key_file)
    {
        config_.cert_file = std::move(cert_file);
        config_.key_file = std::move(key_file);
        config_.ca_files.clear();
    }

    void LoadCerts(std::string cert_file, std::string key_file,
                   std::string ca_file)
    {
        config_.cert_file = std::move(cert_file);
        config_.key_file = std::move(key_file);
        config_.ca_files.clear();
        if (!ca_file.empty())
        {
            config_.ca_files.push_back(std::move(ca_file));
        }
    }

    void LoadCerts(std::string cert_file, std::string key_file,
                   std::vector<std::string> ca_files)
    {
        config_.cert_file = std::move(cert_file);
        config_.key_file = std::move(key_file);
        config_.ca_files = std::move(ca_files);
    }

    void SetVerifyMode(TlsVerifyMode mode) noexcept
    {
        config_.verify_mode = mode;
    }

    void SetServerName(std::string server_name)
    {
        config_.server_name = std::move(server_name);
    }

    void SetAlpnProtocols(std::vector<std::string> protocols)
    {
        config_.alpn_protocols = std::move(protocols);
    }

    const TlsConfig& GetTlsConfig() const noexcept
    {
        return config_;
    }

    // 调整本连接的 TLS 握手超时（毫秒），0 表示不设超时。
    // 默认取 TlsConfig::handshake_timeout_ms，即 kDefaultTlsHandshakeTimeoutMs。
    void SetTlsHandshakeTimeout(std::uint32_t timeout_ms) noexcept
    {
        config_.handshake_timeout_ms = timeout_ms;
    }

    std::uint32_t GetTlsHandshakeTimeout() const noexcept
    {
        return config_.handshake_timeout_ms;
    }

    void InitializeTlsContext(std::shared_ptr<detail::TlsContextBundle> bundle)
    {
        bundle_ = std::move(bundle);
        if (bundle_)
        {
            config_ = bundle_->config;
        }
    }

    const std::shared_ptr<detail::TlsContextBundle>& GetTlsContext() const noexcept
    {
        return bundle_;
    }

    std::string GetNegotiatedProtocol() const
    {
        std::lock_guard<std::mutex> lock(negotiated_protocol_mutex_);
        return negotiated_protocol_;
    }

    // 在连接所属 strand 上发起 TLS 握手。
    // completion 签名：void(const ErrorCode& ec)，握手结束时在连接 strand 上调用且只调用一次；
    //   - ec 为空：握手成功；
    //   - ec 非空：握手失败，携带底层 I/O 或 SSL 错误码。
    // completion 会被 Asio 拷贝进 handler，必须可拷贝（捕获 shared_ptr/weak_ptr 的 lambda 直接满足）。
    // 用法：conn.AsyncHandshake(false, [self](const ErrorCode& ec) { self->OnHandshake(ec); });
    template <typename Completion>
    void AsyncHandshake(bool as_server, Completion&& completion)
    {
#if NET_HAS_TLS
        using CompletionType = std::decay_t<Completion>;
        static_assert(std::is_copy_constructible<CompletionType>::value,
                      "TLS handshake completion must be copy constructible: "
                      "Asio copies handlers");
        static_assert(std::is_invocable<CompletionType&, const ErrorCode&>::value,
                      "TLS handshake completion must be callable as "
                      "void(const ErrorCode&)");

        Derived& derived = *static_cast<Derived*>(this);
        auto self = derived.shared_from_this();

        // 握手必须有时限：对端在 TCP 建连后一直不发 ClientHello / 完成握手，
        // 会让 SSL 流与会话/连接对象长期挂起，远程可据此耗尽服务端资源。
        // 定时器与完成回调都绑定在连接 strand 上，串行执行；只让完成回调
        // 调用 completion 一次，超时只是关闭底层 socket 令握手失败。
        handshake_timed_out_ = false;
        const std::uint64_t generation = ++handshake_generation_;
        StartHandshakeTimer(derived, generation);

        derived.Stream().async_handshake(
            as_server ? netfw::asio::ssl::stream_base::server
                      : netfw::asio::ssl::stream_base::client,
            BindToStrand(
                derived.Strand(),
                MakeAllocHandler([self, completion = std::forward<Completion>(completion)](
                                     const ErrorCode& ec) mutable {
                    ErrorCode final_ec = ec;
                    if (self->handshake_timed_out_)
                    {
                        final_ec = TimedOut();
                    }
                    self->CancelHandshakeTimer();
                    if (!final_ec)
                    {
                        self->CacheNegotiatedProtocolOnStrand();
                    }
                    completion(final_ec);
                })));
#else
        (void)as_server;
        completion(MakeErrorCode(netfw::asio::error::operation_not_supported));
#endif
    }

protected:
    TlsComponent() = default;
    ~TlsComponent() = default;

private:
    TlsConfig config_;
    std::shared_ptr<detail::TlsContextBundle> bundle_;
    mutable std::mutex negotiated_protocol_mutex_;
    std::string negotiated_protocol_;

    std::unique_ptr<TimerType> handshake_timer_;
    std::uint64_t handshake_generation_ = 0;
    bool handshake_timed_out_ = false;

    void StartHandshakeTimer(Derived& derived, std::uint64_t generation)
    {
        const std::uint32_t timeout_ms = config_.handshake_timeout_ms;
        if (timeout_ms == 0)
        {
            return;
        }
        if (!handshake_timer_)
        {
            handshake_timer_ = std::make_unique<TimerType>(derived.IoContext());
        }
        // SetTimerExpiry 会取消同一 timer 上尚在等待的旧 async_wait。
        SetTimerExpiry(*handshake_timer_, timeout_ms);
        std::weak_ptr<Derived> weak = derived.weak_from_this();
        handshake_timer_->async_wait(BindToStrand(
            derived.Strand(),
            MakeAllocHandler([weak, generation](const ErrorCode& ec) {
                auto self = weak.lock();
                if (!self || ec)
                {
                    return;
                }
                self->OnHandshakeTimeout(generation);
            })));
    }

    void OnHandshakeTimeout(std::uint64_t generation)
    {
        if (generation != handshake_generation_)
        {
            return;
        }
        Derived& derived = *static_cast<Derived*>(this);
        handshake_timed_out_ = true;
        NETFW_LOG_WARN(derived.GetLogSink(),
                       "TLS handshake timed out, closing connection");
        // 关闭底层 socket 会取消挂起的 ssl 读写操作，使 async_handshake 的
        // completion 在 strand 上以错误完成；错误码在 completion 中换成 TimedOut。
        ErrorCode ignored;
        derived.LowestLayer().close(ignored);
    }

    void CancelHandshakeTimer() noexcept
    {
        ++handshake_generation_;
        handshake_timed_out_ = false;
        if (!handshake_timer_)
        {
            return;
        }
        try
        {
            handshake_timer_->cancel();
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_NOEXCEPT(
                ::netfw::LogLevel::Info, static_cast<Derived*>(this)->GetLogSink(),
                std::string("TLS handshake timer cancel failed: ") + error.what());
        }
        catch (...)
        {
            NETFW_LOG_NOEXCEPT(::netfw::LogLevel::Info,
                               static_cast<Derived*>(this)->GetLogSink(),
                               "TLS handshake timer cancel failed: unknown exception");
        }
    }

    void CacheNegotiatedProtocolOnStrand()
    {
        std::string protocol =
            detail::GetNegotiatedAlpn(static_cast<Derived*>(this)->Stream());
        std::lock_guard<std::mutex> lock(negotiated_protocol_mutex_);
        negotiated_protocol_ = std::move(protocol);
    }
};
#endif // NET_HAS_TLS

} // namespace netfw
