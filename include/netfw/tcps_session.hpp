#pragma once

#include "config.hpp"

#if NET_HAS_TLS

#include "detail/asio_compat.hpp"
#include "detail/component_tls.hpp"
#include "detail/connection_base.hpp"
#include "log.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <utility>

namespace netfw
{

class TcpsSession
    : public detail::ConnectionBase<
          TcpsSession, netfw::asio::ssl::stream<netfw::asio::ip::tcp::socket>>,
      public TlsComponent<TcpsSession>,
      public std::enable_shared_from_this<TcpsSession>
{
public:
    using Ptr = std::shared_ptr<TcpsSession>;
    using OnDataCallback =
        std::function<std::int32_t(const Ptr&, const std::uint8_t*, std::size_t)>;
    using OnCloseCallback = std::function<void(const Ptr&, const ErrorCode&)>;
    using StreamType = netfw::asio::ssl::stream<netfw::asio::ip::tcp::socket>;
    static constexpr bool kHasTls = true;

    // 由 Server 注入的具体通知回调，避免额外的虚基类。
    struct Hooks
    {
        std::function<void(const Ptr&)> on_connected;
        std::function<void(const Ptr&, const ErrorCode&)> on_tls_handshake;
        std::function<std::int32_t(const Ptr&, const std::uint8_t*, std::size_t)> on_data;
        std::function<void(const Ptr&, const ErrorCode&)> on_closed;
        std::function<bool(std::uint64_t, const std::string&, const std::string&)>
            on_key_changed;
    };

    TcpsSession(IoContextType& io,
                std::unique_ptr<netfw::asio::ip::tcp::socket> socket,
                std::uint64_t id,
                Hooks hooks,
                std::shared_ptr<detail::TlsContextBundle> bundle)
        : detail::ConnectionBase<TcpsSession, StreamType>(
              io, MakeStream(std::move(socket), bundle)),
          id_(id),
          hooks_(std::move(hooks))
    {
        this->InitializeTlsContext(std::move(bundle));
    }

    ~TcpsSession() = default;

    TcpsSession(const TcpsSession&) = delete;
    TcpsSession& operator=(const TcpsSession&) = delete;

    // 由 Server 在 OnAccept 返回后调用；先 TLS 握手，再 OnConnect。
    void StartSession()
    {
        auto self = shared_from_this();
        PostToStrand(this->Strand(), [self] { self->StartHandshakeOnStrand(); });
    }

    void Close()
    {
        Close(detail::MakeErrorCode(netfw::asio::error::operation_aborted));
    }

    void Close(const ErrorCode& ec)
    {
        this->PublishCloseRequest();
        auto self = shared_from_this();
        PostToStrand(this->Strand(), [self, ec] { self->CloseOnStrand(ec); });
    }

    // 设置 SO_LINGER{on,0} 后直接关闭底层 socket，发送 RST 跳过正常 FIN 流程。
    // 仍然在 session strand 上完成关闭通知，保证 OnClose 状态机串行。
    void CloseWithRst()
    {
        CloseWithRst(detail::MakeErrorCode(netfw::asio::error::operation_aborted));
    }

    void CloseWithRst(const ErrorCode& ec)
    {
        this->PublishCloseRequest();
        auto self = shared_from_this();
        PostToStrand(this->Strand(), [self, ec] {
            self->CloseOnStrand(ec, true);
        });
    }

    std::uint64_t Id() const noexcept
    {
        return id_;
    }

    std::uint64_t GetId() const noexcept
    {
        return id_;
    }

    // Session 专属回调，建议在 OnAccept 或 OnConnected 回调内、开始读之前
    // 于当前 Session 的 strand 上设置。未设置或传空回调时使用 Server 默认回调。
    void SetOnData(OnDataCallback callback)
    {
        on_data_override_ = std::move(callback);
    }

    void SetOnClose(OnCloseCallback callback)
    {
        on_close_override_ = std::move(callback);
    }

    void SetKey(std::string key)
    {
        bool rejected = false;
        {
            std::lock_guard<std::mutex> lock(key_mutex_);
            if (key_ == key)
            {
                return;
            }
            if (hooks_.on_key_changed &&
                !hooks_.on_key_changed(id_, key_, key))
            {
                rejected = true;
            }
            else
            {
                key_ = std::move(key);
            }
        }
        if (rejected)
        {
            NETFW_LOG_WARN(GetLogSink(),
                           "session key update rejected (duplicate key or session removed)");
        }
    }

    std::string GetKey() const
    {
        std::lock_guard<std::mutex> lock(key_mutex_);
        return key_;
    }

    // 仅供 SessionManager 在移除会话时与 key_ 串行化读写；调用方必须持有锁。
    std::mutex& KeyMutex() const noexcept
    {
        return key_mutex_;
    }

    std::string GetKeyLocked() const
    {
        return key_;
    }

    // ---- 组件需要的内部钩子 ----
    const LogSink* GetLogSink() const noexcept
    {
        return log_sink_.get();
    }

    void SetLogSink(std::shared_ptr<LogSink> sink) noexcept
    {
        log_sink_ = std::move(sink);
    }

    std::int32_t InvokeDataCallback(const std::uint8_t* data, std::size_t len)
    {
        if (this->IsClosing() || !this->IsConnected())
        {
            return -1;
        }
        OnDataCallback callback =
            on_data_override_ ? on_data_override_ : hooks_.on_data;
        if (!callback)
        {
            return detail::DeliveredLengthToConsumed(len);
        }
        try
        {
            return callback(shared_from_this(), data, len);
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(GetLogSink(),
                            std::string("OnData callback threw: ") + error.what());
            return -1;
        }
        catch (...)
        {
            NETFW_LOG_ERROR(GetLogSink(), "OnData callback threw unknown exception");
            return -1;
        }
    }

    // 由 ServerCore 在移除会话后调用；返回 false 表示使用 Server 默认 OnClose。
    bool InvokeOnCloseOverride(const ErrorCode& ec)
    {
        OnCloseCallback callback = on_close_override_;
        if (!callback)
        {
            return false;
        }
        try
        {
            callback(shared_from_this(), ec);
        }
        catch (const std::exception& error)
        {
            NETFW_LOG_ERROR(GetLogSink(),
                            std::string("OnClose callback threw: ") + error.what());
        }
        catch (...)
        {
            NETFW_LOG_ERROR(GetLogSink(), "OnClose callback threw unknown exception");
        }
        return true;
    }

    void HandleReadError(const ErrorCode& ec)
    {
        if (this->IsClosing())
        {
            return;
        }
        CloseOnStrand(ec);
    }

    void HandleWriteError(const ErrorCode& ec)
    {
        if (this->IsClosing())
        {
            return;
        }
        CloseOnStrand(ec);
    }

    void HandleReadTimeout()
    {
        if (this->IsClosing())
        {
            return;
        }
        NETFW_LOG_WARN(GetLogSink(),
                       "TLS session " + std::to_string(id_) + " read timeout");
        CloseOnStrand(detail::TimedOut());
    }

    void CancelPendingConnect() noexcept
    {
    }

private:
    // 统一应用 Session 快照。TLS 握手在 OnConnect 前完成，reuse_addr 等
    // 连接前项已无意义，因此只需在 OnConnect 回调之后应用一次。
    void ApplySessionSocketOptions()
    {
        this->ApplyOptions(this->SnapshotSocketOptions(), GetLogSink());
    }

    static std::unique_ptr<StreamType> MakeStream(
        std::unique_ptr<netfw::asio::ip::tcp::socket> socket,
        const std::shared_ptr<detail::TlsContextBundle>& bundle)
    {
        if (!socket || !bundle)
        {
            throw std::invalid_argument("TLS session requires a socket and SSL context");
        }
#if !NETFW_USE_ASIO_STANDALONE && NETFW_LEGACY_BOOST_ASIO
        // Boost 1.62's ssl::stream cannot be constructed from an rvalue
        // socket. Construct it from the socket's io_service, then move-assign
        // the already accepted socket into its next_layer(). Same io_service
        // keeps the stream engine and the socket on the same event loop.
        auto stream = std::make_unique<StreamType>(socket->get_io_service(),
                                                    bundle->context);
        stream->next_layer() = std::move(*socket);
        return stream;
#else
        return std::make_unique<StreamType>(std::move(*socket), bundle->context);
#endif
    }

    void StartHandshakeOnStrand()
    {
        if (started_ || this->IsClosing())
        {
            return;
        }
        started_ = true;
        auto self = shared_from_this();
        this->AsyncHandshake(true, [self](const ErrorCode& ec) {
            self->HandleHandshake(ec);
        });
    }

    void HandleHandshake(const ErrorCode& ec)
    {
        if (this->IsClosing())
        {
            return;
        }
        if (hooks_.on_tls_handshake)
        {
            hooks_.on_tls_handshake(shared_from_this(), ec);
        }
        if (this->IsClosing())
        {
            return;
        }
        if (ec)
        {
            CloseOnStrand(ec);
            return;
        }
        this->MarkConnected();
        if (hooks_.on_connected)
        {
            hooks_.on_connected(shared_from_this());
        }
        if (!this->IsConnected())
        {
            return;
        }
        // TLS 握手与 OnConnect 已完成；统一应用 Session 快照一次，
        // 包含 OnAccept/OnConnect 期间修改的全部选项。
        ApplySessionSocketOptions();
        this->ResetReadTimeout();
        this->StartHeartbeat();
        this->StartRead();
    }

    void CloseOnStrand(const ErrorCode& ec, bool reset = false)
    {
        if (!this->MarkClosingNotified())
        {
            return;
        }
        this->PrepareForClose(reset);
        // Server 注入的 hooks_.on_closed 恒非空；OnClose 覆盖由
        // ServerCore::OnClosed 内部调用 InvokeOnCloseOverride 处理。
        if (hooks_.on_closed)
        {
            hooks_.on_closed(shared_from_this(), ec);
        }
    }

    std::uint64_t id_;
    Hooks hooks_;
    OnDataCallback on_data_override_;
    OnCloseCallback on_close_override_;
    std::shared_ptr<LogSink> log_sink_;
    mutable std::mutex key_mutex_;
    std::string key_;
    bool started_ = false;
};

} // namespace netfw

#endif // NET_HAS_TLS
