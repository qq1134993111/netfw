#include "netfw/netfw.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#ifndef NETFW_STRESS_CERT_DIR
#  define NETFW_STRESS_CERT_DIR "netfw/tests/certs"
#endif

namespace
{

using namespace std::chrono_literals;

struct Options
{
    std::size_t connections = 4;
    std::size_t messages = 2000;
    std::size_t producers = 2;
    std::size_t threads = 6;
    std::size_t payload = 96;
    std::size_t rounds = 2;
    std::size_t max_queued = 8192;
    std::uint32_t heartbeat_ms = 50;
    std::uint32_t read_timeout_ms = 5000;
    std::uint32_t timeout_ms = 60000;
    std::string cert_dir = NETFW_STRESS_CERT_DIR;
    bool help = false;
};

struct ScenarioSpec
{
    bool tls = false;
    bool packet = false;

    std::string Name() const
    {
        return std::string(tls ? "tls" : "plain") + "/" +
               (packet ? "packet" : "stream");
    }
};

struct RoundOutcome
{
    bool ok = false;
    std::string error;
    std::uint64_t bytes_received = 0;
    std::uint64_t queue_full = 0;
    std::uint64_t heartbeats = 0;
    std::uint64_t accepts = 0;
    std::uint64_t connects = 0;
    std::uint64_t closes = 0;
};

struct ScenarioResult
{
    std::string name;
    bool skipped = false;
    bool ok = true;
    std::string error;
    std::size_t rounds_completed = 0;
    std::uint64_t frames = 0;
    std::uint64_t bytes_received = 0;
    std::uint64_t queue_full = 0;
    std::uint64_t heartbeats = 0;
    std::uint64_t elapsed_ms = 0;
};

std::string JoinPath(const std::string& directory, const std::string& filename)
{
    if (directory.empty() || directory.back() == '/' || directory.back() == '\\')
    {
        return directory + filename;
    }
    return directory + "/" + filename;
}

bool FileReadable(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    return file.good();
}

bool ParseUnsigned(const std::string& text, std::uint64_t& value)
{
    if (text.empty())
    {
        return false;
    }
    std::uint64_t result = 0;
    for (char ch : text)
    {
        if (ch < '0' || ch > '9')
        {
            return false;
        }
        const std::uint64_t digit = static_cast<std::uint64_t>(ch - '0');
        if (result > ((std::numeric_limits<std::uint64_t>::max)() - digit) / 10)
        {
            return false;
        }
        result = result * 10 + digit;
    }
    value = result;
    return true;
}

std::string MakePayload(std::uint64_t connection, std::uint64_t sequence,
                        std::size_t payload_size)
{
    std::string payload(payload_size, 'a');
    std::uint64_t state = ((connection + 1) * 0x9E3779B97F4A7C15ULL) ^
                          ((sequence + 0x517CC1B727220A95ULL) * 0xBF58476D1CE4E5B9ULL);
    for (std::size_t i = 0; i < payload_size; ++i)
    {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        const std::uint64_t mixed = state * 0x2545F4914F6CDD1DULL;
        payload[i] = static_cast<char>('a' + ((mixed >> 59) % 26));
    }
    return payload;
}

std::string MakeFrame(std::uint64_t connection, std::uint64_t sequence,
                      std::size_t payload_size)
{
    std::string frame;
    frame.reserve(payload_size + 48);
    frame += std::to_string(connection);
    frame.push_back(':');
    frame += std::to_string(sequence);
    frame.push_back(':');
    frame += MakePayload(connection, sequence, payload_size);
    frame.push_back('\n');
    return frame;
}

struct ServerStats
{
    std::atomic<std::uint64_t> accepts{0};
    std::atomic<std::uint64_t> connects{0};
    std::atomic<std::uint64_t> closes{0};
    std::atomic<std::uint64_t> tls_ok{0};
    std::atomic<std::uint64_t> tls_failed{0};
    std::atomic<std::uint64_t> data_callbacks{0};
    std::atomic<std::uint64_t> send_errors{0};
    std::atomic<std::uint64_t> bytes_echoed{0};
    std::mutex stream_mutex;
    std::unordered_map<std::uint64_t, std::string> stream_pending;
    mutable std::mutex error_mutex;
    std::string error;

    void RecordError(std::string message)
    {
        std::lock_guard<std::mutex> lock(error_mutex);
        if (error.empty())
        {
            error = std::move(message);
        }
    }

    std::string GetError() const
    {
        std::lock_guard<std::mutex> lock(error_mutex);
        return error;
    }
};

template <typename T>
void PrintLine(const T& value)
{
    std::cout << value << '\n';
}

template <typename Predicate>
bool WaitUntil(Predicate&& predicate, std::chrono::milliseconds timeout,
               std::chrono::milliseconds poll = 2ms)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;)
    {
        if (predicate())
        {
            return true;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
        {
            return predicate();
        }
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        std::this_thread::sleep_for((std::min)(poll, remaining));
    }
}

// 每个客户端连接对应一个 StressClient 状态。回调只持有 weak_ptr，
// 防止 Client -> Core -> callback -> state -> Client 的引用环。
template <typename ClientT>
class StressClient : public std::enable_shared_from_this<StressClient<ClientT>>
{
public:
    StressClient(std::size_t index, const Options& options, bool packet_mode)
        : index_(index),
          options_(options),
          packet_mode_(packet_mode),
          seen_(options.messages, 0)
    {
    }

    void AttachClient(std::unique_ptr<ClientT> client)
    {
        client_ = std::move(client);
        client_->SetOnConnected([weak = this->weak_from_this()] {
            if (auto self = weak.lock())
            {
                self->connected_.fetch_add(1, std::memory_order_relaxed);
            }
        });
        client_->SetOnConnectFailed([weak = this->weak_from_this()](
                                        const netfw::ErrorCode& ec, bool will_reconnect) {
            if (auto self = weak.lock())
            {
                self->RecordError(std::string("connect failed: ") + ec.message() +
                                  ", will_reconnect=" +
                                  (will_reconnect ? "true" : "false"));
            }
        });
        client_->SetOnDisconnected([weak = this->weak_from_this()](
                                       const netfw::ErrorCode& ec, bool will_reconnect) {
            if (auto self = weak.lock())
            {
                if (!self->stopping_.load(std::memory_order_acquire))
                {
                    self->RecordError(std::string("unexpected disconnect: ") + ec.message() +
                                      ", will_reconnect=" +
                                      (will_reconnect ? "true" : "false"));
                }
            }
        });
        client_->SetOnData([weak = this->weak_from_this()](
                               const std::uint8_t* data, std::size_t len) -> std::int32_t {
            auto self = weak.lock();
            if (!self || !self->OnIncoming(data, len))
            {
                return -1;
            }
            return static_cast<std::int32_t>(len);
        });
    }

    ClientT& Client() noexcept
    {
        return *client_;
    }

    std::size_t Index() const noexcept
    {
        return index_;
    }

    void MarkStopping() noexcept
    {
        stopping_.store(true, std::memory_order_release);
    }

    void RecordError(std::string message)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (error_.empty())
        {
            error_ = std::move(message);
        }
    }

    bool HasError() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return !error_.empty();
    }

    std::string GetError() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return error_;
    }

    std::size_t GetReceived() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return received_;
    }

    std::uint64_t GetBytesReceived() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return bytes_received_;
    }

    std::uint64_t GetHeartbeats() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return heartbeats_;
    }

    std::uint64_t GetQueueFullRetries() const noexcept
    {
        return queue_full_.load(std::memory_order_relaxed);
    }

    std::uint64_t IncrementQueueFullRetries() noexcept
    {
        return queue_full_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    bool OnIncoming(const std::uint8_t* data, std::size_t len)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!error_.empty())
        {
            return false;
        }
        if (data == nullptr || len == 0)
        {
            FailLocked("received zero-length data");
            return false;
        }
        if (packet_mode_)
        {
            std::string line(reinterpret_cast<const char*>(data), len);
            ProcessLineLocked(std::move(line));
        }
        else
        {
            buffer_.append(reinterpret_cast<const char*>(data), len);
            std::size_t start = 0;
            for (;;)
            {
                const std::size_t newline = buffer_.find('\n', start);
                if (newline == std::string::npos)
                {
                    break;
                }
                std::string line(buffer_.data() + start, newline - start + 1);
                ProcessLineLocked(std::move(line));
                start = newline + 1;
                if (!error_.empty())
                {
                    break;
                }
            }
            if (start > 0)
            {
                buffer_.erase(0, start);
            }
        }
        return error_.empty();
    }

    std::string Finalize()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!error_.empty())
        {
            return error_;
        }
        if (received_ != options_.messages)
        {
            return "received " + std::to_string(received_) + " of " +
                   std::to_string(options_.messages) + " frames";
        }
        if (!packet_mode_ && !buffer_.empty())
        {
            // 心跳是固定的 "PING\n"。消息已全部接收后缓冲中若还有字节，
            // 只可能是尚未到齐的心跳前缀；其它残留都视为协议错误。
            static const std::string heartbeat = "PING\n";
            if (buffer_.size() >= heartbeat.size() ||
                heartbeat.compare(0, buffer_.size(), buffer_) != 0)
            {
                return "unexpected trailing stream bytes: " +
                       std::to_string(buffer_.size());
            }
        }
        return {};
    }

private:
    void FailLocked(std::string message)
    {
        if (error_.empty())
        {
            error_ = std::move(message);
        }
    }

    void ProcessLineLocked(std::string line)
    {
        if (line.empty() || line.back() != '\n')
        {
            FailLocked("frame does not end with newline");
            return;
        }
        line.pop_back();
        if (line == "PING")
        {
            ++heartbeats_;
            return;
        }

        const std::size_t first_colon = line.find(':');
        if (first_colon == std::string::npos)
        {
            FailLocked("frame missing first colon");
            return;
        }
        const std::size_t second_colon = line.find(':', first_colon + 1);
        if (second_colon == std::string::npos)
        {
            FailLocked("frame missing second colon");
            return;
        }

        std::uint64_t frame_connection = 0;
        std::uint64_t frame_sequence = 0;
        if (!ParseUnsigned(line.substr(0, first_colon), frame_connection) ||
            !ParseUnsigned(line.substr(first_colon + 1, second_colon - first_colon - 1),
                           frame_sequence))
        {
            FailLocked("frame header is not numeric");
            return;
        }
        if (frame_connection != index_)
        {
            FailLocked("frame addressed to wrong connection: " +
                       std::to_string(frame_connection));
            return;
        }
        if (frame_sequence >= options_.messages)
        {
            FailLocked("sequence out of range: " + std::to_string(frame_sequence));
            return;
        }
        const std::size_t payload_begin = second_colon + 1;
        const std::string expected =
            MakePayload(index_, frame_sequence, options_.payload);
        if (line.size() != payload_begin + expected.size() ||
            line.compare(payload_begin, expected.size(), expected) != 0)
        {
            const std::string actual =
                payload_begin < line.size()
                    ? line.substr(payload_begin, (std::min)(std::size_t(16),
                                                            line.size() - payload_begin))
                    : std::string();
            const std::string actual_tail =
                line.size() > 16
                    ? line.substr(line.size() - 16)
                    : line;
            FailLocked("payload mismatch at sequence " +
                       std::to_string(frame_sequence) + " (line_len=" +
                       std::to_string(line.size() + 1) + ", payload_begin=" +
                       std::to_string(payload_begin) + ", expected_len=" +
                       std::to_string(expected.size()) + ", actual_prefix=" + actual +
                       ", actual_tail=" + actual_tail + ", expected_prefix=" +
                       expected.substr(0, 16) + ")");
            return;
        }
        if (seen_[frame_sequence] != 0)
        {
            FailLocked("duplicate sequence: " + std::to_string(frame_sequence));
            return;
        }
        seen_[frame_sequence] = 1;
        ++received_;
        bytes_received_ += line.size() + 1;
    }

    std::size_t index_;
    const Options& options_;
    bool packet_mode_;
    std::unique_ptr<ClientT> client_;
    mutable std::mutex mutex_;
    std::vector<std::uint8_t> seen_;
    std::string buffer_;
    std::size_t received_ = 0;
    std::uint64_t bytes_received_ = 0;
    std::uint64_t heartbeats_ = 0;
    std::atomic<std::uint64_t> queue_full_{0};
    std::string error_;
    std::atomic<bool> stopping_{false};
    std::atomic<std::uint64_t> connected_{0};
};

template <typename ServerT>
void ConfigureServer(ServerT& server, const Options& options,
                     const ScenarioSpec& spec,
                     const std::shared_ptr<ServerStats>& stats)
{
    const bool packet_mode = spec.packet;
    server.SetOnAccept([stats, packet_mode](const auto& session) {
        stats->accepts.fetch_add(1, std::memory_order_relaxed);
        if (packet_mode)
        {
            // 读缓冲收缩只在包模式下生效。
            session->SetDelimiter("\n");
            session->SetShrinkPolicy(1024, 4);
        }
    });
    server.SetOnConnect([stats, heartbeat_ms = options.heartbeat_ms](
                           const auto& session) {
        stats->connects.fetch_add(1, std::memory_order_relaxed);
        if (heartbeat_ms > 0)
        {
            session->SetHeartbeat(heartbeat_ms, "PING\n");
        }
    });
    server.SetOnClose([stats](const auto& session, const netfw::ErrorCode&) {
        {
            std::lock_guard<std::mutex> lock(stats->stream_mutex);
            stats->stream_pending.erase(session->Id());
        }
        stats->closes.fetch_add(1, std::memory_order_relaxed);
    });
    server.SetOnTlsHandshake([stats](const auto&, const netfw::ErrorCode& ec) {
        if (ec)
        {
            stats->tls_failed.fetch_add(1, std::memory_order_relaxed);
            stats->RecordError(std::string("server TLS handshake failed: ") + ec.message());
        }
        else
        {
            stats->tls_ok.fetch_add(1, std::memory_order_relaxed);
        }
    });
    server.SetOnData([stats, packet_mode](const auto& session, const std::uint8_t* data,
                                          std::size_t len) -> std::int32_t {
        stats->data_callbacks.fetch_add(1, std::memory_order_relaxed);
        if (!packet_mode)
        {
            // 流模式下 async_read_some 的每次回调只是任意字节块。应用层
            // 必须自己重组换行帧后再回显，否则与回显共享字节流的服务端
            // 心跳可以在一个帧的中间写入（这是正常的流语义，不是丢字节）。
            std::vector<std::string> complete_frames;
            {
                std::lock_guard<std::mutex> lock(stats->stream_mutex);
                std::string& pending = stats->stream_pending[session->Id()];
                pending.append(reinterpret_cast<const char*>(data), len);
                std::size_t start = 0;
                for (;;)
                {
                    const std::size_t newline = pending.find('\n', start);
                    if (newline == std::string::npos)
                    {
                        break;
                    }
                    complete_frames.emplace_back(pending.data() + start,
                                                 newline - start + 1);
                    start = newline + 1;
                }
                if (start > 0)
                {
                    pending.erase(0, start);
                }
                if (pending.empty())
                {
                    stats->stream_pending.erase(session->Id());
                }
            }
            for (const auto& frame : complete_frames)
            {
                const int result = session->Send(frame);
                if (result == static_cast<int>(netfw::SendResult::Ok))
                {
                    stats->bytes_echoed.fetch_add(frame.size(),
                                                  std::memory_order_relaxed);
                }
                else if (!session->IsClosing())
                {
                    stats->send_errors.fetch_add(1, std::memory_order_relaxed);
                    stats->RecordError(
                        std::string("server echo Send failed: ") +
                        netfw::ToString(static_cast<netfw::SendResult>(result)));
                }
            }
        }
        else
        {
            const int result = session->Send(data, len);
            if (result == static_cast<int>(netfw::SendResult::Ok))
            {
                stats->bytes_echoed.fetch_add(len, std::memory_order_relaxed);
            }
            else if (!session->IsClosing())
            {
                stats->send_errors.fetch_add(1, std::memory_order_relaxed);
                stats->RecordError(std::string("server echo Send failed: ") +
                                   netfw::ToString(static_cast<netfw::SendResult>(result)));
            }
        }
        return static_cast<std::int32_t>(len);
    });

#if NET_HAS_TLS
    if constexpr (std::is_same_v<ServerT, netfw::TcpsServer>)
    {
        server.LoadCerts(JoinPath(options.cert_dir, "server.crt"),
                         JoinPath(options.cert_dir, "server.key"));
        server.SetVerifyMode(netfw::TlsVerifyMode::None);
        server.SetAlpnProtocols({"netfw-stress/1"});
    }
#endif
}

template <typename ClientT>
void ConfigureClient(StressClient<ClientT>& run, const Options& options,
                     const ScenarioSpec& spec)
{
    ClientT& client = run.Client();
    client.SetSocketNoDelay(true);
    client.SetMaxSendBytes(options.max_queued);
    client.SetReadTimeout(options.read_timeout_ms);
    if (spec.packet)
    {
        client.SetDelimiter("\n");
        // 读缓冲收缩只在包模式下生效。
        client.SetShrinkPolicy(1024, 4);
    }

#if NET_HAS_TLS
    if constexpr (std::is_same_v<ClientT, netfw::TcpsClient>)
    {
        client.LoadCerts("", "", JoinPath(options.cert_dir, "ca.crt"));
        client.SetVerifyMode(netfw::TlsVerifyMode::Peer);
        client.SetServerName("localhost");
        client.SetAlpnProtocols({"netfw-stress/1"});
    }
#endif
}

template <typename ClientT, typename ServerT>
RoundOutcome RunOneRound(const Options& options, const ScenarioSpec& spec)
{
    RoundOutcome outcome;
    const auto timeout = std::chrono::milliseconds(options.timeout_ms);
    const std::size_t connections = options.connections;

    netfw::IoContextPool pool(options.threads);
    if (!pool.Start())
    {
        outcome.error = "IoContextPool::Start failed";
        return outcome;
    }
    struct PoolGuard
    {
        netfw::IoContextPool& pool;
        ~PoolGuard()
        {
            pool.Stop();
            pool.Join();
        }
    } pool_guard{pool};

    auto stats = std::make_shared<ServerStats>();
    auto server = std::make_unique<ServerT>(pool);
    ConfigureServer(*server, options, spec, stats);
    if (server->Start("127.0.0.1", 0, true) != netfw::LifecycleResult::Ok)
    {
        outcome.error = "server start failed: " + server->GetLastError();
        return outcome;
    }
    const std::uint16_t port = server->GetPort();

    std::vector<std::shared_ptr<StressClient<ClientT>>> clients;
    clients.reserve(connections);
    for (std::size_t i = 0; i < connections; ++i)
    {
        auto run =
            std::make_shared<StressClient<ClientT>>(i, options, spec.packet);
        run->AttachClient(std::make_unique<ClientT>(pool));
        ConfigureClient(*run, options, spec);
        clients.push_back(std::move(run));
    }

    bool started = true;
    for (std::size_t i = 0; i < connections; ++i)
    {
        const auto result = clients[i]->Client().Start("127.0.0.1", port, true);
        if (result != netfw::LifecycleResult::Ok)
        {
            outcome.error = "client " + std::to_string(i) +
                            " start failed: " +
                            clients[i]->Client().GetLastError();
            started = false;
            break;
        }
    }

    if (started)
    {
        const bool ready = WaitUntil(
            [&] {
                return server->GetSessionCount() == connections &&
                       stats->connects.load(std::memory_order_relaxed) == connections;
            },
            timeout);
        if (!ready)
        {
            outcome.error = "server did not reach " +
                            std::to_string(connections) +
                            " connected sessions before timeout";
            started = false;
        }
    }

    if (started)
    {
        for (const auto& run : clients)
        {
#if NET_HAS_TLS
            if constexpr (std::is_same_v<ClientT, netfw::TcpsClient>)
            {
                const std::string negotiated = run->Client().GetNegotiatedProtocol();
                if (negotiated != "netfw-stress/1")
                {
                    outcome.error = "ALPN negotiation failed on client " +
                                    std::to_string(run->Index()) + ": " +
                                    (negotiated.empty() ? "<none>" : negotiated);
                    started = false;
                    break;
                }
            }
#endif
        }
    }

    std::atomic<bool> abort{false};
    if (started)
    {
        // 每个连接多个 producer 并发调用同一个 Client::Send，缓冲已经
        // 位于同一连接 queue 上；QueueFull 时退让重试，不触发重连。
        std::vector<std::thread> producers;
        producers.reserve(connections * options.producers);
        for (const auto& run : clients)
        {
            for (std::size_t producer = 0; producer < options.producers; ++producer)
            {
                producers.emplace_back(
                    [run, producer, producers_count = options.producers,
                     messages = options.messages, payload = options.payload,
                     &abort] {
                        for (std::uint64_t sequence = producer;
                             sequence < messages; sequence += producers_count)
                        {
                            if (abort.load(std::memory_order_acquire) || run->HasError())
                            {
                                return;
                            }
                            const std::string frame =
                                MakeFrame(run->Index(), sequence, payload);
                            for (;;)
                            {
                                if (abort.load(std::memory_order_acquire) ||
                                    run->HasError())
                                {
                                    return;
                                }
                                const int result = run->Client().Send(frame);
                                if (result == static_cast<int>(netfw::SendResult::Ok))
                                {
                                    break;
                                }
                                if (result ==
                                    static_cast<int>(netfw::SendResult::QueueFull))
                                {
                                    const std::uint64_t retries =
                                        run->IncrementQueueFullRetries();
                                    if ((retries & 0x1fULL) == 0)
                                    {
                                        std::this_thread::sleep_for(50us);
                                    }
                                    else
                                    {
                                        std::this_thread::yield();
                                    }
                                    continue;
                                }
                                run->RecordError(
                                    std::string("client Send returned ") +
                                    netfw::ToString(
                                        static_cast<netfw::SendResult>(result)));
                                return;
                            }
                        }
                    });
            }
        }

        std::string wait_error;
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        for (;;)
        {
            const std::string server_error = stats->GetError();
            if (!server_error.empty())
            {
                wait_error = "server: " + server_error;
                break;
            }
            bool all_received = true;
            std::string client_error;
            for (const auto& run : clients)
            {
                const std::string error = run->GetError();
                if (!error.empty())
                {
                    client_error = "client " + std::to_string(run->Index()) +
                                   ": " + error;
                    break;
                }
                if (run->GetReceived() < options.messages)
                {
                    all_received = false;
                }
            }
            if (!client_error.empty())
            {
                wait_error = client_error;
                break;
            }
            if (all_received)
            {
                break;
            }
            if (std::chrono::steady_clock::now() >= deadline)
            {
                wait_error = "timeout waiting for echoed frames";
                for (const auto& run : clients)
                {
                    wait_error += " [c" + std::to_string(run->Index()) + "=" +
                                  std::to_string(run->GetReceived()) + "/" +
                                  std::to_string(options.messages) + "]";
                }
                break;
            }
            std::this_thread::sleep_for(2ms);
        }
        if (!wait_error.empty())
        {
            abort.store(true, std::memory_order_release);
        }
        for (auto& producer : producers)
        {
            if (producer.joinable())
            {
                producer.join();
            }
        }
        if (!wait_error.empty())
        {
            outcome.error = wait_error;
            started = false;
        }
    }
    else
    {
        abort.store(true, std::memory_order_release);
    }

    for (const auto& run : clients)
    {
        run->MarkStopping();
    }
    // 并发停止多个连接，验证关闭/取消路径在 TSan 下无数据竞争。
    std::vector<netfw::LifecycleResult> stop_results(
        connections, netfw::LifecycleResult::Failed);
    std::vector<std::thread> stoppers;
    stoppers.reserve(connections);
    for (std::size_t i = 0; i < connections; ++i)
    {
        stoppers.emplace_back([&, i] {
            stop_results[i] = clients[i]->Client().Stop(true);
        });
    }
    for (auto& stopper : stoppers)
    {
        stopper.join();
    }
    if (started)
    {
        for (std::size_t i = 0; i < connections; ++i)
        {
            if (stop_results[i] != netfw::LifecycleResult::Ok)
            {
                outcome.error = "client " + std::to_string(i) + " Stop failed";
                started = false;
                break;
            }
        }
    }

    if (started)
    {
        const bool drained = WaitUntil(
            [&] {
                return server->GetSessionCount() == 0 &&
                       stats->closes.load(std::memory_order_relaxed) == connections;
            },
            (std::min)(timeout, 10000ms));
        if (!drained)
        {
            outcome.error = "server sessions did not drain after clients stopped";
            started = false;
        }
    }

    if (server->Stop(true) != netfw::LifecycleResult::Ok && outcome.error.empty())
    {
        outcome.error = "server Stop failed";
        started = false;
    }

    if (outcome.error.empty())
    {
        const std::string server_error = stats->GetError();
        if (!server_error.empty())
        {
            outcome.error = "server error: " + server_error;
            started = false;
        }
    }

    if (started)
    {
        for (const auto& run : clients)
        {
            const std::string final_error = run->Finalize();
            if (!final_error.empty())
            {
                outcome.error = "client " + std::to_string(run->Index()) + ": " +
                                final_error;
                break;
            }
        }
    }

    if (started)
    {
        if (stats->accepts.load(std::memory_order_relaxed) != connections ||
            stats->connects.load(std::memory_order_relaxed) != connections ||
            stats->closes.load(std::memory_order_relaxed) != connections)
        {
            outcome.error = "server session counts differ from configured connections";
        }
        else if (stats->send_errors.load(std::memory_order_relaxed) != 0)
        {
            outcome.error = "server observed echo send errors";
        }
        else if (spec.tls &&
                 (stats->tls_ok.load(std::memory_order_relaxed) != connections ||
                  stats->tls_failed.load(std::memory_order_relaxed) != 0))
        {
            outcome.error = "TLS handshake counts differ from configured connections";
        }
        if (outcome.error.empty())
        {
            for (const auto& run : clients)
            {
                outcome.bytes_received += run->GetBytesReceived();
                outcome.queue_full += run->GetQueueFullRetries();
                outcome.heartbeats += run->GetHeartbeats();
            }
            if (options.heartbeat_ms > 0 && outcome.heartbeats == 0)
            {
                outcome.error = "heartbeat enabled but no heartbeat payload was received";
            }
            outcome.accepts = stats->accepts.load(std::memory_order_relaxed);
            outcome.connects = stats->connects.load(std::memory_order_relaxed);
            outcome.closes = stats->closes.load(std::memory_order_relaxed);
            outcome.ok = outcome.error.empty();
        }
    }

    return outcome;
}

ScenarioResult RunScenario(const Options& options, const ScenarioSpec& spec)
{
    ScenarioResult result;
    result.name = spec.Name();
    if (spec.tls)
    {
#if NET_HAS_TLS
        for (std::size_t round = 0; round < options.rounds; ++round)
        {
            const auto begin = std::chrono::steady_clock::now();
            const RoundOutcome outcome =
                RunOneRound<netfw::TcpsClient, netfw::TcpsServer>(options, spec);
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - begin)
                                     .count();
            result.elapsed_ms += static_cast<std::uint64_t>((std::max)(std::int64_t(0), elapsed));
            if (!outcome.ok)
            {
                result.ok = false;
                result.error = outcome.error + " (round " +
                               std::to_string(round + 1) + ")";
                break;
            }
            ++result.rounds_completed;
            result.frames += options.connections * options.messages;
            result.bytes_received += outcome.bytes_received;
            result.queue_full += outcome.queue_full;
            result.heartbeats += outcome.heartbeats;
        }
#else
        result.skipped = true;
        result.error = "TLS scenarios skipped: build has NET_HAS_TLS=0";
#endif
        return result;
    }

    for (std::size_t round = 0; round < options.rounds; ++round)
    {
        const auto begin = std::chrono::steady_clock::now();
        const RoundOutcome outcome =
            RunOneRound<netfw::TcpClient, netfw::TcpServer>(options, spec);
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - begin)
                                 .count();
        result.elapsed_ms += static_cast<std::uint64_t>((std::max)(std::int64_t(0), elapsed));
        if (!outcome.ok)
        {
            result.ok = false;
            result.error = outcome.error + " (round " +
                           std::to_string(round + 1) + ")";
            break;
        }
        ++result.rounds_completed;
        result.frames += options.connections * options.messages;
        result.bytes_received += outcome.bytes_received;
        result.queue_full += outcome.queue_full;
        result.heartbeats += outcome.heartbeats;
    }
    return result;
}

void PrintUsage()
{
    std::cout
        << "netfw stress demo\n"
        << "Usage: netfw_stress_demo [options]\n"
        << "\n"
        << "Scenarios: plain/stream, plain/packet, tls/stream, tls/packet\n"
        << "Every scenario uses at least 2 concurrent TCP/TLS connections.\n"
        << "\n"
        << "Options:\n"
        << "  --connections N   connections per scenario (default 4, minimum 2)\n"
        << "  --messages N      frames per connection per round (default 2000)\n"
        << "  --producers N     concurrent Send threads per connection (default 2)\n"
        << "  --threads N       IoContextPool worker threads (default 6)\n"
        << "  --payload N       payload bytes per frame (default 96)\n"
        << "  --rounds N        fresh pool/server/client rounds per scenario (default 2)\n"
        << "  --max-queued N    client send byte limit, 0=unlimited (default 8192)\n"
        << "  --heartbeat-ms N  server heartbeat interval, 0=off (default 50)\n"
        << "  --read-timeout-ms N  client read timeout (default 5000)\n"
        << "  --timeout-ms N    per-round data deadline (default 60000)\n"
        << "  --cert-dir PATH   directory with server.crt/server.key/ca.crt\n"
        << "  --help            show this help\n"
        << "\n"
        << "For leak/race detection build with NETFW_SANITIZE=address,undefined and\n"
        << "NETFW_SANITIZE=thread, then run this executable under each build.\n";
}

bool ParseOptions(int argc, char** argv, Options& options, std::string& error)
{
    for (int i = 1; i < argc; ++i)
    {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h")
        {
            options.help = true;
            return true;
        }
        if (i + 1 >= argc)
        {
            error = "missing value for " + arg;
            return false;
        }
        const std::string value = argv[++i];
        std::uint64_t number = 0;
        const bool numeric = ParseUnsigned(value, number);
        if (arg == "--connections" && numeric)
        {
            options.connections = static_cast<std::size_t>(number);
        }
        else if (arg == "--messages" && numeric)
        {
            options.messages = static_cast<std::size_t>(number);
        }
        else if (arg == "--producers" && numeric)
        {
            options.producers = static_cast<std::size_t>(number);
        }
        else if (arg == "--threads" && numeric)
        {
            options.threads = static_cast<std::size_t>(number);
        }
        else if (arg == "--payload" && numeric)
        {
            options.payload = static_cast<std::size_t>(number);
        }
        else if (arg == "--rounds" && numeric)
        {
            options.rounds = static_cast<std::size_t>(number);
        }
        else if (arg == "--max-queued" && numeric)
        {
            options.max_queued = static_cast<std::size_t>(number);
        }
        else if (arg == "--heartbeat-ms" && numeric)
        {
            options.heartbeat_ms = static_cast<std::uint32_t>(number);
        }
        else if (arg == "--read-timeout-ms" && numeric)
        {
            options.read_timeout_ms = static_cast<std::uint32_t>(number);
        }
        else if (arg == "--timeout-ms" && numeric)
        {
            options.timeout_ms = static_cast<std::uint32_t>(number);
        }
        else if (arg == "--cert-dir")
        {
            options.cert_dir = value;
        }
        else
        {
            error = "unknown or invalid option: " + arg + " " + value;
            return false;
        }
    }

    if (options.connections < 2)
    {
        error = "--connections must be at least 2";
        return false;
    }
    if (options.messages == 0 || options.producers == 0 || options.payload == 0 ||
        options.rounds == 0 || options.threads == 0 || options.timeout_ms == 0)
    {
        error = "messages, producers, payload, rounds, threads and timeout-ms must be > 0";
        return false;
    }
    if (options.threads > 256 || options.connections > 1024 ||
        options.producers > 256)
    {
        error = "threads, connections or producers exceed safety limits";
        return false;
    }
    return true;
}

const char* SanitizerBuildName()
{
#if defined(__SANITIZE_ADDRESS__)
    return "ASan+LSan+UBSan";
#elif defined(__SANITIZE_THREAD__)
    return "TSan";
#else
    return "none";
#endif
}

} // namespace

int main(int argc, char** argv)
{
    Options options;
    std::string parse_error;
    if (!ParseOptions(argc, argv, options, parse_error))
    {
        std::cerr << "stress demo: " << parse_error << "\n\n";
        PrintUsage();
        return 2;
    }
    if (options.help)
    {
        PrintUsage();
        return 0;
    }

    std::mutex log_mutex;
    netfw::SetLogLevel(netfw::LogLevel::Error);
    netfw::SetLogger([&log_mutex](netfw::LogLevel, const std::string& message,
                                  const char*, const char*, std::uint32_t) {
        std::lock_guard<std::mutex> lock(log_mutex);
        std::cerr << "[netfw] " << message << '\n';
    });

    const bool need_tls_certs =
#if NET_HAS_TLS
        true;
#else
        false;
#endif
    if (need_tls_certs)
    {
        for (const char* name : {"server.crt", "server.key", "ca.crt"})
        {
            const std::string path = JoinPath(options.cert_dir, name);
            if (!FileReadable(path))
            {
                std::cerr << "stress demo: cannot read TLS test file: " << path << '\n';
                return 2;
            }
        }
    }

    std::cout << "netfw stress demo | sanitizer build: " << SanitizerBuildName()
              << " | backend: "
#if NETFW_USE_ASIO_STANDALONE
              << "standalone Asio"
#else
              << "Boost.Asio"
#endif
              << " | TLS: "
#if NET_HAS_TLS
              << "on"
#else
              << "off"
#endif
              << '\n'
              << "connections=" << options.connections
              << " messages/connection/round=" << options.messages
              << " producers/connection=" << options.producers
              << " payload=" << options.payload
              << " rounds=" << options.rounds
              << " pool_threads=" << options.threads
              << " max_queued_bytes=" << options.max_queued
              << " heartbeat_ms=" << options.heartbeat_ms << '\n';

    const std::array<ScenarioSpec, 4> scenarios = {{
        {false, false},
        {false, true},
        {true, false},
        {true, true},
    }};

    int exit_code = 0;
    std::size_t executed = 0;
    std::size_t skipped = 0;
    std::size_t failed = 0;
    std::vector<ScenarioResult> results;
    for (const auto& spec : scenarios)
    {
        std::cout << "[RUN ] " << spec.Name() << " (" << options.connections
                  << " concurrent connections, " << options.producers
                  << " producers each)\n"
                  << std::flush;
        ScenarioResult result = RunScenario(options, spec);
        results.push_back(result);
        if (result.skipped)
        {
            ++skipped;
            std::cout << "[SKIP] " << result.name << ": " << result.error << '\n';
            continue;
        }
        if (!result.ok)
        {
            ++failed;
            exit_code = 1;
            std::cout << "[FAIL] " << result.name << ": " << result.error << '\n';
            continue;
        }
        ++executed;
        std::cout << "[PASS] " << result.name
                  << " connections=" << options.connections
                  << " rounds=" << result.rounds_completed
                  << " frames=" << result.frames
                  << " bytes_received=" << result.bytes_received
                  << " queue_full_retries=" << result.queue_full
                  << " heartbeats=" << result.heartbeats
                  << " elapsed_ms=" << result.elapsed_ms << '\n';
    }

    std::cout << "---------- summary ----------\n";
    for (const auto& result : results)
    {
        std::cout << std::left << std::setw(14) << result.name << " "
                  << (result.skipped ? "SKIPPED" : (result.ok ? "PASS" : "FAIL"));
        if (!result.error.empty())
        {
            std::cout << "  " << result.error;
        }
        std::cout << '\n';
    }
    std::cout << "executed=" << executed << " skipped=" << skipped
              << " failed=" << failed << '\n';
    if (failed == 0)
    {
        std::cout << "ALL EXECUTED SCENARIOS PASSED";
        if (skipped > 0)
        {
            std::cout << " (" << skipped << " TLS scenario(s) skipped)";
        }
        std::cout << '\n';
    }
    return exit_code;
}
