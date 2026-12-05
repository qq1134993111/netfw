#include "netfw/netfw.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#if defined(__linux__)
#  include <unistd.h>
#endif

#ifndef NETFW_SOAK_CERT_DIR
#  define NETFW_SOAK_CERT_DIR "tests/certs"
#endif

namespace
{

using namespace std::chrono_literals;

// Long-running soak test: every scenario keeps at least three connections alive
// for the full duration while several producer threads share every connection.
// Unlike stress_demo (which is frame-count based), sequence validation here is
// O(1) per lane, so the program itself does not grow a frame tracking vector
// for the whole run.

struct Options
{
    std::size_t connections = 4;
    std::size_t producers = 2;
    std::size_t threads = 4;
    std::uint32_t duration_seconds = 180;
    std::uint32_t heartbeat_ms = 250;
    std::uint32_t read_timeout_ms = 10000;
    std::size_t max_queued = 64 * 1024;
    std::size_t read_chunk = 347;
    // End-to-end application window per connection. It bounds echo bytes the
    // server can have queued while ASan/TSan slow the I/O workers down, so
    // the test itself cannot accumulate an unbounded server-side echo queue.
    std::size_t inflight_window = 128;
    std::string cert_dir = NETFW_SOAK_CERT_DIR;
    std::string scenario = "all";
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

struct ScenarioResult
{
    std::string name;
    bool skipped = false;
    bool ok = false;
    std::string error;
    std::uint64_t elapsed_ms = 0;
    std::uint64_t active_ms = 0;
    std::uint64_t sent = 0;
    std::uint64_t received = 0;
    std::uint64_t bytes_received = 0;
    std::uint64_t bytes_echoed = 0;
    std::uint64_t queue_full = 0;
    std::uint64_t heartbeats_s2c = 0;
    std::uint64_t heartbeats_c2s = 0;
    std::uint64_t max_outstanding = 0;
    std::uint64_t read_shrinks = 0;
    std::uint64_t broadcasts = 0;
    std::uint64_t accepts = 0;
    std::uint64_t connects = 0;
    std::uint64_t closes = 0;
    std::uint64_t tls_ok = 0;
    std::uint64_t tls_failed = 0;
    std::uint64_t rss_start_kb = 0;
    std::uint64_t rss_end_kb = 0;
    std::uint64_t rss_peak_kb = 0;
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

std::uint64_t ReadRssKb()
{
#if defined(__linux__)
    std::ifstream file("/proc/self/statm");
    std::uint64_t total_pages = 0;
    std::uint64_t resident_pages = 0;
    if (!(file >> total_pages >> resident_pages) || resident_pages == 0)
    {
        return 0;
    }
    const long page_size = ::sysconf(_SC_PAGESIZE);
    if (page_size <= 0)
    {
        return 0;
    }
    return resident_pages * static_cast<std::uint64_t>(page_size) / 1024;
#else
    return 0;
#endif
}

// Eight payload lengths cycle per lane. The long frames make the packet-mode
// streambuf grow; the following short frames give the shrink policy a chance
// to rebuild it. Frame sizes stay below Options::max_queued.
constexpr std::array<std::size_t, 8> kPayloadSizes = {
    4096, 31, 97, 513, 8193, 33, 71, 16384};

std::size_t PayloadSize(std::uint64_t connection, std::uint64_t lane,
                        std::uint64_t sequence)
{
    const std::size_t index = static_cast<std::size_t>(
        (sequence + connection + lane * 3) % kPayloadSizes.size());
    return kPayloadSizes[index];
}

std::uint64_t PayloadSeed(std::uint64_t connection, std::uint64_t lane,
                          std::uint64_t sequence)
{
    std::uint64_t state =
        ((connection + 1) * 0x9E3779B97F4A7C15ULL) ^
        ((lane + 1) * 0xBF58476D1CE4E5B9ULL) ^
        ((sequence + 0x517CC1B727220A95ULL) * 0x94D049BB133111EBULL);
    if (state == 0)
    {
        state = 0x2545F4914F6CDD1DULL;
    }
    return state;
}

char NextPayloadByte(std::uint64_t& state)
{
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    const std::uint64_t mixed = state * 0x2545F4914F6CDD1DULL;
    return static_cast<char>('a' + ((mixed >> 59) % 26));
}

std::string MakeFrame(std::uint64_t connection, std::uint64_t lane,
                      std::uint64_t sequence)
{
    const std::size_t payload_size = PayloadSize(connection, lane, sequence);
    std::string frame;
    frame.reserve(payload_size + 64);
    frame += std::to_string(connection);
    frame.push_back(':');
    frame += std::to_string(lane);
    frame.push_back(':');
    frame += std::to_string(sequence);
    frame.push_back(':');
    frame += std::to_string(payload_size);
    frame.push_back(':');
    std::uint64_t state = PayloadSeed(connection, lane, sequence);
    for (std::size_t i = 0; i < payload_size; ++i)
    {
        frame.push_back(NextPayloadByte(state));
    }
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
    std::atomic<std::uint64_t> client_heartbeats{0};
    std::atomic<std::uint64_t> bytes_echoed{0};
    std::atomic<std::uint64_t> send_errors{0};
    std::atomic<std::uint64_t> read_shrinks{0};
    mutable std::mutex state_mutex;
    std::unordered_map<std::uint64_t, std::string> stream_pending;
    std::string error;

    void RecordError(std::string message)
    {
        std::lock_guard<std::mutex> lock(state_mutex);
        if (error.empty())
        {
            error = std::move(message);
        }
    }

    std::string GetError() const
    {
        std::lock_guard<std::mutex> lock(state_mutex);
        return error;
    }
};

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

template <typename T>
void PrintLine(const T& value)
{
    std::cout << value << '\n';
}

// Per-client state. Callbacks hold weak_ptr only; ClientCore -> callback ->
// shared_ptr<SoakClient> would otherwise make a cycle that LSan can never free.
template <typename ClientT>
class SoakClient : public std::enable_shared_from_this<SoakClient<ClientT>>
{
public:
    SoakClient(std::size_t index, std::size_t producers, bool packet_mode)
        : index_(index),
          producers_(producers),
          packet_mode_(packet_mode),
          expected_next_(producers, 0)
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
                self->RecordError("connect failed: " + ec.message() +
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
                    self->RecordError("unexpected disconnect: " + ec.message() +
                                      ", will_reconnect=" +
                                      (will_reconnect ? "true" : "false"));
                }
            }
        });
        client_->SetOnData([weak = this->weak_from_this()](
                               const std::uint8_t* data, std::size_t len) -> std::int32_t {
            auto self = weak.lock();
            if (!self)
            {
                return -1;
            }
            return self->OnIncoming(data, len);
        });
    }

    ClientT& Client() noexcept { return *client_; }
    std::size_t Index() const noexcept { return index_; }
    std::uint64_t ConnectedCount() const noexcept
    {
        return connected_.load(std::memory_order_relaxed);
    }
    std::uint64_t Sent() const noexcept
    {
        return sent_.load(std::memory_order_relaxed);
    }
    std::uint64_t QueueFullRetries() const noexcept
    {
        return queue_full_.load(std::memory_order_relaxed);
    }
    std::uint64_t PeakOutstandingFrames() const noexcept
    {
        return outstanding_peak_.load(std::memory_order_relaxed);
    }
    // Reserve one end-to-end in-flight frame slot. The slot is released when
    // the matching echoed frame has been validated. This windows the test
    // application independently of the framework's byte queue limit.
    bool TryReserveWindow(std::size_t window) noexcept
    {
        std::uint64_t current = outstanding_.load(std::memory_order_relaxed);
        for (;;)
        {
            if (current >= window)
            {
                return false;
            }
            if (outstanding_.compare_exchange_weak(
                    current, current + 1, std::memory_order_acq_rel,
                    std::memory_order_relaxed))
            {
                std::uint64_t peak = outstanding_peak_.load(std::memory_order_relaxed);
                while (peak < current + 1 &&
                       !outstanding_peak_.compare_exchange_weak(
                           peak, current + 1, std::memory_order_relaxed))
                {
                }
                return true;
            }
        }
    }
    void ReleaseWindow() noexcept
    {
        outstanding_.fetch_sub(1, std::memory_order_acq_rel);
    }
    std::uint64_t IncrementQueueFullRetries() noexcept
    {
        return queue_full_.fetch_add(1, std::memory_order_relaxed) + 1;
    }
    void MarkStopping() noexcept
    {
        stopping_.store(true, std::memory_order_release);
    }
    void RecordSendSuccess() noexcept
    {
        sent_.fetch_add(1, std::memory_order_relaxed);
    }
    void RecordError(std::string message)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (error_.empty())
        {
            error_ = std::move(message);
        }
    }
    std::string GetError() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return error_;
    }
    std::uint64_t GetReceived() const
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

private:
    bool FailLocked(std::string message)
    {
        if (error_.empty())
        {
            error_ = std::move(message);
        }
        return false;
    }

    bool ParseFrameLocked(const std::string& line)
    {
        if (line.size() < 8 || line.back() != '\n')
        {
            return FailLocked("frame does not end with newline");
        }
        const std::size_t c1 = line.find(':');
        const std::size_t c2 = c1 == std::string::npos ? c1 : line.find(':', c1 + 1);
        const std::size_t c3 = c2 == std::string::npos ? c2 : line.find(':', c2 + 1);
        const std::size_t c4 = c3 == std::string::npos ? c3 : line.find(':', c3 + 1);
        if (c1 == std::string::npos || c2 == std::string::npos ||
            c3 == std::string::npos || c4 == std::string::npos)
        {
            return FailLocked("frame is missing a header field");
        }
        std::uint64_t frame_connection = 0;
        std::uint64_t frame_lane = 0;
        std::uint64_t frame_sequence = 0;
        std::uint64_t frame_size = 0;
        if (!ParseUnsigned(line.substr(0, c1), frame_connection) ||
            !ParseUnsigned(line.substr(c1 + 1, c2 - c1 - 1), frame_lane) ||
            !ParseUnsigned(line.substr(c2 + 1, c3 - c2 - 1), frame_sequence) ||
            !ParseUnsigned(line.substr(c3 + 1, c4 - c3 - 1), frame_size))
        {
            return FailLocked("frame header is not numeric");
        }
        if (frame_connection != index_)
        {
            return FailLocked("frame addressed to wrong connection: " +
                              std::to_string(frame_connection));
        }
        if (frame_lane >= producers_)
        {
            return FailLocked("frame lane out of range: " +
                              std::to_string(frame_lane));
        }
        const std::uint64_t expected_sequence = expected_next_[frame_lane];
        if (frame_sequence != expected_sequence)
        {
            return FailLocked("lane " + std::to_string(frame_lane) +
                              " sequence mismatch: got " +
                              std::to_string(frame_sequence) + ", expected " +
                              std::to_string(expected_sequence));
        }
        const std::size_t expected_size =
            PayloadSize(index_, frame_lane, frame_sequence);
        const std::size_t payload_begin = c4 + 1;
        if (frame_size != expected_size ||
            line.size() != payload_begin + expected_size + 1)
        {
            return FailLocked("frame length mismatch at sequence " +
                              std::to_string(frame_sequence) + ": got " +
                              std::to_string(line.size()) + " bytes, expected " +
                              std::to_string(payload_begin + expected_size + 1));
        }
        std::uint64_t state = PayloadSeed(index_, frame_lane, frame_sequence);
        for (std::size_t i = 0; i < expected_size; ++i)
        {
            const char expected = NextPayloadByte(state);
            if (line[payload_begin + i] != expected)
            {
                return FailLocked("payload mismatch at sequence " +
                                  std::to_string(frame_sequence) + " byte " +
                                  std::to_string(i));
            }
        }
        ++expected_next_[frame_lane];
        ++received_;
        bytes_received_ += line.size();
        const std::uint64_t before =
            outstanding_.fetch_sub(1, std::memory_order_acq_rel);
        if (before == 0)
        {
            return FailLocked("frame completed with zero outstanding window slots");
        }
        return true;
    }

    bool ProcessLineLocked(std::string line)
    {
        if (line == "PING\n")
        {
            ++heartbeats_;
            return true;
        }
        return ParseFrameLocked(line);
    }

    std::int32_t OnIncoming(const std::uint8_t* data, std::size_t len)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!error_.empty())
        {
            return -1;
        }
        if (data == nullptr || len == 0)
        {
            FailLocked("received zero-length data");
            return -1;
        }
        if (packet_mode_)
        {
            std::string line(reinterpret_cast<const char*>(data), len);
            if (line.find('\n') != line.size() - 1)
            {
                FailLocked("packet callback did not deliver exactly one line");
                return -1;
            }
            if (!ProcessLineLocked(std::move(line)))
            {
                return -1;
            }
        }
        else
        {
            stream_pending_.append(reinterpret_cast<const char*>(data), len);
            std::size_t start = 0;
            for (;;)
            {
                const std::size_t newline = stream_pending_.find('\n', start);
                if (newline == std::string::npos)
                {
                    break;
                }
                std::string line(stream_pending_.data() + start,
                                 newline - start + 1);
                start = newline + 1;
                if (!ProcessLineLocked(std::move(line)))
                {
                    return -1;
                }
            }
            if (start > 0)
            {
                stream_pending_.erase(0, start);
            }
            // The largest generated frame is slightly over 16 KiB. Keep a
            // generous ceiling so a hung/corrupt stream fails instead of
            // silently growing the test's own buffer.
            if (stream_pending_.size() > 256 * 1024)
            {
                FailLocked("stream partial frame grew beyond safety bound");
                return -1;
            }
        }
        return static_cast<std::int32_t>(len);
    }

    std::size_t index_;
    std::size_t producers_;
    bool packet_mode_;
    std::unique_ptr<ClientT> client_;
    mutable std::mutex mutex_;
    std::vector<std::uint64_t> expected_next_;
    std::string stream_pending_;
    std::uint64_t received_ = 0;
    std::uint64_t bytes_received_ = 0;
    std::uint64_t heartbeats_ = 0;
    std::string error_;
    std::atomic<std::uint64_t> sent_{0};
    std::atomic<std::uint64_t> queue_full_{0};
    std::atomic<std::uint64_t> outstanding_{0};
    std::atomic<std::uint64_t> outstanding_peak_{0};
    std::atomic<std::uint64_t> connected_{0};
    std::atomic<bool> stopping_{false};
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
            session->SetDelimiter("\n");
            session->SetShrinkPolicy(1024, 2);
        }
    });
    server.SetOnConnect([stats, heartbeat_ms = options.heartbeat_ms,
                         read_timeout_ms = options.read_timeout_ms,
                         read_chunk = options.read_chunk,
                         packet_mode](const auto& session) {
        stats->connects.fetch_add(1, std::memory_order_relaxed);
        if (heartbeat_ms > 0)
        {
            session->SetHeartbeat(heartbeat_ms, "PING\n");
        }
        if (read_timeout_ms > 0)
        {
            session->SetReadTimeout(read_timeout_ms);
        }
        if (!packet_mode)
        {
            session->SetReadChunk(read_chunk);
        }
    });
    server.SetOnClose([stats](const auto& session, const netfw::ErrorCode&) {
        {
            std::lock_guard<std::mutex> lock(stats->state_mutex);
            stats->stream_pending.erase(session->Id());
        }
        stats->read_shrinks.fetch_add(session->GetReadShrinkCount(),
                                      std::memory_order_relaxed);
        stats->closes.fetch_add(1, std::memory_order_relaxed);
    });
    server.SetOnTlsHandshake([stats](const auto&, const netfw::ErrorCode& ec) {
        if (ec)
        {
            stats->tls_failed.fetch_add(1, std::memory_order_relaxed);
            stats->RecordError("server TLS handshake failed: " + ec.message());
        }
        else
        {
            stats->tls_ok.fetch_add(1, std::memory_order_relaxed);
        }
    });
    server.SetOnData([stats, packet_mode](const auto& session,
                                          const std::uint8_t* data,
                                          std::size_t len) -> std::int32_t {
        stats->data_callbacks.fetch_add(1, std::memory_order_relaxed);
        if (data == nullptr || len == 0)
        {
            stats->RecordError("server received zero-length data");
            return -1;
        }

        std::vector<std::string> lines;
        {
            std::lock_guard<std::mutex> lock(stats->state_mutex);
            if (!stats->error.empty())
            {
                return -1;
            }
            if (packet_mode)
            {
                lines.emplace_back(reinterpret_cast<const char*>(data), len);
            }
            else
            {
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
                    lines.emplace_back(pending.data() + start,
                                       newline - start + 1);
                    start = newline + 1;
                }
                if (start > 0)
                {
                    pending.erase(0, start);
                }
                if (pending.size() > 256 * 1024)
                {
                    if (stats->error.empty())
                    {
                        stats->error = "server stream partial frame exceeded safety bound";
                    }
                    return -1;
                }
            }
        }

        for (const std::string& line : lines)
        {
            if (packet_mode &&
                (line.empty() || line.back() != '\n' ||
                 line.find('\n') != line.size() - 1))
            {
                stats->RecordError("server packet callback got malformed line");
                return -1;
            }
            if (line == "CPING\n")
            {
                stats->client_heartbeats.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            if (line.empty() || line.back() != '\n')
            {
                stats->RecordError("server received partial line");
                return -1;
            }
            const int rc = session->Send(line);
            if (rc == static_cast<int>(netfw::SendResult::Ok))
            {
                stats->bytes_echoed.fetch_add(line.size(), std::memory_order_relaxed);
            }
            else
            {
                stats->send_errors.fetch_add(1, std::memory_order_relaxed);
                stats->RecordError(std::string("server echo Send returned ") +
                                   netfw::ToString(static_cast<netfw::SendResult>(rc)) +
                                   (session->IsClosing() ? " (closing)" : ""));
                return -1;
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
        server.SetAlpnProtocols({"netfw-soak/1"});
    }
#endif
}

template <typename ClientT>
void ConfigureClient(SoakClient<ClientT>& run, const Options& options,
                     const ScenarioSpec& spec)
{
    ClientT& client = run.Client();
    client.SetSocketNoDelay(true);
    client.SetMaxSendBytes(options.max_queued);
    client.SetReadTimeout(options.read_timeout_ms);
    if (options.heartbeat_ms > 0)
    {
        client.SetHeartbeat(options.heartbeat_ms, "CPING\n");
    }
    if (spec.packet)
    {
        client.SetDelimiter("\n");
        client.SetShrinkPolicy(1024, 2);
    }
    else
    {
        client.SetReadChunk(options.read_chunk);
    }

#if NET_HAS_TLS
    if constexpr (std::is_same_v<ClientT, netfw::TcpsClient>)
    {
        client.LoadCerts("", "", JoinPath(options.cert_dir, "ca.crt"));
        client.SetVerifyMode(netfw::TlsVerifyMode::Peer);
        client.SetServerName("localhost");
        client.SetAlpnProtocols({"netfw-soak/1"});
    }
#endif
}

template <typename ClientT>
std::uint64_t SumSent(const std::vector<std::shared_ptr<SoakClient<ClientT>>>& clients)
{
    std::uint64_t total = 0;
    for (const auto& client : clients)
    {
        total += client->Sent();
    }
    return total;
}

template <typename ClientT>
std::uint64_t SumReceived(const std::vector<std::shared_ptr<SoakClient<ClientT>>>& clients)
{
    std::uint64_t total = 0;
    for (const auto& client : clients)
    {
        total += client->GetReceived();
    }
    return total;
}

template <typename ClientT>
std::string CollectError(const std::shared_ptr<ServerStats>& stats,
                         const std::vector<std::shared_ptr<SoakClient<ClientT>>>& clients)
{
    const std::string server_error = stats->GetError();
    if (!server_error.empty())
    {
        return "server: " + server_error;
    }
    for (std::size_t i = 0; i < clients.size(); ++i)
    {
        const std::string client_error = clients[i]->GetError();
        if (!client_error.empty())
        {
            return "client " + std::to_string(i) + ": " + client_error;
        }
    }
    return {};
}

template <typename ClientT, typename ServerT>
ScenarioResult RunScenario(const Options& options, const ScenarioSpec& spec)
{
    ScenarioResult result;
    result.name = spec.Name();
    const auto overall_start = std::chrono::steady_clock::now();

    netfw::IoContextPool pool(options.threads);
    if (!pool.Start())
    {
        result.error = "IoContextPool::Start failed";
        return result;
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
        result.error = "server start failed: " + server->GetLastError();
        return result;
    }
    const std::uint16_t port = server->GetPort();

    std::vector<std::shared_ptr<SoakClient<ClientT>>> clients;
    clients.reserve(options.connections);
    for (std::size_t i = 0; i < options.connections; ++i)
    {
        auto run = std::make_shared<SoakClient<ClientT>>(i, options.producers,
                                                          spec.packet);
        run->AttachClient(std::make_unique<ClientT>(pool));
        ConfigureClient(*run, options, spec);
        clients.push_back(std::move(run));
    }

    bool setup_ok = true;
    for (std::size_t i = 0; i < options.connections; ++i)
    {
        if (clients[i]->Client().Start("127.0.0.1", port, true) !=
            netfw::LifecycleResult::Ok)
        {
            result.error = "client " + std::to_string(i) + " start failed: " +
                           clients[i]->Client().GetLastError();
            setup_ok = false;
            break;
        }
    }

    if (setup_ok)
    {
        const bool ready = WaitUntil(
            [&] {
                if (!CollectError(stats, clients).empty())
                {
                    return true;
                }
                if (server->GetSessionCount() != options.connections ||
                    stats->connects.load(std::memory_order_relaxed) !=
                        options.connections)
                {
                    return false;
                }
                for (const auto& client : clients)
                {
                    if (client->ConnectedCount() == 0 ||
                        !client->Client().IsConnected())
                    {
                        return false;
                    }
                }
                return true;
            },
            30s);
        const std::string error = CollectError(stats, clients);
        if (!error.empty())
        {
            result.error = error;
            setup_ok = false;
        }
        else if (!ready)
        {
            result.error = "connections did not become ready";
            setup_ok = false;
        }
    }

    if (setup_ok)
    {
        for (const auto& client : clients)
        {
#if NET_HAS_TLS
            if constexpr (std::is_same_v<ClientT, netfw::TcpsClient>)
            {
                if (client->Client().GetNegotiatedProtocol() != "netfw-soak/1")
                {
                    result.error = "ALPN negotiation failed on client " +
                                   std::to_string(client->Index());
                    setup_ok = false;
                    break;
                }
            }
#endif
        }
    }

    std::atomic<bool> abort{false};
    std::vector<std::thread> producers;
    bool timed_run_started = false;

    if (setup_ok)
    {
        result.rss_start_kb = ReadRssKb();
        result.rss_peak_kb = result.rss_start_kb;
        const auto active_start = std::chrono::steady_clock::now();
        const auto deadline = active_start + std::chrono::seconds(options.duration_seconds);
        auto next_report = active_start + 10s;
        auto next_broadcast = active_start + 500ms;

        producers.reserve(options.connections * options.producers);
        for (std::size_t i = 0; i < options.connections; ++i)
        {
            for (std::size_t lane = 0; lane < options.producers; ++lane)
            {
                auto run = clients[i];
                producers.emplace_back([run, lane, deadline, &abort,
                                         window = options.inflight_window] {
                    std::uint64_t sequence = 0;
                    for (;;)
                    {
                        if (abort.load(std::memory_order_acquire) ||
                            std::chrono::steady_clock::now() >= deadline)
                        {
                            return;
                        }
                        std::string frame = MakeFrame(run->Index(), lane, sequence);
                        for (;;)
                        {
                            if (abort.load(std::memory_order_acquire) ||
                                std::chrono::steady_clock::now() >= deadline)
                            {
                                return;
                            }
                            if (!run->TryReserveWindow(window))
                            {
                                std::this_thread::sleep_for(100us);
                                continue;
                            }
                            const int rc = run->Client().Send(frame);
                            if (rc == static_cast<int>(netfw::SendResult::Ok))
                            {
                                run->RecordSendSuccess();
                                ++sequence;
                                break;
                            }
                            run->ReleaseWindow();
                            if (rc == static_cast<int>(netfw::SendResult::QueueFull))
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
                                netfw::ToString(static_cast<netfw::SendResult>(rc)));
                            return;
                        }
                    }
                });
            }
        }
        timed_run_started = true;

        for (;;)
        {
            const auto now = std::chrono::steady_clock::now();
            std::string error = CollectError(stats, clients);
            if (!error.empty())
            {
                result.error = error;
                break;
            }
            if (now >= deadline)
            {
                break;
            }

            // Exercise the server's control plane while data threads hammer
            // Send/read paths: session snapshot and broadcast both lock the
            // session manager, then call sessions outside that lock.
            const auto sessions = server->GetAllSessions();
            if (sessions.size() != options.connections)
            {
                result.error = "session snapshot shrank while traffic was active";
                break;
            }
            if (now >= next_broadcast)
            {
                result.broadcasts += server->Broadcast("PING\n");
                next_broadcast += 500ms;
            }
            if (now >= next_report)
            {
                const std::uint64_t elapsed_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        now - active_start)
                        .count();
                const std::uint64_t rss = ReadRssKb();
                result.rss_peak_kb = (std::max)(result.rss_peak_kb, rss);
                std::uint64_t hb_s2c = 0;
                std::uint64_t qfull = 0;
                std::uint64_t max_outstanding = 0;
                for (const auto& client : clients)
                {
                    hb_s2c += client->GetHeartbeats();
                    qfull += client->QueueFullRetries();
                    max_outstanding = (std::max)(
                        max_outstanding, client->PeakOutstandingFrames());
                }
                std::cout << "[SOAK] " << spec.Name() << " t=" << (elapsed_ms / 1000)
                          << "s sent=" << SumSent(clients)
                          << " recv=" << SumReceived(clients)
                          << " qfull=" << qfull
                          << " max_inflight=" << max_outstanding
                          << " hb_s2c=" << hb_s2c
                          << " hb_c2s="
                          << stats->client_heartbeats.load(std::memory_order_relaxed)
                          << " rss_kb=" << rss << '\n'
                          << std::flush;
                next_report += 10s;
            }

            const auto sleep_until = (std::min)(
                deadline, now + 100ms);
            std::this_thread::sleep_for(sleep_until - now);
        }

        result.active_ms = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - active_start)
                .count());
        abort.store(true, std::memory_order_release);
        for (auto& producer : producers)
        {
            if (producer.joinable())
            {
                producer.join();
            }
        }

        if (result.error.empty())
        {
            const auto drain_deadline = std::chrono::steady_clock::now() + 30s;
            for (;;)
            {
                const std::string error = CollectError(stats, clients);
                if (!error.empty())
                {
                    result.error = error;
                    break;
                }
                const std::uint64_t sent = SumSent(clients);
                const std::uint64_t received = SumReceived(clients);
                if (sent == received)
                {
                    break;
                }
                if (std::chrono::steady_clock::now() >= drain_deadline)
                {
                    result.error = "timeout draining echoes: sent=" +
                                   std::to_string(sent) + " received=" +
                                   std::to_string(received);
                    break;
                }
                std::this_thread::sleep_for(2ms);
            }
        }
    }
    else
    {
        abort.store(true, std::memory_order_release);
    }

    // Stop all clients concurrently, as in stress_demo, to exercise handler
    // cancellation and teardown on multiple strands at once.
    for (const auto& client : clients)
    {
        client->MarkStopping();
    }
    std::vector<netfw::LifecycleResult> stop_results(
        options.connections, netfw::LifecycleResult::Failed);
    std::vector<std::thread> stoppers;
    stoppers.reserve(options.connections);
    for (std::size_t i = 0; i < options.connections; ++i)
    {
        stoppers.emplace_back([&, i] { stop_results[i] = clients[i]->Client().Stop(true); });
    }
    for (auto& stopper : stoppers)
    {
        stopper.join();
    }

    if (setup_ok)
    {
        for (std::size_t i = 0; i < options.connections; ++i)
        {
            if (stop_results[i] != netfw::LifecycleResult::Ok && result.error.empty())
            {
                result.error = "client " + std::to_string(i) + " Stop failed";
                break;
            }
        }
    }

    if (setup_ok && result.error.empty())
    {
        const bool drained = WaitUntil(
            [&] {
                return server->GetSessionCount() == 0 &&
                       stats->closes.load(std::memory_order_relaxed) ==
                           options.connections;
            },
            15s);
        if (!drained)
        {
            result.error = "server sessions did not drain after client Stop";
        }
    }

    if (server->Stop(true) != netfw::LifecycleResult::Ok && result.error.empty())
    {
        result.error = "server Stop failed";
    }

    if (result.error.empty())
    {
        const std::string error = CollectError(stats, clients);
        if (!error.empty())
        {
            result.error = error;
        }
    }

    result.accepts = stats->accepts.load(std::memory_order_relaxed);
    result.connects = stats->connects.load(std::memory_order_relaxed);
    result.closes = stats->closes.load(std::memory_order_relaxed);
    result.tls_ok = stats->tls_ok.load(std::memory_order_relaxed);
    result.tls_failed = stats->tls_failed.load(std::memory_order_relaxed);
    result.bytes_echoed = stats->bytes_echoed.load(std::memory_order_relaxed);
    result.heartbeats_c2s =
        stats->client_heartbeats.load(std::memory_order_relaxed);
    result.read_shrinks = stats->read_shrinks.load(std::memory_order_relaxed);
    result.rss_end_kb = ReadRssKb();
    result.rss_peak_kb = (std::max)(result.rss_peak_kb, result.rss_end_kb);

    for (const auto& client : clients)
    {
        result.sent += client->Sent();
        result.received += client->GetReceived();
        result.bytes_received += client->GetBytesReceived();
        result.queue_full += client->QueueFullRetries();
        result.max_outstanding = (std::max)(
            result.max_outstanding, client->PeakOutstandingFrames());
        result.heartbeats_s2c += client->GetHeartbeats();
    }

    if (result.error.empty())
    {
        if (!setup_ok || !timed_run_started)
        {
            result.error = "scenario setup did not complete";
        }
        else if (result.active_ms < static_cast<std::uint64_t>(options.duration_seconds) * 1000ULL)
        {
            result.error = "active test duration was shorter than requested";
        }
        else if (result.sent == 0 || result.received != result.sent)
        {
            result.error = "sent/received frame mismatch: sent=" +
                           std::to_string(result.sent) + " received=" +
                           std::to_string(result.received);
        }
        else if (result.max_outstanding > options.inflight_window)
        {
            result.error = "in-flight window invariant was violated";
        }
        else if (result.accepts != options.connections ||
                 result.connects != options.connections ||
                 result.closes != options.connections)
        {
            result.error = "server session counts differ from configured connections";
        }
        else if (spec.tls &&
                 (result.tls_ok != options.connections || result.tls_failed != 0))
        {
            result.error = "TLS handshake counts differ from configured connections";
        }
        else if (stats->send_errors.load(std::memory_order_relaxed) != 0)
        {
            result.error = "server recorded echo Send errors";
        }
        else if (options.heartbeat_ms > 0 &&
                 (result.heartbeats_s2c == 0 || result.heartbeats_c2s == 0))
        {
            result.error = "heartbeats enabled but one direction received none";
        }
        else if (spec.packet && result.read_shrinks == 0)
        {
            result.error = "packet mode completed without exercising buffer shrink";
        }
        else if (result.bytes_received != result.bytes_echoed)
        {
            result.error = "client received byte total differs from server echo total";
        }
    }

    result.elapsed_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - overall_start)
            .count());
    result.ok = result.error.empty();
    return result;
}

ScenarioResult RunScenarioByName(const Options& options, const ScenarioSpec& spec)
{
    if (spec.tls)
    {
#if NET_HAS_TLS
        return RunScenario<netfw::TcpsClient, netfw::TcpsServer>(options, spec);
#else
        ScenarioResult result;
        result.name = spec.Name();
        result.skipped = true;
        result.error = "TLS scenario skipped: build has NET_HAS_TLS=0";
        return result;
#endif
    }
    return RunScenario<netfw::TcpClient, netfw::TcpServer>(options, spec);
}

void PrintUsage()
{
    std::cout
        << "netfw long-duration soak demo\n"
        << "Usage: netfw_soak_demo [options]\n"
        << "\n"
        << "Keeps at least three connections active for the whole duration in\n"
        << "each selected plain/tls x stream/packet scenario.\n"
        << "\n"
        << "Options:\n"
        << "  --connections N        concurrent connections (minimum 3, default 4)\n"
        << "  --producers N          producer threads per connection (default 2)\n"
        << "  --threads N            IoContextPool worker threads (default 4)\n"
        << "  --duration-seconds N   active duration per scenario (default 180)\n"
        << "  --heartbeat-ms N       bidirectional heartbeat interval, 0=off (default 250)\n"
        << "  --read-timeout-ms N    read idle timeout, 0=off (default 10000)\n"
        << "  --max-queued N         client send queue byte limit (default 65536)\n"
        << "  --read-chunk N         stream-mode read chunk, 0=off (default 347)\n"
        << "  --inflight-window N    per-connection end-to-end frame window (default 128)\n"
        << "  --scenario NAME        all, plain-stream, plain-packet, tls-stream, tls-packet (default all)\n"
        << "  --cert-dir PATH        directory with server.crt/server.key/ca.crt\n"
        << "  --help                 show this help\n"
        << "\n"
        << "Run under ASan/LSan/UBSan for leak detection and under TSan for\n"
        << "data-race detection. Exit status is 0 only when every selected\n"
        << "scenario passes all invariants.\n";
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
        else if (arg == "--producers" && numeric)
        {
            options.producers = static_cast<std::size_t>(number);
        }
        else if (arg == "--threads" && numeric)
        {
            options.threads = static_cast<std::size_t>(number);
        }
        else if (arg == "--duration-seconds" && numeric)
        {
            options.duration_seconds = static_cast<std::uint32_t>(number);
        }
        else if (arg == "--heartbeat-ms" && numeric)
        {
            options.heartbeat_ms = static_cast<std::uint32_t>(number);
        }
        else if (arg == "--read-timeout-ms" && numeric)
        {
            options.read_timeout_ms = static_cast<std::uint32_t>(number);
        }
        else if (arg == "--max-queued" && numeric)
        {
            options.max_queued = static_cast<std::size_t>(number);
        }
        else if (arg == "--read-chunk" && numeric)
        {
            options.read_chunk = static_cast<std::size_t>(number);
        }
        else if (arg == "--inflight-window" && numeric)
        {
            options.inflight_window = static_cast<std::size_t>(number);
        }
        else if (arg == "--scenario")
        {
            options.scenario = value;
            std::replace(options.scenario.begin(), options.scenario.end(), '/', '-');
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

    if (options.connections < 3)
    {
        error = "--connections must be at least 3";
        return false;
    }
    if (options.producers == 0 || options.threads == 0 ||
        options.duration_seconds == 0 || options.max_queued == 0 ||
        options.inflight_window == 0 ||
        options.threads > 256 || options.connections > 1024 ||
        options.producers > 256 || options.duration_seconds > 86400)
    {
        error = "producers, threads, duration-seconds and max-queued must be positive (within safety limits)";
        return false;
    }
    if (options.max_queued < 32 * 1024)
    {
        error = "--max-queued must be at least 32768 so every generated frame fits";
        return false;
    }
    if (options.read_timeout_ms > 0 && options.heartbeat_ms > 0 &&
        options.read_timeout_ms <= options.heartbeat_ms)
    {
        error = "--read-timeout-ms must exceed --heartbeat-ms when both are enabled";
        return false;
    }
    if (options.scenario != "all" && options.scenario != "plain-stream" &&
        options.scenario != "plain-packet" && options.scenario != "tls-stream" &&
        options.scenario != "tls-packet")
    {
        error = "invalid --scenario: " + options.scenario;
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
        std::cerr << "soak demo: " << parse_error << "\n\n";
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
        options.scenario == "all" || options.scenario.rfind("tls", 0) == 0;
#else
        false;
#endif
    if (need_tls_certs)
    {
        for (const char* name : {"server.crt", "server.key", "ca.crt"})
        {
            if (!FileReadable(JoinPath(options.cert_dir, name)))
            {
                std::cerr << "soak demo: cannot read TLS test file: "
                          << JoinPath(options.cert_dir, name) << '\n';
                return 2;
            }
        }
    }

    std::cout << "netfw soak demo | sanitizer build: " << SanitizerBuildName()
              << " | backend: "
#if NETFW_USE_STANDALONE_ASIO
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
              << " producers=" << options.producers
              << " pool_threads=" << options.threads
              << " duration_seconds=" << options.duration_seconds
              << " heartbeat_ms=" << options.heartbeat_ms
              << " read_timeout_ms=" << options.read_timeout_ms
              << " max_queued=" << options.max_queued
              << " read_chunk=" << options.read_chunk
              << " inflight_window=" << options.inflight_window << '\n';

    const std::array<ScenarioSpec, 4> all_scenarios = {{
        {false, false},
        {false, true},
        {true, false},
        {true, true},
    }};
    std::vector<ScenarioSpec> selected;
    for (const ScenarioSpec& spec : all_scenarios)
    {
        std::string normalized = spec.Name();
        std::replace(normalized.begin(), normalized.end(), '/', '-');
        if (options.scenario == "all" || options.scenario == normalized)
        {
            selected.push_back(spec);
        }
    }

    int exit_code = 0;
    std::size_t executed = 0;
    std::size_t skipped = 0;
    std::size_t failed = 0;
    std::vector<ScenarioResult> results;
    for (const ScenarioSpec& spec : selected)
    {
        std::cout << "[RUN ] " << spec.Name() << " connections=" << options.connections
                  << " duration_seconds=" << options.duration_seconds << '\n'
                  << std::flush;
        ScenarioResult result = RunScenarioByName(options, spec);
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
                  << " elapsed_ms=" << result.elapsed_ms
                  << " active_ms=" << result.active_ms
                  << " sent=" << result.sent
                  << " received=" << result.received
                  << " bytes_received=" << result.bytes_received
                  << " queue_full_retries=" << result.queue_full
                  << " max_outstanding=" << result.max_outstanding
                  << " heartbeats_s2c=" << result.heartbeats_s2c
                  << " heartbeats_c2s=" << result.heartbeats_c2s
                  << " read_shrinks=" << result.read_shrinks
                  << " broadcasts=" << result.broadcasts
                  << " tls_ok=" << result.tls_ok
                  << " rss_start_kb=" << result.rss_start_kb
                  << " rss_end_kb=" << result.rss_end_kb
                  << " rss_peak_kb=" << result.rss_peak_kb << '\n';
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
        std::cout << "ALL EXECUTED SOAK SCENARIOS PASSED";
        if (skipped > 0)
        {
            std::cout << " (" << skipped << " TLS scenario(s) skipped)";
        }
        std::cout << '\n';
    }
    return exit_code;
}
