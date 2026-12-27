// 演示同一种二进制协议的两端使用不同读模式：
//   - 客户端：SetLengthPrefixed，先解析固定 4 字节头，再按返回的 body 长度收齐整帧。
//   - 服务端：SetMatchCondition（包模式），由 match condition 根据同一个头求帧边界。
//
// 协议（body_size > 0）：
//   [type:1][flags:1][body_size:2, big-endian][body:body_size]
// 该协议不依赖换行分隔符，所以 body 可以包含 '\n'、'\0' 等任意字节。
// 服务端把收齐的整帧原样回显，客户端用 GetCurrentFrameHeader 验证解析结果。

#include "netfw/netfw.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace
{

constexpr std::size_t kDemoHeaderSize = 4;

struct DemoHeader
{
    std::uint8_t type = 0;
    std::uint8_t flags = 0;
    std::uint16_t body_size = 0;
};

std::uint16_t ReadBigEndian16(const std::uint8_t* bytes)
{
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[0]) << 8) | bytes[1]);
}

std::int32_t ParseDemoHeader(const char* raw, DemoHeader& header)
{
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(raw);
    header.type = bytes[0];
    header.flags = bytes[1];
    header.body_size = ReadBigEndian16(bytes + 2);
    // HeadParser 返回“后续还需要接收的字节数”；<0 会被框架按协议错误关闭，0 表示无 body。
    return static_cast<std::int32_t>(header.body_size);
}

std::string MakeDemoFrame(std::uint8_t type, std::uint8_t flags,
                          const std::string& body)
{
    std::string frame;
    frame.reserve(kDemoHeaderSize + body.size());
    frame.push_back(static_cast<char>(type));
    frame.push_back(static_cast<char>(flags));
    frame.push_back(static_cast<char>((body.size() >> 8) & 0xff));
    frame.push_back(static_cast<char>(body.size() & 0xff));
    frame.append(body);
    return frame;
}

using PacketMatchResult = std::pair<netfw::BuffersConstIter, bool>;

// 服务端包模式的 match condition：在当前函数内把迭代器转成 const char* + size，
// 直接用指针读取协议头。数据不够时返回 {begin, false} 保留整个前缀；
// 凑齐则返回帧尾之后的位置。
PacketMatchResult MatchDemoFrame(netfw::BuffersConstIter begin,
                                 netfw::BuffersConstIter end)
{
    const std::size_t available = static_cast<std::size_t>(end - begin);
    if (available < kDemoHeaderSize)
    {
        return {begin, false};
    }

    const char* data = std::addressof(*begin);
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(data);
    const std::size_t body_size = ReadBigEndian16(bytes + 2);
    const std::size_t total = kDemoHeaderSize + body_size;
    if (available < total)
    {
        return {begin, false};
    }
    return {begin + static_cast<std::ptrdiff_t>(total), true};
}

template <typename Predicate>
bool WaitFor(Predicate predicate, std::chrono::milliseconds timeout)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!predicate())
    {
        if (std::chrono::steady_clock::now() >= deadline)
        {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return true;
}

void PrintHeader(const char* side, const DemoHeader& header)
{
    std::cout << side << ": type=" << static_cast<unsigned>(header.type)
              << " flags=" << static_cast<unsigned>(header.flags)
              << " body_size=" << header.body_size << '\n';
}

} // namespace

int main()
{
    netfw::IoContextPool pool(2);
    if (!pool.Start())
    {
        std::cerr << "IoContextPool::Start failed\n";
        return 1;
    }

    std::atomic<int> server_frames{0};
    std::atomic<int> client_frames{0};
    std::atomic<bool> protocol_ok{true};
    std::mutex server_mutex;
    std::mutex client_mutex;
    std::vector<DemoHeader> server_headers;
    std::vector<DemoHeader> client_headers;

    netfw::TcpServer server(pool);
    server.SetMatchCondition(&MatchDemoFrame); // 服务端：包模式
    server.SetOnData([&](const netfw::TcpServer::SessionPtr& session,
                         const std::uint8_t* frame, std::size_t len) -> std::int32_t {
        if (len < kDemoHeaderSize ||
            netfw::GetCurrentFrameHeader<DemoHeader>() != nullptr)
        {
            protocol_ok.store(false);
            return -1;
        }
        const auto body_size = static_cast<std::size_t>(
            ReadBigEndian16(frame + 2));
        if (body_size == 0 || kDemoHeaderSize + body_size != len)
        {
            protocol_ok.store(false);
            return -1;
        }

        DemoHeader header;
        ParseDemoHeader(reinterpret_cast<const char*>(frame), header);
        {
            std::lock_guard<std::mutex> lock(server_mutex);
            server_headers.push_back(header);
        }
        ++server_frames;
        PrintHeader("server received", header);

        // 回显完整帧；客户端同样走固定头模式，会再解析这个头。
        session->Send(std::string(reinterpret_cast<const char*>(frame), len));
        return static_cast<std::int32_t>(len);
    });

    if (server.Start("127.0.0.1", 0, true) != netfw::LifecycleResult::Ok)
    {
        std::cerr << "server.Start failed: " << server.GetLastError() << '\n';
        pool.Stop();
        pool.Join();
        return 1;
    }
    std::cout << "server listening on 127.0.0.1:" << server.GetPort() << '\n';

    netfw::TcpClient client(pool);
    client.SetLengthPrefixed<DemoHeader>(kDemoHeaderSize, ParseDemoHeader);
    client.SetOnData([&](const std::uint8_t* frame, std::size_t len) -> std::int32_t {
        const DemoHeader* header = netfw::GetCurrentFrameHeader<DemoHeader>();
        if (header == nullptr || header->body_size == 0 ||
            static_cast<std::size_t>(header->body_size) + kDemoHeaderSize != len)
        {
            protocol_ok.store(false);
            return -1;
        }
        {
            std::lock_guard<std::mutex> lock(client_mutex);
            client_headers.push_back(*header);
        }
        ++client_frames;
        PrintHeader("client received", *header);
        (void)frame;
        return static_cast<std::int32_t>(len);
    });

    if (client.Start("127.0.0.1", server.GetPort(), true) !=
        netfw::LifecycleResult::Ok)
    {
        std::cerr << "client.Start failed: " << client.GetLastError() << '\n';
        server.Stop(true);
        pool.Stop();
        pool.Join();
        return 1;
    }

    // 帧 1 刻意拆成两次 Send（先 3 字节不足一个 header，再发剩余部分）。
    const std::string first = MakeDemoFrame(0x01, 0x00, "hello");
    client.Send(first.substr(0, 3));
    client.Send(first.substr(3));
    const bool first_done = WaitFor(
        [&] { return server_frames.load() == 1 && client_frames.load() == 1; },
        std::chrono::seconds(3));

    // 帧 2 的 body 带换行、帧 3 的 body 带 NUL：证明匹配按长度而不是分隔符。
    const std::string second = MakeDemoFrame(0x02, 0x01, "line1\nline2");
    const std::string third = MakeDemoFrame(0x03, 0x02, std::string("a\0b", 3));
    client.Send(second + third); // 两帧粘在同一次发送里
    const bool all_done = WaitFor(
        [&] { return server_frames.load() == 3 && client_frames.load() == 3; },
        std::chrono::seconds(3));

    bool ok = first_done && all_done && protocol_ok.load();
    if (ok)
    {
        std::lock_guard<std::mutex> server_lock(server_mutex);
        std::lock_guard<std::mutex> client_lock(client_mutex);
        ok &= server_headers.size() == 3 && client_headers.size() == 3;
        if (ok)
        {
            ok &= server_headers[0].type == 0x01 && server_headers[0].flags == 0x00 &&
                  server_headers[0].body_size == 5;
            ok &= server_headers[1].type == 0x02 && server_headers[1].flags == 0x01 &&
                  server_headers[1].body_size == 11;
            ok &= server_headers[2].type == 0x03 && server_headers[2].flags == 0x02 &&
                  server_headers[2].body_size == 3;
            ok &= client_headers[0].type == 0x01 && client_headers[1].type == 0x02 &&
                  client_headers[2].type == 0x03;
        }
    }

    if (!ok)
    {
        std::cerr << "FAIL: fixed-header client <-> packet-mode server protocol test\n";
    }
    else
    {
        std::cout << "PASS: fixed-header client <-> packet-mode server, 3 frames\n";
    }

    client.Stop(true);
    server.Stop(true);
    pool.Stop();
    pool.Join();
    return ok ? 0 : 1;
}
