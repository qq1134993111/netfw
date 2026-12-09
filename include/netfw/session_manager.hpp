// netfw/session_manager.hpp - 服务端会话管理（设计文档 2 与 5.3）
#pragma once

#include "netfw/session.hpp"

#include <mutex>
#include <unordered_map>
#include <vector>

namespace netfw {

// 服务端会话的线程安全注册表。持有强引用，因此会话会一直存活到被移除
// （通过 on-closed 钩子自动发生）或 manager 被清空为止。
class SessionManager {
public:
    SessionManager() = default;
    // 刻意不在这里调用 CloseAll()：manager 通常在 io_context 正在销毁时
    // （随 server / pool 一起）被析构，此时 Session::close() 会 post 到
    // 垂死的上下文上（use-after-free）。已注册的会话直接释放即可；
    // 若要在池运行时优雅关闭，请显式调用 CloseAll()。
    ~SessionManager() = default;

    SessionManager(const SessionManager&) = delete;
    SessionManager& operator=(const SessionManager&) = delete;

    std::uint64_t Add(const session_ptr& session);
    void Remove(std::uint64_t id);

    session_ptr Find(std::uint64_t id) const;
    std::vector<session_ptr> Snapshot() const;
    std::size_t Size() const;
    bool Empty() const;

    // 请求关闭所有已注册的会话（不等待）。
    void CloseAll();

    // ---- 应用到每个新增会话的全局默认值 ------------------
    void SetDefaultRecvTimeout(int millis);
    int  DefaultRecvTimeout() const;

    void SetDefaultHeartbeat(int millis, std::string content);
    int  DefaultHeartbeatInterval() const;
    std::string DefaultHeartbeatContent() const;

    // ---- 单个会话的覆盖设置 --------------------------------
    void SetSessionRecvTimeout(std::uint64_t id, int millis);
    void SetSessionHeartbeat(std::uint64_t id, int millis, std::string content);

    // streambuf 收缩策略的全局默认值（设计文档 3.4）。
    // 默认不启用（0）；对之后注册的会话生效。
    void SetDefaultShrinkPolicy(std::size_t Threshold, int BelowCount);

    // 主动关闭一个会话。
    void CloseSession(std::uint64_t id);

private:
    mutable std::mutex mutex_;
    std::unordered_map<std::uint64_t, session_ptr> sessions_;

    int  default_recv_timeout_ = 0;
    int  default_heartbeat_ = 0;
    std::string default_heartbeat_content_;
    std::size_t default_shrink_threshold_ = 0; // 0 = 不启用收缩
    int default_shrink_below_count_ = 0;
};

} // namespace netfw