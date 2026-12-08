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
    // 刻意不在这里调用 close_all()：manager 通常在 io_context 正在销毁时
    // （随 server / pool 一起）被析构，此时 Session::close() 会 post 到
    // 垂死的上下文上（use-after-free）。已注册的会话直接释放即可；
    // 若要在池运行时优雅关闭，请显式调用 close_all()。
    ~SessionManager() = default;

    SessionManager(const SessionManager&) = delete;
    SessionManager& operator=(const SessionManager&) = delete;

    std::uint64_t add(const session_ptr& session);
    void remove(std::uint64_t id);

    session_ptr find(std::uint64_t id) const;
    std::vector<session_ptr> snapshot() const;
    std::size_t size() const;
    bool empty() const;

    // 请求关闭所有已注册的会话（不等待）。
    void close_all();

    // ---- 应用到每个新增会话的全局默认值 ------------------
    void set_default_recv_timeout(int millis);
    int  default_recv_timeout() const;

    void set_default_heartbeat(int millis, std::string content);
    int  default_heartbeat_interval() const;
    std::string default_heartbeat_content() const;

    // ---- 单个会话的覆盖设置 --------------------------------
    void set_session_recv_timeout(std::uint64_t id, int millis);
    void set_session_heartbeat(std::uint64_t id, int millis, std::string content);

    // streambuf 收缩策略的全局默认值（设计文档 3.4）。
    // 默认不启用（0）；对之后注册的会话生效。
    void set_default_shrink_policy(std::size_t threshold, int below_count);

    // 主动关闭一个会话。
    void close_session(std::uint64_t id);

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