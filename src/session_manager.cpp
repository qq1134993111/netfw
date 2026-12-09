// netfw/session_manager.cpp - 服务端会话管理实现
#include "netfw/session_manager.hpp"

#include "netfw/log.hpp"

namespace netfw {

std::uint64_t SessionManager::Add(const session_ptr& session) {
    if (!session)
        return 0;
    std::uint64_t id = session->Id();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sessions_[id] = session;
    }
    // 把全局默认值应用到新会话（设计文档 5.3）。
    if (default_recv_timeout_ > 0)
        session->SetRecvTimeout(default_recv_timeout_);
    if (default_heartbeat_ > 0)
        session->SetHeartbeat(default_heartbeat_, default_heartbeat_content_);
    if (default_shrink_threshold_ > 0)
        session->SetShrinkPolicy(default_shrink_threshold_,
                                   default_shrink_below_count_);
    NETFW_LOG(LogLevel::Debug, "session " << id << " registered, total="
        << Size());
    return id;
}

void SessionManager::Remove(std::uint64_t id) {
    std::lock_guard<std::mutex> lock(mutex_);
    sessions_.erase(id);
}

session_ptr SessionManager::Find(std::uint64_t id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = sessions_.find(id);
    return it != sessions_.end() ? it->second : nullptr;
}

std::vector<session_ptr> SessionManager::Snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<session_ptr> out;
    out.reserve(sessions_.size());
    for (const auto& kv : sessions_)
        out.push_back(kv.second);
    return out;
}

std::size_t SessionManager::Size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return sessions_.size();
}

bool SessionManager::Empty() const {
    return Size() == 0;
}

void SessionManager::CloseAll() {
    auto all = Snapshot();
    for (const auto& session : all)
        if (session)
            session->Close();
}

void SessionManager::SetDefaultRecvTimeout(int millis) {
    std::lock_guard<std::mutex> lock(mutex_);
    default_recv_timeout_ = millis;
}

int SessionManager::DefaultRecvTimeout() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return default_recv_timeout_;
}

void SessionManager::SetDefaultHeartbeat(int millis, std::string content) {
    std::lock_guard<std::mutex> lock(mutex_);
    default_heartbeat_ = millis;
    default_heartbeat_content_ = std::move(content);
}

int SessionManager::DefaultHeartbeatInterval() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return default_heartbeat_;
}

std::string SessionManager::DefaultHeartbeatContent() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return default_heartbeat_content_;
}

void SessionManager::SetSessionRecvTimeout(std::uint64_t id, int millis) {
    if (auto session = Find(id))
        session->SetRecvTimeout(millis);
}

void SessionManager::SetSessionHeartbeat(std::uint64_t id, int millis,
                                           std::string content) {
    if (auto session = Find(id))
        session->SetHeartbeat(millis, std::move(content));
}

void SessionManager::SetDefaultShrinkPolicy(std::size_t Threshold,
                                               int BelowCount) {
    std::lock_guard<std::mutex> lock(mutex_);
    default_shrink_threshold_ = Threshold;
    default_shrink_below_count_ = BelowCount;
}

void SessionManager::CloseSession(std::uint64_t id) {
    if (auto session = Find(id))
        session->Close();
}

} // namespace netfw