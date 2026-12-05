// netfw/session_manager.cpp
#include "netfw/session_manager.hpp"

#include "netfw/log.hpp"

namespace netfw {

std::uint64_t SessionManager::add(const session_ptr& session) {
    if (!session)
        return 0;
    std::uint64_t id = session->id();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sessions_[id] = session;
    }
    // Apply global defaults to the fresh session (design doc 5.3).
    if (default_recv_timeout_ > 0)
        session->set_recv_timeout(default_recv_timeout_);
    if (default_heartbeat_ > 0)
        session->set_heartbeat(default_heartbeat_, default_heartbeat_content_);
    if (default_shrink_threshold_ > 0)
        session->set_shrink_policy(default_shrink_threshold_,
                                   default_shrink_below_count_);
    NETFW_LOG(LogLevel::Debug, "session " << id << " registered, total="
        << size());
    return id;
}

void SessionManager::remove(std::uint64_t id) {
    std::lock_guard<std::mutex> lock(mutex_);
    sessions_.erase(id);
}

session_ptr SessionManager::find(std::uint64_t id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = sessions_.find(id);
    return it != sessions_.end() ? it->second : nullptr;
}

std::vector<session_ptr> SessionManager::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<session_ptr> out;
    out.reserve(sessions_.size());
    for (const auto& kv : sessions_)
        out.push_back(kv.second);
    return out;
}

std::size_t SessionManager::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return sessions_.size();
}

bool SessionManager::empty() const {
    return size() == 0;
}

void SessionManager::close_all() {
    auto all = snapshot();
    for (const auto& session : all)
        if (session)
            session->close();
}

void SessionManager::set_default_recv_timeout(int millis) {
    std::lock_guard<std::mutex> lock(mutex_);
    default_recv_timeout_ = millis;
}

int SessionManager::default_recv_timeout() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return default_recv_timeout_;
}

void SessionManager::set_default_heartbeat(int millis, std::string content) {
    std::lock_guard<std::mutex> lock(mutex_);
    default_heartbeat_ = millis;
    default_heartbeat_content_ = std::move(content);
}

int SessionManager::default_heartbeat_interval() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return default_heartbeat_;
}

std::string SessionManager::default_heartbeat_content() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return default_heartbeat_content_;
}

void SessionManager::set_session_recv_timeout(std::uint64_t id, int millis) {
    if (auto session = find(id))
        session->set_recv_timeout(millis);
}

void SessionManager::set_session_heartbeat(std::uint64_t id, int millis,
                                           std::string content) {
    if (auto session = find(id))
        session->set_heartbeat(millis, std::move(content));
}

void SessionManager::set_default_shrink_policy(std::size_t threshold,
                                               int below_count) {
    std::lock_guard<std::mutex> lock(mutex_);
    default_shrink_threshold_ = threshold;
    default_shrink_below_count_ = below_count;
}

void SessionManager::close_session(std::uint64_t id) {
    if (auto session = find(id))
        session->close();
}

} // namespace netfw