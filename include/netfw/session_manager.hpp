// netfw/session_manager.hpp - server side session management (design doc 2 & 5.3)
#pragma once

#include "netfw/session.hpp"

#include <mutex>
#include <unordered_map>
#include <vector>

namespace netfw {

// Thread-safe registry of server sessions. Holds strong references, so a
// session stays alive until it is removed (which happens automatically via
// the on-closed hook) or the manager is cleared.
class SessionManager {
public:
    SessionManager() = default;
    // Deliberately NOT calling close_all() here: the manager is typically
    // destroyed while its io_context is being torn down (together with the
    // server / pool), and Session::close() would post onto a dying context
    // (use-after-free). Registered sessions are simply released; call
    // close_all() explicitly for a graceful close while the pool runs.
    ~SessionManager() = default;

    SessionManager(const SessionManager&) = delete;
    SessionManager& operator=(const SessionManager&) = delete;

    std::uint64_t add(const session_ptr& session);
    void remove(std::uint64_t id);

    session_ptr find(std::uint64_t id) const;
    std::vector<session_ptr> snapshot() const;
    std::size_t size() const;
    bool empty() const;

    // Request close on every registered session (does not wait).
    void close_all();

    // ---- global defaults applied to every newly added session -------------
    void set_default_recv_timeout(int millis);
    int  default_recv_timeout() const;

    void set_default_heartbeat(int millis, std::string content);
    int  default_heartbeat_interval() const;
    std::string default_heartbeat_content() const;

    // ---- per-session overrides --------------------------------------------
    void set_session_recv_timeout(std::uint64_t id, int millis);
    void set_session_heartbeat(std::uint64_t id, int millis, std::string content);

    // Global streambuf shrink policy defaults (design doc 3.4).
    void set_default_shrink_policy(std::size_t threshold, int below_count);

    // Actively close one session.
    void close_session(std::uint64_t id);

private:
    mutable std::mutex mutex_;
    std::unordered_map<std::uint64_t, session_ptr> sessions_;

    int  default_recv_timeout_ = 0;
    int  default_heartbeat_ = 0;
    std::string default_heartbeat_content_;
    std::size_t default_shrink_threshold_ = 0; // 0 = keep session default
    int default_shrink_below_count_ = 0;
};

} // namespace netfw