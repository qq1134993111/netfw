#pragma once

#include "asio_compat.hpp"
#include "../error.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace netfw
{
namespace detail
{

// 服务端会话表组件：统一负责会话 ID 分配、ID/键查询、快照、遍历、
// 踢除、广播及关闭/换键时的索引维护。
//
// 锁只保护表结构；Kick/Broadcast/ForEach 都在释放锁后调用会话。
template <typename Session>
class SessionManager
{
public:
    using SessionPtr = std::shared_ptr<Session>;

    enum class KeyUpdateResult
    {
        Updated,
        SessionNotFound,
        DuplicateKey,
    };

    std::uint64_t AllocateSessionId() noexcept
    {
        return next_session_id_.fetch_add(1, std::memory_order_relaxed);
    }

    bool AddSession(const SessionPtr& session)
    {
        if (!session)
        {
            return false;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        return sessions_.emplace(session->Id(), session).second;
    }

    bool RemoveSession(const SessionPtr& session)
    {
        if (!session)
        {
            return false;
        }
        // 锁顺序固定为 session key -> manager，与 Session::SetKey 内部
        // 持 key_mutex 再回调 UpdateSessionKey 的顺序一致。
        std::unique_lock<std::recursive_mutex> key_lock(session->KeyMutex());
        const std::string key = session->GetKeyLocked();
        std::lock_guard<std::mutex> lock(mutex_);
        bool removed = false;
        const auto found = sessions_.find(session->Id());
        if (found != sessions_.end() && found->second == session)
        {
            sessions_.erase(found);
            removed = true;
        }
        if (!key.empty())
        {
            const auto found_key = key_index_.find(key);
            if (found_key != key_index_.end() && found_key->second == session->Id())
            {
                key_index_.erase(found_key);
            }
        }
        return removed;
    }

    SessionPtr FindSession(std::uint64_t id) const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto found = sessions_.find(id);
        return found == sessions_.end() ? SessionPtr() : found->second;
    }

    SessionPtr FindSessionByKey(const std::string& key) const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto found_id = key_index_.find(key);
        if (found_id == key_index_.end())
        {
            return SessionPtr();
        }
        const auto found_session = sessions_.find(found_id->second);
        return found_session == sessions_.end() ? SessionPtr() : found_session->second;
    }

    std::vector<SessionPtr> GetAllSessions() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<SessionPtr> snapshot;
        snapshot.reserve(sessions_.size());
        for (const auto& entry : sessions_)
        {
            snapshot.push_back(entry.second);
        }
        return snapshot;
    }

    // 同步遍历当前会话快照：先拷贝快照再回调，回调期间不持锁，回调内可安全调用本管理器的方法。
    // fn 签名：void(const SessionPtr& session)，对每个会话调用一次。
    template <typename Fn>
    void ForEachSession(Fn&& fn) const
    {
        const auto snapshot = GetAllSessions();
        for (const auto& session : snapshot)
        {
            fn(session);
        }
    }

    std::size_t GetSessionCount() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return sessions_.size();
    }

    bool IsEmpty() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return sessions_.empty();
    }

    bool KickSession(std::uint64_t id)
    {
        return KickSession(id, MakeErrorCode(netfw::asio::error::operation_aborted));
    }

    bool KickSession(std::uint64_t id, const ErrorCode& ec)
    {
        SessionPtr session;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto found = sessions_.find(id);
            if (found == sessions_.end())
            {
                return false;
            }
            session = found->second;
        }
        session->Close(ec);
        return true;
    }

    std::size_t Broadcast(const std::uint8_t* data, std::size_t len)
    {
        if (data == nullptr || len == 0)
        {
            return 0;
        }
        const auto snapshot = GetAllSessions();
        std::size_t accepted = 0;
        for (const auto& session : snapshot)
        {
            if (session->Send(data, len) == static_cast<int>(SendResult::Ok))
            {
                ++accepted;
            }
        }
        return accepted;
    }

    std::size_t Broadcast(const std::string& data)
    {
        return Broadcast(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
    }

    KeyUpdateResult UpdateSessionKey(std::uint64_t id, const std::string& old_key,
                                     const std::string& new_key)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (sessions_.find(id) == sessions_.end())
        {
            return KeyUpdateResult::SessionNotFound;
        }
        if (!new_key.empty())
        {
            const auto existing = key_index_.find(new_key);
            if (existing != key_index_.end() && existing->second != id)
            {
                return KeyUpdateResult::DuplicateKey;
            }
        }
        // 先插入新键再删除旧键：operator[] 分配抛异常时旧键仍在，
        // 不会出现旧键已删、新键未入的部分更新。
        if (!new_key.empty())
        {
            key_index_[new_key] = id;
        }
        if (!old_key.empty() && old_key != new_key)
        {
            const auto found = key_index_.find(old_key);
            if (found != key_index_.end() && found->second == id)
            {
                key_index_.erase(found);
            }
        }
        return KeyUpdateResult::Updated;
    }

private:
    mutable std::mutex mutex_;
    std::unordered_map<std::uint64_t, SessionPtr> sessions_;
    std::unordered_map<std::string, std::uint64_t> key_index_;
    std::atomic<std::uint64_t> next_session_id_{1};
};

} // namespace detail
} // namespace netfw
