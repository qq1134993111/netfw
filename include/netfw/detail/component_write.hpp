#pragma once

#include "asio_compat.hpp"
#include "allocator.hpp"
#include "../error.hpp"
#include "../log.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <memory>
#include <new>
#include <string>
#include <utility>

namespace netfw
{
	namespace detail
	{

		// 默认发送队列上限（4 MiB）。SetMaxSendBytes(0) 仍可显式关闭限制，
		// 但默认情况下慢速/零窗口对端配合持续 Send 不能让队列无界增长。
		inline constexpr std::size_t kDefaultMaxSendBytes = 4 * 1024 * 1024;

		// CRTP 写组件：
		// - 发送接口线程安全：Send 只做原子字节预占并投递到连接 strand；
		// - queue_ 只在连接 strand 上访问，不需要 queue_mutex_；
		// - 队首是当前活跃写缓冲，其余是 pending；仅 strand 上入队/启动/续写 async_write；
		// - 任意时刻至多一个 async_write，字节不会交错。
		template <typename Derived>
		class WriteComponent
		{
		public:
			int Send(const std::uint8_t* data, std::size_t len)
			{
				if (data == nullptr || len == 0)
				{
					return static_cast<int>(SendResult::InvalidArg);
				}
				std::string payload(reinterpret_cast<const char*>(data), len);
				return Enqueue(std::move(payload));
			}

			int Send(std::string data)
			{
				return Enqueue(std::move(data));
			}

			// 0 表示不限制；上限统计已预占的发送字节（包括等待 strand 入队的任务）。
			void SetMaxSendBytes(std::size_t max_bytes) noexcept
			{
				max_send_bytes_.store(max_bytes, std::memory_order_release);
			}

			std::size_t GetMaxSendBytes() const noexcept
			{
				return max_send_bytes_.load(std::memory_order_acquire);
			}

			std::size_t GetPendingSendBytes() const
			{
				return pending_bytes_.load(std::memory_order_acquire);
			}

			// 连接关闭时调用（strand 上）。队首可能正被 async_write 引用，不能在这里
			// 清空 queue_。在途写会以错误完成并在完成回调清理队列；已投递但尚未执行的
			// EnqueueOnStrand 看到 !IsConnected 后会释放自己的字节预占。
			void ClearQueuedWritesOnClose()
			{
			}

		protected:
			WriteComponent() = default;
			~WriteComponent() = default;

		private:
			int Enqueue(std::string payload)
			{
				if (NETFW_UNLIKELY(payload.empty()))
				{
					return static_cast<int>(SendResult::InvalidArg);
				}
				Derived& derived = *static_cast<Derived*>(this);
				if (NETFW_UNLIKELY(!derived.IsConnected()))
				{
					return static_cast<int>(SendResult::NotConnected);
				}
				// shared_from_this 的 bad_weak_ptr 不在这里捕获；放在预占之前，
				// 避免它导致 pending 字节数无法回滚。
				auto self = derived.shared_from_this();
				const std::size_t length = payload.size();
				if (NETFW_UNLIKELY(!ReservePending(
					length, max_send_bytes_.load(std::memory_order_acquire))))
				{
					return static_cast<int>(SendResult::QueueFull);
				}


				PostToStrand(
					derived.Strand(),
					MakeAllocHandler([self, payload = std::move(payload)]() mutable {
						self->EnqueueOnStrand(std::move(payload));
					}));

				return static_cast<int>(SendResult::Ok);
			}

			bool ReservePending(std::size_t length, std::size_t max_bytes) noexcept
			{
				if (max_bytes == 0)
				{
					pending_bytes_.fetch_add(length, std::memory_order_acq_rel);
					return true;
				}
				if (length > max_bytes)
				{
					return false;
				}
				std::size_t current = pending_bytes_.load(std::memory_order_relaxed);
				for (;;)
				{
					if (current > max_bytes - length)
					{
						return false;
					}
					if (pending_bytes_.compare_exchange_weak(
						current, current + length, std::memory_order_acq_rel,
						std::memory_order_relaxed))
					{
						return true;
					}
				}
			}

			void ReleasePending(std::size_t length) noexcept
			{
				pending_bytes_.fetch_sub(length, std::memory_order_acq_rel);
			}

			// 仅连接 strand 调用：入队，并在队列原本为空时启动写循环。
			void EnqueueOnStrand(std::string payload)
			{
				Derived& derived = *static_cast<Derived*>(this);
				const std::size_t length = payload.size();
				if (NETFW_UNLIKELY(!derived.IsConnected()))
				{
					ReleasePending(length);
					return;
				}
				const bool start_write = queue_.empty();
				queue_.push_back(std::move(payload));
				if (!start_write)
				{
					return;
				}
				StartWriteOnStrand();
			}

			// 仅连接 strand 调用，queue_ 非空；队首直接作为活跃写缓冲。
			// std::deque 尾部 push_back 不使已有元素引用失效。
			void StartWriteOnStrand()
			{
				Derived& derived = *static_cast<Derived*>(this);

				auto self = derived.shared_from_this();
				netfw::asio::async_write(
					derived.Stream(), netfw::asio::buffer(queue_.front()),
					BindToStrand(derived.Strand(),
						MakeAllocHandler([self](const ErrorCode& ec,
							std::size_t /*written*/) {
								self->HandleWriteCompletion(ec);
							})));
			}

			void HandleWriteCompletion(const ErrorCode& ec)
			{
				Derived& derived = *static_cast<Derived*>(this);
				if (NETFW_UNLIKELY(queue_.empty()))
				{
					return;
				}
				const std::size_t written_size = queue_.front().size();
				queue_.pop_front();
				ReleasePending(written_size);

				if (NETFW_UNLIKELY(ec || !derived.IsConnected()))
				{
					ClearQueuedWritesOnStrand();
					if (ec)
					{
						derived.HandleWriteError(ec);
					}
					return;
				}
				if (queue_.empty())
				{
					return;
				}
				StartWriteOnStrand();
			}

			// 仅连接 strand 调用。
			void ClearQueuedWritesOnStrand()
			{
				for (const auto& item : queue_)
				{
					ReleasePending(item.size());
				}
				queue_.clear();
			}

			std::deque<std::string> queue_;
			std::atomic<std::size_t> pending_bytes_{ 0 };
			std::atomic<std::size_t> max_send_bytes_{ kDefaultMaxSendBytes };
		};

	} // namespace detail
} // namespace netfw
