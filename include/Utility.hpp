#pragma once
#include <atomic>
#include <chrono>
#include <memory>
#include <functional>
#include <thread>
#include <iostream>
#include <deque>
#include <mutex>
#include <unordered_map>
#include <utility>
#include <variant>
#include <boost/asio.hpp>
#include <boost/asio/ts/buffer.hpp>
#include <boost/asio/ts/internet.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/stream.hpp>

#include "Message.hpp"
#include "ThreadSafeQueue.hpp"

namespace net 
{
	using boost::asio::ip::tcp;
	using SSLStream = boost::asio::ssl::stream<tcp::socket>;

	class Session : public std::enable_shared_from_this<Session>
	{
	public:
		Session(tcp::socket socket, uint32_t id = SERVER);
		Session(tcp::socket socket, boost::asio::ssl::context& sslContext, uint32_t id = SERVER);
		Session(const Session&) = delete;
		Session& operator=(const Session&) = delete;
		virtual ~Session();

		void disconnect();
		void asyncDisconnect(
			boost::asio::io_context& context,
			std::chrono::milliseconds timeout = std::chrono::milliseconds(500),
			std::function<void()> onComplete = {});
		bool isConnected() const;
		void setConnected(bool connected);
		bool isTls() const;
		uint32_t id() const;
		void setId(uint32_t id);

		tcp::socket& lowestLayer();
		const tcp::socket& lowestLayer() const;
		SSLStream& sslStream();

		template <typename MutableBufferSequence, typename ReadHandler>
		void asyncRead(const MutableBufferSequence& buffers, ReadHandler&& handler)
		{
			std::visit([&](auto& stream)
			{
				boost::asio::async_read(stream, buffers, std::forward<ReadHandler>(handler));
			}, m_stream);
		}

		template <typename ConstBufferSequence, typename WriteHandler>
		void asyncWrite(const ConstBufferSequence& buffers, WriteHandler&& handler)
		{
			std::visit([&](auto& stream)
			{
				boost::asio::async_write(stream, buffers, std::forward<WriteHandler>(handler));
			}, m_stream);
		}

	protected:
		uint32_t m_id;

	private:
		std::variant<tcp::socket, SSLStream> m_stream;
		std::atomic<bool> m_connected{ false };
	};

	// Simply extends the base Session class with an authenticated flag and per-session outbound queue
	class ServerSession : public Session
	{
	public:
		using Session::Session;
		bool isAuthenticated() const;
		void setAuthenticated(bool value);

		// Per-session outbound queue (accessed only on the server I/O thread)
		// Returns true if the queue was empty before pushing (caller should start asyncWrite)
		bool enqueueOutMessage(std::shared_ptr<Message> message);
		std::shared_ptr<Message> frontOutMessage() const;
		// Pops the front message and returns true if more messages remain in the queue
		bool popFrontOutMessage();
		void clearOutMessages();

	private:
		bool m_authenticated = false;
		std::deque<std::shared_ptr<Message>> m_outMessages;
	};

	class MessageSizeLimits
	{
	public:
		static constexpr uint32_t DefaultMaxBodySize = 16 * 1024 * 1024; // 16 MiB

		void setDefaultMaxBodySize(uint32_t maxBodySize);
		void setMaxBodySize(uint32_t messageType, uint32_t maxBodySize);
		uint32_t getMaxBodySize(uint32_t messageType) const;

	private:
		mutable std::mutex m_mutex;
		uint32_t m_defaultMaxBodySize = DefaultMaxBodySize;
		std::unordered_map<uint32_t, uint32_t> m_overrides;
	};
}