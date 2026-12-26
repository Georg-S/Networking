#pragma once
#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/system/error_code.hpp>

#include "Message.hpp"

namespace net
{
	using boost::asio::ip::tcp;

	enum class SessionRole
	{
		Server,
		Client
	};

	/// Message-level transport abstraction shared by TCP/TLS and WebSocket sessions.
	class ISession : public std::enable_shared_from_this<ISession>
	{
	public:
		using CompletionHandler = std::function<void(const boost::system::error_code&)>;
		using HeaderValidator = std::function<bool(const Message::Header&)>;
		using ReadMessageHandler = std::function<void(const boost::system::error_code&, bool rejectedByValidator)>;

		explicit ISession(uint32_t id = SERVER);
		ISession(const ISession&) = delete;
		ISession& operator=(const ISession&) = delete;
		virtual ~ISession() = default;

		virtual tcp::socket& lowestLayer() = 0;
		virtual const tcp::socket& lowestLayer() const = 0;

		/// True if this transport requires an async handshake after TCP connect/accept (TLS and/or WebSocket).
		virtual bool needsHandshake() const = 0;

		/// Performs the protocol handshake (TLS and/or WebSocket upgrade) bounded by timeout.
		/// If !needsHandshake(), invokes handler immediately with success.
		virtual void asyncHandshake(
			boost::asio::io_context& context,
			std::chrono::milliseconds timeout,
			CompletionHandler handler) = 0;

		/// Reads one complete framed Message into targetMessage.
		/// Calls validator(header) before allocating/reading the body; if validator returns false,
		/// invokes handler({}, true) without reading the body.
		virtual void asyncReadMessage(
			std::shared_ptr<Message> targetMessage,
			HeaderValidator validator,
			ReadMessageHandler handler) = 0;

		/// Writes one complete framed Message. Caller must ensure at most one write is in flight per session.
		virtual void asyncWriteMessage(
			std::shared_ptr<Message> message,
			CompletionHandler handler) = 0;

		virtual void disconnect() = 0;
		virtual void asyncDisconnect(
			boost::asio::io_context& context,
			std::chrono::milliseconds timeout = std::chrono::milliseconds(500),
			std::function<void()> onComplete = {}) = 0;

		virtual bool isTLS() const = 0;
		virtual bool needsGracefulDisconnect() const = 0;
		virtual bool isNormalDisconnect(const boost::system::error_code& ec) const = 0;

		bool isConnected() const;
		void setConnected(bool connected);
		uint32_t id() const;
		void setId(uint32_t id);

		bool isAuthenticated() const;
		void setAuthenticated(bool value);

		// Per-session outbound queue (accessed only on the server I/O thread)
		// Returns true if the queue was empty before pushing (caller should start asyncWriteMessage)
		bool enqueueOutMessage(std::shared_ptr<Message> message);
		std::shared_ptr<Message> frontOutMessage() const;
		// Pops the front message and returns true if more messages remain in the queue
		bool popFrontOutMessage();
		void clearOutMessages();

	protected:
		uint32_t m_id = SERVER;
		std::atomic<bool> m_connected{ false };

	private:
		bool m_authenticated = false;
		std::deque<std::shared_ptr<Message>> m_outMessages;
	};
}
