#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <boost/asio/ssl/context.hpp>

#include "ISession.hpp"
#include "WebSocketConfig.hpp"

namespace net
{
	/// Message-framed WebSocket (ws:// and wss://) session implementing ISession.
	/// Boost.Beast types are hidden behind Impl so public headers remain lightweight.
	class WebSocketSession final : public ISession
	{
	public:
		// Server-side constructors (socket already accepted)
		WebSocketSession(
			tcp::socket socket,
			const WebSocketServerConfig& config,
			uint32_t maxFrameBodySize,
			uint32_t id = 0);
		WebSocketSession(
			tcp::socket socket,
			boost::asio::ssl::context& sslContext,
			const WebSocketServerConfig& config,
			uint32_t maxFrameBodySize,
			uint32_t id = 0);

		// Client-side constructors (socket not yet connected)
		WebSocketSession(
			tcp::socket socket,
			std::string hostHeader,
			const WebSocketClientConfig& config,
			uint32_t maxFrameBodySize);
		WebSocketSession(
			tcp::socket socket,
			boost::asio::ssl::context& sslContext,
			std::string hostHeader,
			const WebSocketClientConfig& config,
			uint32_t maxFrameBodySize);

		~WebSocketSession() override;

		tcp::socket& lowestLayer() override;
		const tcp::socket& lowestLayer() const override;

		bool needsHandshake() const override;
		void asyncHandshake(
			boost::asio::io_context& context,
			std::chrono::milliseconds timeout,
			CompletionHandler handler) override;

		void asyncReadMessage(
			std::shared_ptr<Message> targetMessage,
			HeaderValidator validator,
			ReadMessageHandler handler) override;

		void asyncWriteMessage(
			std::shared_ptr<Message> message,
			CompletionHandler handler) override;

		void disconnect() override;
		void asyncDisconnect(
			boost::asio::io_context& context,
			std::chrono::milliseconds timeout = std::chrono::milliseconds(500),
			std::function<void()> onComplete = {}) override;

		bool isTLS() const override;
		bool needsGracefulDisconnect() const override;
		bool isNormalDisconnect(const boost::system::error_code& ec) const override;

	private:
		struct Impl;
		std::unique_ptr<Impl> m_impl;
	};
}
