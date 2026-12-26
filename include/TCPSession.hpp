#pragma once
#include <variant>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/stream.hpp>

#include "ISession.hpp"

namespace net
{
	using SSLStream = boost::asio::ssl::stream<tcp::socket>;

	/// Stream-framed TCP / TLS 1.3 session implementing ISession.
	class TCPSession final : public ISession
	{
	public:
		TCPSession(tcp::socket socket, SessionRole role, uint32_t id = SERVER);
		TCPSession(tcp::socket socket, boost::asio::ssl::context& sslContext, SessionRole role, uint32_t id = SERVER);
		~TCPSession() override;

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
		SSLStream& sslStream();

		SessionRole m_role;
		std::variant<tcp::socket, SSLStream> m_stream;
	};
}
