#pragma once
#include <cstdint>
#include <chrono>
#include <memory>
#include <thread>
#include <mutex>
#include <optional>
#include <string>
#include <boost/asio.hpp>
#include <boost/asio/ts/buffer.hpp>
#include <boost/asio/ts/internet.hpp>

#include "ISession.hpp"
#include "Message.hpp"
#include "ThreadSafeQueue.hpp"
#include "TLSConfig.hpp"
#include "Utility.hpp"
#include "WebSocketConfig.hpp"

namespace net
{
	using ClientMessageQueue = ThreadSafeQueue<Message>;

	class TCPClient
	{
	public:
		TCPClient(
			std::string ipAddress,
			uint16_t port,
			std::optional<TLSClientConfig> tlsConfig = std::nullopt,
			std::optional<WebSocketClientConfig> wsConfig = std::nullopt);
		TCPClient(const TCPClient&) = delete;
		TCPClient& operator=(const TCPClient&) = delete;
		virtual ~TCPClient();
		// Runs the TCP client in a new thread and connects to the server (asynchronous),
		// can be called again to reconnect when the connection was lost
		void connectToServer(); 
		void stop();
		bool isTLSEnabled() const;
		bool isWebSocketEnabled() const;
		/// Set the default maximum allowed body size for incoming messages (bytes)
		void setMaxMessageBodySize(uint32_t maxBodySize);
		/// Override the maximum allowed body size for a specific message type (bytes)
		template <typename MessageType>
		void setMaxMessageBodySize(MessageType messageType, uint32_t maxBodySize)
		{
			static_assert(std::is_integral_v<MessageType> || std::is_enum_v<MessageType>,
				"Message type must be an integral or an enum");
			m_messageSizeLimits.setMaxBodySize(static_cast<uint32_t>(messageType), maxBodySize);
		}
		size_t getMessageCount() const;
		std::shared_ptr<Message> getFirstMessage();
		std::shared_ptr<Message> getAndRemoveFirstMessage();
		void popFrontMessage();
		void sendMessage(std::shared_ptr<Message> message);
		bool isConnected() const;

	private:
		void connect();
		void connectTo(const tcp::resolver::results_type& endpoints, std::shared_ptr<ISession> session);
		void performHandshake(std::shared_ptr<ISession> session, uint64_t connectionID);
		void onConnected(std::shared_ptr<ISession> session);
		void disconnect();
		void readMessage(std::shared_ptr<ISession> session);
		void sendMessage();
		void pushSystemMessage(net::SystemMessages messageType);
		void stopImpl();
		// True as long as an async operation started with the given connection ID still belongs to the current connection
		bool isCurrentConnectionID(uint64_t connectionID) const;

		static constexpr auto HandshakeTimeout = std::chrono::seconds(5);
		std::string m_ip;
		std::thread m_thread;
		uint16_t m_port;
		std::optional<WebSocketClientConfig> m_wsConfig;
		MessageSizeLimits m_messageSizeLimits;
		std::unique_ptr<boost::asio::ssl::context> m_sslContext; // Declared before m_context so it outlives all SSL sessions
		boost::asio::io_context m_context;
		mutable std::mutex m_sessionMutex;
		// Synchronizes connectToServer() / stop() so that the io thread can only be joined once
		std::mutex m_lifecycleMutex;
		std::shared_ptr<ISession> m_session;
		uint64_t m_connectionID = 0;
		bool m_writeInFlight = false; // True while an async_write owns the queue front, so the front is written exactly once.
		ClientMessageQueue m_inMessages;
		ClientMessageQueue m_outMessages;
	};
}
