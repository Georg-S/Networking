#pragma once
#include <atomic>
#include <optional>
#include <memory>
#include <map>
#include <set>
#include <string>
#include <mutex>
#include <thread>
#include <chrono>
#include <vector>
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
	using boost::asio::ip::tcp;

	enum class TransportProtocol
	{
		TCP,
		WebSocket
	};

	class TCPServer
	{
	public:
		explicit TCPServer(uint32_t authenticationMessageMaxSize);
		TCPServer(std::string ip, uint16_t port, uint32_t authenticationMessageMaxSize, std::optional<TLSServerConfig> tlsConfig = std::nullopt);
		TCPServer(const TCPServer&) = delete;
		TCPServer& operator=(const TCPServer&) = delete;
		virtual ~TCPServer();
		/// Adds a TCP (plain or TLS) listener. Must be called while the server is stopped.
		void addTCPListener(std::string ip, uint16_t port, std::optional<TLSServerConfig> tlsConfig = std::nullopt);
		/// Adds a WebSocket (ws:// or wss://) listener. Must be called while the server is stopped.
		void addWebSocketListener(
			std::string ip,
			uint16_t port,
			std::optional<TLSServerConfig> tlsConfig = std::nullopt,
			WebSocketServerConfig wsConfig = {});
		void start();
		void stop();
		bool isTLSEnabled() const;
		/// Set the maximum allowed connections / client, nullopt = no limit
		void setMaxAllowedConnections(std::optional<uint32_t> maxAllowedConnections);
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
		/// Set timeout for unauthenticated sessions, nullopt = no timeout
		void setAuthenticationTimeout(std::optional<std::chrono::milliseconds> timeout);
		size_t getCountOfConnectedClients() const;
		std::shared_ptr<ServerMessage> getAndRemoveFirstMessage();
		void sendMessage(std::shared_ptr<Message> message);
		void broadcastMessage(std::shared_ptr<Message> message, std::initializer_list<uint32_t> ignoreIDs = {});
		void disconnectClient(uint32_t id);
		bool isAuthenticated(uint32_t id) const;
		void setAuthenticated(uint32_t id, bool value);

	private:
		struct Listener
		{
			tcp::endpoint endpoint;
			TransportProtocol protocol = TransportProtocol::TCP;
			boost::asio::ssl::context* sslContext = nullptr; // Non-owning; owned by m_sslContexts
			WebSocketServerConfig wsConfig;
			std::unique_ptr<tcp::acceptor> acceptor;
		};

		void addListener(
			std::string ip,
			uint16_t port,
			TransportProtocol protocol,
			std::optional<TLSServerConfig> tlsConfig,
			WebSocketServerConfig wsConfig);
		void closeAndResetAcceptors();
		std::shared_ptr<ISession> createSessionForListener(const Listener& listener, tcp::socket socket);
		void enqueueMessage(std::shared_ptr<Message> message);
		void writeNextMessage(std::shared_ptr<ISession> session);
		void acceptConnection(Listener& listener);
		void performHandshake(std::shared_ptr<ISession> session);
		void removePendingHandshake(const std::shared_ptr<ISession>& session);
		void registerSession(std::shared_ptr<ISession> session); // Caller must hold m_sessionMutex
		void readMessage(std::shared_ptr<ISession> session);
		void disconnectSession(std::shared_ptr<ISession> session);
		bool isCurrentRunID(uint64_t runID) const;

		static constexpr uint32_t SessionStartId = 2;
		static constexpr auto HandshakeTimeout = std::chrono::seconds(5);
		static constexpr auto DefaultAuthenticationTimeout = std::chrono::seconds(10);
		mutable std::mutex m_sessionMutex;
		// Synchronizes start() / stop() / add*Listener() so that the io thread can only be joined once
		std::mutex m_lifecycleMutex;
		std::vector<std::unique_ptr<boost::asio::ssl::context>> m_sslContexts; // Declared before m_context so contexts outlive all SSL sessions
		boost::asio::io_context m_context;
		std::vector<std::unique_ptr<Listener>> m_listeners;
		std::map<uint32_t, std::shared_ptr<ISession>> m_sessions;
		std::set<std::shared_ptr<ISession>> m_pendingHandshakes;
		std::thread m_thread;
		std::atomic<uint64_t> m_runID{ 0 };
		uint32_t m_sessionId = SessionStartId;
		/*
		If the client is actually connected to the internet,
		there will be random port sniffers trying to connect to the server.
		Therefore we need to move a part of the authentication into this lib 
		and only authentication messages are allowed until the client is authenticated
		*/
		MessageSizeLimits m_messageSizeLimits;
		std::optional<std::chrono::milliseconds> m_authenticationTimeout = DefaultAuthenticationTimeout;
		std::optional<uint32_t> m_maxAllowedConnections;
		ThreadSafeQueue<ServerMessage> m_inMessages;
	};
}
