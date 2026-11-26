#pragma once
#include <atomic>
#include <optional>
#include <memory>
#include <map>
#include <set>
#include <mutex>
#include <thread>
#include <chrono>
#include <boost/asio.hpp>
#include <boost/asio/ts/buffer.hpp>
#include <boost/asio/ts/internet.hpp>

#include "Message.hpp"
#include "Utility.hpp"
#include "TLSConfig.hpp"

namespace net
{
	using boost::asio::ip::tcp;

	class TCPServer
	{
	public:
		TCPServer(std::string ip, uint16_t port, uint32_t authenticationMessageMaxSize, std::optional<TLSServerConfig> tlsConfig = std::nullopt);
		TCPServer(const TCPServer&) = delete;
		TCPServer& operator=(const TCPServer&) = delete;
		virtual ~TCPServer();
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
		void postSendMessage();
		void sendMessage();
		void sendMessage(std::shared_ptr<Message> message, std::shared_ptr<ServerSession> session);
		void acceptConnection();
		void performTLSHandshake(std::shared_ptr<ServerSession> session);
		void removePendingHandshake(const std::shared_ptr<ServerSession>& session);
		void registerSession(std::shared_ptr<ServerSession> session); // Caller must hold m_sessionMutex
		void readHeader(std::shared_ptr<ServerSession> session);
		void readBody(std::shared_ptr<ServerSession> session, std::shared_ptr<ServerMessage> unfinishedMessage);
		void disconnectSession(std::shared_ptr<ServerSession> session);
		bool isCurrentRunID(uint64_t runID) const;

		static constexpr uint32_t SessionStartId = 2;
		static constexpr auto TLSHandshakeTimeout = std::chrono::seconds(5);
		static constexpr auto DefaultAuthenticationTimeout = std::chrono::seconds(10);
		tcp::endpoint m_endpoint;
		mutable std::mutex m_sessionMutex;
		// Synchronizes start() / stop() so that the io thread can only be joined once
		std::mutex m_lifecycleMutex;
		std::unique_ptr<boost::asio::ssl::context> m_sslContext; // Declared before m_context so it outlives all SSL sessions
		boost::asio::io_context m_context;
		std::map<uint32_t, std::shared_ptr<ServerSession>> m_sessions;
		std::set<std::shared_ptr<ServerSession>> m_pendingHandshakes;
		std::unique_ptr<tcp::acceptor> m_acceptor;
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
		ThreadSafeQueue<Message> m_outMessages;
	};
}
