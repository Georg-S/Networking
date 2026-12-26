#include "TCPServer.hpp"

#include <algorithm>
#include <iostream>
#include <stdexcept>

#include "TCPSession.hpp"
#include "WebSocketSession.hpp"

net::TCPServer::TCPServer(uint32_t authenticationMessageMaxSize)
{
	m_messageSizeLimits.setMaxBodySize(SystemMessages::AUTHENTICATION, authenticationMessageMaxSize);
}

net::TCPServer::TCPServer(std::string ip, uint16_t port, uint32_t authenticationMessageMaxSize, std::optional<TLSServerConfig> tlsConfig)
	: TCPServer(authenticationMessageMaxSize)
{
	addTCPListener(std::move(ip), port, std::move(tlsConfig));
}

net::TCPServer::~TCPServer()
{
	stop();
}

void net::TCPServer::addTCPListener(std::string ip, uint16_t port, std::optional<TLSServerConfig> tlsConfig)
{
	addListener(std::move(ip), port, TransportProtocol::TCP, std::move(tlsConfig), {});
}

void net::TCPServer::addWebSocketListener(
	std::string ip,
	uint16_t port,
	std::optional<TLSServerConfig> tlsConfig,
	WebSocketServerConfig wsConfig)
{
	addListener(std::move(ip), port, TransportProtocol::WebSocket, std::move(tlsConfig), std::move(wsConfig));
}

void net::TCPServer::addListener(
	std::string ip,
	uint16_t port,
	TransportProtocol protocol,
	std::optional<TLSServerConfig> tlsConfig,
	WebSocketServerConfig wsConfig)
{
	std::scoped_lock lock(m_lifecycleMutex);
	if (m_thread.joinable())
		throw std::logic_error("Cannot add listener while TCPServer is running");

	boost::system::error_code ec;
	const auto address = boost::asio::ip::make_address(ip, ec);
	// On failure make_address returns the unspecified address (0.0.0.0) which would silently listen on all interfaces
	if (ec)
		throw std::invalid_argument("Invalid ip address (" + ip + ") error: " + ec.message());

	auto listener = std::make_unique<Listener>();
	listener->endpoint = tcp::endpoint(address, port);
	listener->protocol = protocol;
	listener->wsConfig = std::move(wsConfig);

	if (tlsConfig)
	{
		m_sslContexts.push_back(createServerSSLContext(*tlsConfig));
		listener->sslContext = m_sslContexts.back().get();
	}

	m_listeners.push_back(std::move(listener));
}

void net::TCPServer::closeAndResetAcceptors()
{
	for (auto& listener : m_listeners)
	{
		if (listener->acceptor)
		{
			boost::system::error_code ec;
			listener->acceptor->close(ec);
			listener->acceptor.reset();
		}
	}
}

void net::TCPServer::start()
{
	std::scoped_lock lock(m_lifecycleMutex);
	if (m_thread.joinable())
		return; // Already running

	if (m_listeners.empty())
		throw std::logic_error("TCPServer has no listeners configured");

	m_context.restart();
	try
	{
		// Throws boost::system::system_error if any endpoint can't be opened / bound (e.g. port already in use)
		for (auto& listener : m_listeners)
			listener->acceptor = std::make_unique<tcp::acceptor>(m_context, listener->endpoint);
	}
	catch (...)
	{
		closeAndResetAcceptors();
		throw;
	}

	for (auto& listener : m_listeners)
		acceptConnection(*listener);

	m_thread = std::thread([this]() { m_context.run(); });
}

void net::TCPServer::stop()
{
	std::scoped_lock lock(m_lifecycleMutex);
	m_context.stop();
	if (m_thread.joinable())
		m_thread.join();

	++m_runID;
	closeAndResetAcceptors();

	{
		std::scoped_lock sessionLock(m_sessionMutex);
		for (auto& [id, session] : m_sessions)
			session->disconnect();
		m_sessions.clear();
		for (auto& session : m_pendingHandshakes)
			session->disconnect();
		m_pendingHandshakes.clear();
	}

	std::cout << "Server stopped" << std::endl;
}

bool net::TCPServer::isCurrentRunID(uint64_t runID) const
{
	return runID == m_runID.load();
}

bool net::TCPServer::isTLSEnabled() const
{
	std::scoped_lock lock(m_lifecycleMutex);

	return !m_sslContexts.empty();
}

void net::TCPServer::setMaxAllowedConnections(std::optional<uint32_t> maxAllowedConnections)
{
	std::scoped_lock lock(m_sessionMutex);
	m_maxAllowedConnections = maxAllowedConnections;
}

void net::TCPServer::setMaxMessageBodySize(uint32_t maxBodySize)
{
	m_messageSizeLimits.setDefaultMaxBodySize(maxBodySize);
}

void net::TCPServer::setAuthenticationTimeout(std::optional<std::chrono::milliseconds> timeout)
{
	std::scoped_lock lock(m_sessionMutex);
	m_authenticationTimeout = timeout;
}

size_t net::TCPServer::getCountOfConnectedClients() const
{
	std::scoped_lock lock(m_sessionMutex);

	return m_sessions.size();
}

std::shared_ptr<net::ServerMessage> net::TCPServer::getAndRemoveFirstMessage()
{
	return m_inMessages.getAndRemoveFirstElement();
}

void net::TCPServer::sendMessage(std::shared_ptr<Message> message)
{
	if (!message)
		return;

	const uint64_t runID = m_runID.load();
	boost::asio::post(m_context, [this, runID, message = std::move(message)]() mutable
	{
		if (!isCurrentRunID(runID))
			return;

		enqueueMessage(std::move(message));
	});
}

void net::TCPServer::broadcastMessage(std::shared_ptr<Message> message, std::initializer_list<uint32_t> ignoreIDs)
{
	if (!message)
		return;

	const uint64_t runID = m_runID.load();
	boost::asio::post(m_context, [this, runID, ignoreIDs = std::vector<uint32_t>(ignoreIDs), message = std::move(message)]()
	{
		if (!isCurrentRunID(runID))
			return;

		for (auto& [id, session] : m_sessions)
		{
			bool ignoreMessage = false;
			for (auto reference : ignoreIDs)
			{
				if (reference == session->id())
				{
					ignoreMessage = true;
					break;
				}
			}
			if (ignoreMessage)
				continue;

			auto newMessage = std::make_shared<Message>(*message);
			newMessage->setToID(session->id());
			if (session->enqueueOutMessage(std::move(newMessage)))
				writeNextMessage(session);
		}
	});
}

void net::TCPServer::disconnectClient(uint32_t id)
{
	std::scoped_lock lock(m_sessionMutex);
	if (auto it = m_sessions.find(id); it != m_sessions.end())
		disconnectSession(it->second);
}

bool net::TCPServer::isAuthenticated(uint32_t id) const
{
	std::scoped_lock lock(m_sessionMutex);
	if (auto it = m_sessions.find(id); it != m_sessions.end())
		return it->second->isAuthenticated();

	return false;
}

void net::TCPServer::setAuthenticated(uint32_t id, bool value)
{
	std::scoped_lock lock(m_sessionMutex);
	if (auto it = m_sessions.find(id); it != m_sessions.end())
		it->second->setAuthenticated(value);
}

void net::TCPServer::enqueueMessage(std::shared_ptr<Message> message)
{
	if (!message)
		return;

	if (message->header.toID == SERVER)
	{
		std::cout << "Message sent from server to server ... do nothing" << std::endl;

		return;
	}

	std::shared_ptr<ISession> session;
	{
		std::scoped_lock lock(m_sessionMutex);
		auto iter = m_sessions.find(message->header.toID);
		if (iter != m_sessions.end())
			session = iter->second;
	}
	if (!session)
	{
		std::cout << "Message could not be sent, client not found " << std::endl;

		return;
	}

	if (session->enqueueOutMessage(std::move(message)))
		writeNextMessage(std::move(session));
}

void net::TCPServer::writeNextMessage(std::shared_ptr<ISession> session)
{
	auto message = session->frontOutMessage();
	if (!message || !session->isConnected())
	{
		session->clearOutMessages();

		return;
	}

	const uint64_t runID = m_runID.load();
	session->asyncWriteMessage(message,
		[this, session, runID](const boost::system::error_code& ec)
	{
		if (!isCurrentRunID(runID))
			return; // Stale completion from a previous server run

		if (ec)
		{
			if (!session->isNormalDisconnect(ec))
				std::cout << "Error occurred while writing message ... closing session: " << formatTLSError(ec) << std::endl;
			session->clearOutMessages();
			disconnectSession(session);

			return;
		}

		if (session->popFrontOutMessage())
			writeNextMessage(session);
	});
}

std::shared_ptr<net::ISession> net::TCPServer::createSessionForListener(const Listener& listener, tcp::socket socket)
{
	if (listener.protocol == TransportProtocol::WebSocket)
	{
		const uint32_t maxBodySize = m_messageSizeLimits.getMaxConfiguredBodySize();
		if (listener.sslContext)
			return std::make_shared<WebSocketSession>(std::move(socket), *listener.sslContext, listener.wsConfig, maxBodySize);

		return std::make_shared<WebSocketSession>(std::move(socket), listener.wsConfig, maxBodySize);
	}

	if (listener.sslContext)
		return std::make_shared<TCPSession>(std::move(socket), *listener.sslContext, SessionRole::Server);

	return std::make_shared<TCPSession>(std::move(socket), SessionRole::Server);
}

void net::TCPServer::acceptConnection(Listener& listener)
{
	const uint64_t runID = m_runID.load();
	listener.acceptor->async_accept(
		[this, &listener, runID](boost::system::error_code ec, tcp::socket socket)
	{
		if (!isCurrentRunID(runID))
			return; // Stale completion from a previous server run

		if (ec)
		{
			std::cout << "Connection failed with error code: " << std::endl << ec.message() << std::endl;
			acceptConnection(listener);

			return;
		}

		std::shared_ptr<ISession> pendingSession;
		{
			std::scoped_lock lock(m_sessionMutex);
			const size_t activeConnections = m_sessions.size() + m_pendingHandshakes.size();
			if (m_maxAllowedConnections && (activeConnections >= *m_maxAllowedConnections))
			{
				std::cout << "Connection denied, because maximum size of allowed clients is reached" << std::endl;
				boost::system::error_code closeEc;
				socket.close(closeEc);
				acceptConnection(listener); // Still allow further connections, because a client might disconnect and someone else can take its place

				return;
			}

			boost::system::error_code keepaliveEc;
			socket.set_option(boost::asio::socket_base::keep_alive(true), keepaliveEc);

			std::shared_ptr<ISession> newSession = createSessionForListener(listener, std::move(socket));

			if (newSession->needsHandshake())
			{
				pendingSession = std::move(newSession);
				m_pendingHandshakes.insert(pendingSession);
			}
			else
			{
				registerSession(std::move(newSession));
			}
		}

		if (pendingSession)
			performHandshake(std::move(pendingSession));

		acceptConnection(listener);
	});
}

void net::TCPServer::performHandshake(std::shared_ptr<ISession> session)
{
	const uint64_t runID = m_runID.load();
	session->asyncHandshake(m_context, HandshakeTimeout,
		[this, session, runID](const boost::system::error_code& ec)
		{
			if (!isCurrentRunID(runID))
				return;

			if (ec)
			{
				if (ec == boost::asio::error::timed_out)
					std::cout << "Handshake timed out ... closing connection" << std::endl;
				else
					std::cout << "Handshake failed ... closing connection: " << formatTLSError(ec) << std::endl;
				session->disconnect();
				removePendingHandshake(session);

				return;
			}

			std::scoped_lock lock(m_sessionMutex);
			m_pendingHandshakes.erase(session);
			registerSession(session);
		});
}

void net::TCPServer::removePendingHandshake(const std::shared_ptr<ISession>& session)
{
	std::scoped_lock lock(m_sessionMutex);
	m_pendingHandshakes.erase(session);
}

void net::TCPServer::registerSession(std::shared_ptr<ISession> session)
{
	const uint32_t sessionId = m_sessionId;
	session->setId(sessionId);

	std::cout << sessionId << " connected to server" << std::endl;
	m_sessions[sessionId] = session;
	readMessage(session);

	if (m_authenticationTimeout)
	{
		const uint64_t runID = m_runID.load();
		auto timer = std::make_shared<boost::asio::steady_timer>(m_context, *m_authenticationTimeout);
		std::weak_ptr<ISession> weakSession = session;
		timer->async_wait([this, weakSession, timer, runID](const boost::system::error_code& ec)
		{
			if (ec || !isCurrentRunID(runID))
				return;

			auto lockedSession = weakSession.lock();
			if (!lockedSession || !lockedSession->isConnected() || isAuthenticated(lockedSession->id()))
				return;

			std::cout << "Session " << lockedSession->id() << " authentication timed out ... closing session" << std::endl;
			disconnectSession(lockedSession);
		});
	}

	// Create and emplace a message so the user of the server knows, when a client has connected
	auto message = std::make_shared<ServerMessage>();
	message->header.messageType = NEW_CONNECTION;
	message->header.toID = sessionId;
	message->fromID = sessionId;
	m_inMessages.pushBack(message);

	do
	{
		// Skip reserved DestinationIDs (SERVER = 0, BROADCAST = 1) on uint32_t wrap-around
		++m_sessionId;
		m_sessionId = std::max(m_sessionId, SessionStartId);
	}
	while (m_sessions.count(m_sessionId));
}

void net::TCPServer::readMessage(std::shared_ptr<ISession> session)
{
	auto currentMessage = std::make_shared<ServerMessage>();
	const uint64_t runID = m_runID.load();
	const uint32_t sessionId = session->id();

	auto validator = [this, sessionId](const Message::Header& header) -> bool
	{
		if (!isAuthenticated(sessionId) && header.messageType != SystemMessages::AUTHENTICATION)
		{
			std::cout << "Unauthenticated session received a non-authentication message ... closing session" << std::endl;

			return false;
		}

		const uint32_t maxBodySize = m_messageSizeLimits.getMaxBodySize(header.messageType);
		if (header.bodySize > maxBodySize)
		{
			std::cout << "Message body size (" << header.bodySize
				<< ") exceeds maximum allowed size (" << maxBodySize << ") ... closing session" << std::endl;

			return false;
		}

		return true;
	};

	session->asyncReadMessage(currentMessage, std::move(validator),
		[this, session, currentMessage, runID](const boost::system::error_code& ec, bool rejectedByValidator)
	{
		if (!isCurrentRunID(runID))
			return; // Stale completion from a previous server run

		if (rejectedByValidator)
		{
			disconnectSession(session);

			return;
		}

		if (ec)
		{
			if (!session->isNormalDisconnect(ec))
				std::cout << "Error reading message ... closing session: " << formatTLSError(ec) << std::endl;
			disconnectSession(session);

			return;
		}

		currentMessage->fromID = session->id();
		m_inMessages.pushBack(currentMessage);
		readMessage(session);
	});
}

void net::TCPServer::disconnectSession(std::shared_ptr<ISession> session)
{
	const uint64_t runID = m_runID.load();
	boost::asio::post(m_context, [this, session, runID]()
	{
		if (!isCurrentRunID(runID))
			return;

		bool wasRegistered = false;
		uint32_t sessionId = 0;
		{
			std::scoped_lock lock(m_sessionMutex);
			session->setAuthenticated(false); // Probably not needed to set it here, but better be safe than sorry
			if (auto it = m_sessions.find(session->id()); it != m_sessions.end() && it->second == session)
			{
				sessionId = it->first;
				m_sessions.erase(it);
				wasRegistered = true;
			}
		}

		if (session->needsGracefulDisconnect() && session->isConnected())
			session->asyncDisconnect(m_context);
		else
			session->disconnect();

		if (wasRegistered)
		{
			// Create and emplace a message so the server application knows when a client has disconnected
			auto message = std::make_shared<ServerMessage>();
			message->header.messageType = CONNECTION_CLOSED;
			message->header.toID = sessionId;
			message->fromID = sessionId;
			m_inMessages.pushBack(message);
		}
	});
}
