#include "TCPServer.hpp"

#include <algorithm>
#include <iostream>

net::TCPServer::TCPServer(std::string ip, uint16_t port, uint32_t authenticationMessageMaxSize, std::optional<TLSServerConfig> tlsConfig)
{
	m_messageSizeLimits.setMaxBodySize(SystemMessages::AUTHENTICATION, authenticationMessageMaxSize);

	if (tlsConfig)
		m_sslContext = createServerSSLContext(*tlsConfig);

	boost::system::error_code ec;
	const auto address = boost::asio::ip::make_address(ip, ec);
	// On failure make_address returns the unspecified address (0.0.0.0) which would silently listen on all interfaces
	if (ec)
		throw std::invalid_argument("Invalid ip address (" + ip + ") error: " + ec.message());

	m_endpoint = tcp::endpoint(address, port);
}

net::TCPServer::~TCPServer()
{
	stop();
}

void net::TCPServer::start()
{
	std::scoped_lock lock(m_lifecycleMutex);
	if (m_thread.joinable())
		return; // Already running

	m_context.restart();
	// Throws boost::system::system_error if the endpoint can't be opened / bound (e.g. port already in use)
	m_acceptor = std::make_unique<tcp::acceptor>(m_context, m_endpoint);
	acceptConnection();
	m_thread = std::thread([this]() {m_context.run(); });
}

void net::TCPServer::stop()
{
	std::scoped_lock lock(m_lifecycleMutex);
	m_context.stop();
	if (m_thread.joinable())
		m_thread.join();

	++m_runID;

	if (m_acceptor)
	{
		boost::system::error_code ec;
		m_acceptor->close(ec);
		m_acceptor.reset();
	}

	{
		std::scoped_lock lock(m_sessionMutex);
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
	return m_sslContext != nullptr;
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
	}
	);
}

void net::TCPServer::disconnectClient(uint32_t id)
{
	std::scoped_lock lock(m_sessionMutex);
	if (m_sessions.count(id))
		disconnectSession(m_sessions[id]);
}

bool net::TCPServer::isAuthenticated(uint32_t id) const
{
	std::scoped_lock lock(m_sessionMutex);
	if (m_sessions.count(id))
		return m_sessions.at(id)->isAuthenticated();

	return false;
}

void net::TCPServer::setAuthenticated(uint32_t id, bool value)
{
	std::scoped_lock lock(m_sessionMutex);
	if (m_sessions.count(id))
		m_sessions[id]->setAuthenticated(value);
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

	std::shared_ptr<ServerSession> session;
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

void net::TCPServer::writeNextMessage(std::shared_ptr<ServerSession> session)
{
	auto message = session->frontOutMessage();
	if (!message || !session->isConnected())
	{
		session->clearOutMessages();

		return;
	}

	const uint64_t runID = m_runID.load();
	session->asyncWrite(boost::asio::buffer(message->getMessageStart(), message->messageSize()),
		[this, session, message, runID](boost::system::error_code ec, std::size_t bytesWritten)
	{
		if (!isCurrentRunID(runID))
			return; // Stale completion from a previous server run

		if (ec)
		{
			if (!isNormalDisconnect(ec))
				std::cout << "Error occured while writing message ... closing session: " << formatTLSError(ec) << std::endl;
			session->clearOutMessages();
			disconnectSession(session);

			return;
		}

		if (session->popFrontOutMessage())
			writeNextMessage(session);
	});
}

void net::TCPServer::acceptConnection()
{
	const uint64_t runID = m_runID.load();
	m_acceptor->async_accept(
		[this, runID](boost::system::error_code ec, tcp::socket socket)
	{
		if (!isCurrentRunID(runID))
			return; // Stale completion from a previous server run

		if (ec)
		{
			std::cout << "Connection failed with error code: " << std::endl << ec.message() << std::endl;
			acceptConnection();

			return;
		}

		std::shared_ptr<ServerSession> tlsSession;
		{
			std::scoped_lock lock(m_sessionMutex);
			const size_t activeConnections = m_sessions.size() + m_pendingHandshakes.size();
			if (m_maxAllowedConnections && (activeConnections >= *m_maxAllowedConnections))
			{
				std::cout << "Connection denied, because maximum size of allowed clients is reached" << std::endl;
				boost::system::error_code closeEc;
				socket.close(closeEc);
				acceptConnection(); // Still allow further connections, because a client might disconnect and someone else can take its place

				return;
			}

			boost::system::error_code keepaliveEc;
			socket.set_option(boost::asio::socket_base::keep_alive(true), keepaliveEc);

			if (m_sslContext)
			{
				tlsSession = std::make_shared<ServerSession>(std::move(socket), *m_sslContext, 0);
				m_pendingHandshakes.insert(tlsSession);
			}
			else
			{
				auto newSession = std::make_shared<ServerSession>(std::move(socket), 0);
				registerSession(std::move(newSession));
			}
		}

		if (tlsSession)
			performTLSHandshake(std::move(tlsSession));

		acceptConnection();
	});
}

void net::TCPServer::performTLSHandshake(std::shared_ptr<ServerSession> session)
{
	const uint64_t runID = m_runID.load();
	auto timer = std::make_shared<boost::asio::steady_timer>(m_context, TLSHandshakeTimeout);
	auto completed = std::make_shared<bool>(false);

	timer->async_wait([this, session, completed, runID](const boost::system::error_code& ec)
	{
		if (ec || *completed || !isCurrentRunID(runID))
			return;

		*completed = true;
		std::cout << "TLS handshake timed out ... closing connection" << std::endl;
		session->disconnect();
		removePendingHandshake(session);
	});

	session->sslStream().async_handshake(boost::asio::ssl::stream_base::server,
		[this, session, timer, completed, runID](const boost::system::error_code& ec)
		{
			if (*completed || !isCurrentRunID(runID))
				return;

			*completed = true;
			timer->cancel();

			if (ec)
			{
				std::cout << "TLS handshake failed ... closing connection: " << formatTLSError(ec) << std::endl;
				session->disconnect();
				removePendingHandshake(session);

				return;
			}

			std::scoped_lock lock(m_sessionMutex);
			m_pendingHandshakes.erase(session);
			registerSession(session);
		});
}

void net::TCPServer::removePendingHandshake(const std::shared_ptr<ServerSession>& session)
{
	std::scoped_lock lock(m_sessionMutex);
	m_pendingHandshakes.erase(session);
}

void net::TCPServer::registerSession(std::shared_ptr<ServerSession> session)
{
	const uint32_t sessionId = m_sessionId;
	session->setId(sessionId);

	std::cout << sessionId << " connected to server" << std::endl;
	m_sessions[sessionId] = session;
	readHeader(session);

	if (m_authenticationTimeout)
	{
		const uint64_t runID = m_runID.load();
		auto timer = std::make_shared<boost::asio::steady_timer>(m_context, *m_authenticationTimeout);
		std::weak_ptr<ServerSession> weakSession = session;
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

void net::TCPServer::readHeader(std::shared_ptr<ServerSession> session)
{
	auto currentMessage = std::make_shared<ServerMessage>();
	const uint64_t runID = m_runID.load();
	session->asyncRead(boost::asio::buffer(&currentMessage->header, Message::headerSize()),
		[this, session, currentMessage, runID](boost::system::error_code ec, size_t bytesRead)
	{
		if (!isCurrentRunID(runID))
			return; // Stale completion from a previous server run

		if (ec)
		{
			if (!isNormalDisconnect(ec))
				std::cout << "Error reading message header ... closing session: " << formatTLSError(ec) << std::endl;
			disconnectSession(session);

			return;
		}

		if (!isAuthenticated(session->id()) && currentMessage->header.messageType != SystemMessages::AUTHENTICATION)
		{
			std::cout << "Unauthenticated session received a non-authentication message ... closing session" << std::endl;
			disconnectSession(session);

			return;
		}

		const uint32_t maxBodySize = m_messageSizeLimits.getMaxBodySize(currentMessage->header.messageType);
		if (currentMessage->header.bodySize > maxBodySize)
		{
			std::cout << "Message body size (" << currentMessage->header.bodySize
				<< ") exceeds maximum allowed size (" << maxBodySize << ") ... closing session" << std::endl;
			disconnectSession(session);

			return;
		}

		currentMessage->resize();
		currentMessage->fromID = session->id();

		readBody(session, currentMessage);
	}
	);
}

void net::TCPServer::readBody(std::shared_ptr<ServerSession> session, std::shared_ptr<ServerMessage> unfinishedMessage)
{
	const uint64_t runID = m_runID.load();
	session->asyncRead(boost::asio::buffer(unfinishedMessage->getBodyStart(), unfinishedMessage->bodySize()),
		[this, session, unfinishedMessage, runID](boost::system::error_code ec, size_t bytesRead)
	{
		if (!isCurrentRunID(runID))
			return; // Stale completion from a previous server run

		if (ec)
		{
			if (!isNormalDisconnect(ec))
				std::cout << "Error reading message body ... closing session: " << formatTLSError(ec) << std::endl;
			disconnectSession(session);

			return;
		}
		m_inMessages.pushBack(unfinishedMessage);

		readHeader(session);
	});
}

void net::TCPServer::disconnectSession(std::shared_ptr<ServerSession> session)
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

		if (session->isTLS() && session->isConnected())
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
