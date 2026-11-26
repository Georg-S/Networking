#include "TCPClient.hpp"

#include <future>
#include <iostream>

using namespace net;

net::TCPClient::TCPClient(std::string ipAddress, uint16_t port, std::optional<TLSClientConfig> tlsConfig)
	: m_ip(std::move(ipAddress))
	, m_port(port)
{
	if (tlsConfig)
		m_sslContext = createClientSSLContext(*tlsConfig);
}

net::TCPClient::~TCPClient()
{
	stop();
}

void net::TCPClient::connectToServer()
{
	std::scoped_lock lock(m_lifecycleMutex);
	stopImpl();
	m_context.restart();
	connect();
	m_thread = std::thread([this]() {m_context.run(); });
}

void net::TCPClient::stop()
{
	std::scoped_lock lock(m_lifecycleMutex);
	stopImpl();
}

bool net::TCPClient::isTLSEnabled() const
{
	return m_sslContext != nullptr;
}

void net::TCPClient::setMaxMessageBodySize(uint32_t maxBodySize)
{
	m_messageSizeLimits.setDefaultMaxBodySize(maxBodySize);
}

void net::TCPClient::stopImpl()
{
	std::shared_ptr<Session> activeSession;
	{
		std::scoped_lock lock(m_sessionMutex);
		activeSession = m_session;
	}
	if (activeSession && activeSession->isTLS() && m_thread.joinable())
	{
		auto shutdownDone = std::make_shared<std::promise<void>>();
		auto future = shutdownDone->get_future();
		boost::asio::post(m_context, [this, activeSession, shutdownDone]()
		{
			activeSession->asyncDisconnect(m_context, std::chrono::milliseconds(500), [shutdownDone]()
			{
				shutdownDone->set_value();
			});
		});
		future.wait_for(std::chrono::milliseconds(600));
	}

	m_context.stop();
	if (m_thread.joinable())
		m_thread.join();
	++m_connectionID;
	m_writeInFlight = false;
	disconnect();
	m_outMessages.clear();
	std::cout << "Client stopped" << std::endl;
}

bool net::TCPClient::isCurrentConnectionID(uint64_t connectionID) const
{
	// Safe unsynchronized read: the only writer is stopImpl(), which runs while the io thread is not executing
	return connectionID == m_connectionID;
}

size_t net::TCPClient::getMessageCount() const
{
	return m_inMessages.size();
}

std::shared_ptr<Message> net::TCPClient::getFirstMessage()
{
	return m_inMessages.front();
}

std::shared_ptr<Message> net::TCPClient::getAndRemoveFirstMessage()
{
	return m_inMessages.getAndRemoveFirstElement();
}

void net::TCPClient::popFrontMessage()
{
	m_inMessages.popFront();
}

void net::TCPClient::sendMessage(std::shared_ptr<Message> message)
{
	if (!message)
		return;

	auto size = m_outMessages.pushBack(std::move(message));
	if (size == 1)
		boost::asio::post(m_context, [this]() {sendMessage(); });
}

bool net::TCPClient::isConnected() const
{
	std::scoped_lock lock(m_sessionMutex);
	return m_session && m_session->isConnected();
}

void net::TCPClient::connect()
{
	auto session = m_sslContext
		? std::make_shared<Session>(tcp::socket(m_context), *m_sslContext)
		: std::make_shared<Session>(tcp::socket(m_context));
	auto resolver = std::make_shared<tcp::resolver>(m_context);
	const uint64_t connectionID = m_connectionID;

	resolver->async_resolve(m_ip, std::to_string(m_port),
		[this, resolver, session, connectionID](const boost::system::error_code& ec, const tcp::resolver::results_type& endpoints)
		{
			if (!isCurrentConnectionID(connectionID))
				return; // Stale completion from a previous connection

			if (ec)
			{
				std::cout << "Unable to resolve host (" << m_ip << "): " << ec.message() << std::endl;
				pushSystemMessage(UNABLE_TO_CONNECT);

				return;
			}

			connectTo(endpoints, session);
		});
}

void net::TCPClient::connectTo(const tcp::resolver::results_type& endpoints, std::shared_ptr<Session> session)
{
	if (!session)
		return;

	const auto connectionID = m_connectionID;
	boost::asio::async_connect(session->lowestLayer(), endpoints,
		[this, session, connectionID](boost::system::error_code ec, tcp::endpoint tcpEndpoint) mutable
		{
			if (!isCurrentConnectionID(connectionID))
				return; // Stale completion from a previous connection
			if (ec)
			{
				pushSystemMessage(UNABLE_TO_CONNECT);
				std::cout << "Connecting to server failed: " << std::endl << ec.message() << std::endl;

				return;
			}

			boost::system::error_code keepaliveEc;
			session->lowestLayer().set_option(boost::asio::socket_base::keep_alive(true), keepaliveEc);

			if (m_sslContext)
			{
				performTLSHandshake(std::move(session), connectionID);

				return;
			}

			std::cout << "Connected to server" << std::endl;
			onConnected(std::move(session));
		});
}

void net::TCPClient::performTLSHandshake(std::shared_ptr<Session> session, uint64_t connectionID)
{
	auto timer = std::make_shared<boost::asio::steady_timer>(m_context, TLSHandshakeTimeout);
	auto completed = std::make_shared<bool>(false);

	timer->async_wait([this, session, completed, connectionID](const boost::system::error_code& ec)
	{
		if (ec || *completed || !isCurrentConnectionID(connectionID))
			return;

		*completed = true;
		std::cout << "TLS handshake timed out" << std::endl;
		session->disconnect();
		pushSystemMessage(UNABLE_TO_CONNECT);
	});

	session->sslStream().async_handshake(boost::asio::ssl::stream_base::client,
		[this, session, timer, completed, connectionID](const boost::system::error_code& ec)
		{
			if (*completed || !isCurrentConnectionID(connectionID))
				return;

			*completed = true;
			timer->cancel();

			if (ec)
			{
				std::cout << "TLS handshake failed: " << formatTLSError(ec) << std::endl;
				session->disconnect();
				pushSystemMessage(UNABLE_TO_CONNECT);

				return;
			}

			std::cout << "Connected to server (TLS)" << std::endl;
			onConnected(session);
		});
}

void net::TCPClient::onConnected(std::shared_ptr<Session> session)
{
	session->setConnected(true);
	{
		std::scoped_lock lock(m_sessionMutex);
		m_session = session;
	}
	pushSystemMessage(NEW_CONNECTION);
	readHeader(std::move(session));
}

void net::TCPClient::disconnect()
{
	std::scoped_lock lock(m_sessionMutex);
	if (m_session)
	{
		m_session->disconnect(); // For now if we encounter an error while writing / reading a message ... disconnect
		pushSystemMessage(CONNECTION_CLOSED);
		m_session = nullptr;
	}
}

void net::TCPClient::readHeader(std::shared_ptr<Session> session)
{
	auto currentMessage = std::make_shared<Message>();
	const uint64_t connectionID = m_connectionID;
	session->asyncRead(boost::asio::buffer(&currentMessage->header, Message::headerSize()),
		[this, session, currentMessage, connectionID](boost::system::error_code ec, size_t bytesRead)
		{
			if (!isCurrentConnectionID(connectionID))
				return; // Stale completion from a previous connection
			if (ec)
			{
				if (!isNormalDisconnect(ec))
					std::cout << "Error reading message header ... closing session: " << formatTLSError(ec) << std::endl;
				disconnect();

				return;
			}
			const uint32_t maxBodySize = m_messageSizeLimits.getMaxBodySize(currentMessage->header.messageType);
			if (currentMessage->header.bodySize > maxBodySize)
			{
				std::cout << "Message body size (" << currentMessage->header.bodySize
					<< ") exceeds maximum allowed size (" << maxBodySize << ") ... closing session" << std::endl;
				disconnect();

				return;
			}
			currentMessage->resize();

			readBody(session, currentMessage);
		}
	);
}

void net::TCPClient::readBody(std::shared_ptr<Session> session, std::shared_ptr<Message> unfinishedMessage)
{
	const uint64_t connectionID = m_connectionID;
	session->asyncRead(boost::asio::buffer(unfinishedMessage->getBodyStart(), unfinishedMessage->bodySize()),
		[this, session, unfinishedMessage, connectionID](boost::system::error_code ec, size_t bytesRead)
		{
			if (!isCurrentConnectionID(connectionID))
				return; // Stale completion from a previous connection
			if (ec)
			{
				if (!isNormalDisconnect(ec))
					std::cout << "Error reading message body ... closing session: " << formatTLSError(ec) << std::endl;
				disconnect();

				return;
			}
			m_inMessages.pushBack(unfinishedMessage);
			readHeader(session);
		});
}

void net::TCPClient::sendMessage()
{
	auto message = m_outMessages.front();

	std::shared_ptr<Session> session;
	uint64_t connectionID = 0;
	{
		std::scoped_lock lock(m_sessionMutex);
		if (m_writeInFlight)
			return; // The queue front is already being written, its completion handler continues the queue
		session = m_session;
		connectionID = m_connectionID;
		if (session && message)
			m_writeInFlight = true;
	}
	if (!session)
	{
		m_outMessages.clear();

		return;
	}
	if (!message)
		return; // Can happen when a stale posted invocation runs after stopImpl() cleared the queue

	session->asyncWrite(boost::asio::buffer(message->getMessageStart(), message->messageSize()),
		[this, session, message, connectionID](boost::system::error_code ec, std::size_t bytesWritten)
		{
			if (!isCurrentConnectionID(connectionID))
				return; // Stale completion from a previous connection, stopImpl() already cleared the queue
			m_writeInFlight = false;

			const auto newSize = m_outMessages.popFront();
			if (ec)
			{
				if (!isNormalDisconnect(ec))
					std::cout << "Error occured while writing message ... closing socket: " << formatTLSError(ec) << std::endl;
				m_outMessages.clear();
				disconnect();

				return;
			}
			//std::cout << "Sent " << bytesWritten << " bytes." << std::endl;

			if (newSize > 0)
				sendMessage();
		});
}

void net::TCPClient::pushSystemMessage(net::SystemMessages messageType)
{
	auto disconnectMessage = std::make_shared<ServerMessage>();
	disconnectMessage->header.messageType = messageType;
	m_inMessages.pushBack(disconnectMessage);
}
