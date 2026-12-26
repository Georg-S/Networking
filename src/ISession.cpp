#include "ISession.hpp"

net::ISession::ISession(uint32_t id)
	: m_id(id)
{
}

void net::ISession::disconnect()
{
	m_connected.store(false);
	auto& socket = lowestLayer();
	if (socket.is_open())
	{
		boost::system::error_code ec;
		socket.close(ec);
	}
}

bool net::ISession::isConnected() const
{
	return m_connected.load();
}

void net::ISession::setConnected(bool connected)
{
	m_connected.store(connected);
}

uint32_t net::ISession::id() const
{
	return m_id;
}

void net::ISession::setId(uint32_t id)
{
	m_id = id;
}

bool net::ISession::isAuthenticated() const
{
	return m_authenticated;
}

void net::ISession::setAuthenticated(bool value)
{
	m_authenticated = value;
}

bool net::ISession::enqueueOutMessage(std::shared_ptr<Message> message)
{
	const bool wasEmpty = m_outMessages.empty();
	m_outMessages.emplace_back(std::move(message));

	return wasEmpty;
}

std::shared_ptr<net::Message> net::ISession::frontOutMessage() const
{
	if (m_outMessages.empty())
		return nullptr;

	return m_outMessages.front();
}

bool net::ISession::popFrontOutMessage()
{
	if (!m_outMessages.empty())
		m_outMessages.pop_front();

	return !m_outMessages.empty();
}

void net::ISession::clearOutMessages()
{
	m_outMessages.clear();
}
