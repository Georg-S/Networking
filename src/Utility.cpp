#include "Utility.hpp"

using namespace net;

net::Session::Session(tcp::socket socket, uint32_t id)
	: m_id(id)
	, m_stream(std::in_place_type<tcp::socket>, std::move(socket))
{
}

net::Session::Session(tcp::socket socket, boost::asio::ssl::context& sslContext, uint32_t id)
	: m_id(id)
	, m_stream(std::in_place_type<SSLStream>, std::move(socket), sslContext)
{
}

net::Session::~Session()
{
	disconnect();
}

void net::Session::disconnect()
{
	auto& socket = lowestLayer();
	if (socket.is_open())
	{
		boost::system::error_code ec;
		socket.close(ec);
	}
}

bool net::Session::isConnected() const
{
	return lowestLayer().is_open();
}

bool net::Session::isTls() const
{
	return std::holds_alternative<SSLStream>(m_stream);
}

uint32_t net::Session::id() const
{
	return m_id;
}

void net::Session::setId(uint32_t id)
{
	m_id = id;
}

tcp::socket& net::Session::lowestLayer()
{
	return const_cast<tcp::socket&>(std::as_const(*this).lowestLayer());
}

const tcp::socket& net::Session::lowestLayer() const
{
	if (auto* ssl = std::get_if<SSLStream>(&m_stream))
		return ssl->next_layer();

	return std::get<tcp::socket>(m_stream);
}

SSLStream& net::Session::sslStream()
{
	return std::get<SSLStream>(m_stream);
}

bool net::ServerSession::isAuthenticated() const 
{
	return m_authenticated;
}

void net::ServerSession::setAuthenticated(bool value) 
{
	m_authenticated = value;
}