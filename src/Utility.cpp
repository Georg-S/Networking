#include "Utility.hpp"

using namespace net;

net::Session::Session(tcp::socket socket, uint32_t id)
	: m_id(id)
	, m_stream(std::in_place_type<tcp::socket>, std::move(socket))
	, m_connected(lowestLayer().is_open())
{
}

net::Session::Session(tcp::socket socket, boost::asio::ssl::context& sslContext, uint32_t id)
	: m_id(id)
	, m_stream(std::in_place_type<SSLStream>, std::move(socket), sslContext)
	, m_connected(lowestLayer().is_open())
{
}

net::Session::~Session()
{
	disconnect();
}

void net::Session::disconnect()
{
	m_connected.store(false);
	auto& socket = lowestLayer();
	if (socket.is_open())
	{
		boost::system::error_code ec;
		socket.close(ec);
	}
}

void net::Session::asyncDisconnect(
	boost::asio::io_context& context,
	std::chrono::milliseconds timeout,
	std::function<void()> onComplete)
{
	if (!isTls() || !m_connected.exchange(false))
	{
		disconnect();
		if (onComplete)
			onComplete();

		return;
	}

	auto self = shared_from_this();
	auto timer = std::make_shared<boost::asio::steady_timer>(context, timeout);
	auto finished = std::make_shared<bool>(false);
	auto finish = [self, timer, finished, onComplete = std::move(onComplete)]()
	{
		if (*finished)
			return;

		*finished = true;
		timer->cancel();
		self->disconnect();
		if (onComplete)
			onComplete();
	};

	timer->async_wait([finish](const boost::system::error_code& ec)
	{
		if (!ec)
			finish();
	});

	sslStream().async_shutdown([finish](const boost::system::error_code&)
	{
		finish();
	});
}

bool net::Session::isConnected() const
{
	return m_connected.load();
}

void net::Session::setConnected(bool connected)
{
	m_connected.store(connected);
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

bool net::ServerSession::enqueueOutMessage(std::shared_ptr<Message> message)
{
	const bool wasEmpty = m_outMessages.empty();
	m_outMessages.emplace_back(std::move(message));

	return wasEmpty;
}

std::shared_ptr<Message> net::ServerSession::frontOutMessage() const
{
	if (m_outMessages.empty())
		return nullptr;

	return m_outMessages.front();
}

bool net::ServerSession::popFrontOutMessage()
{
	if (!m_outMessages.empty())
		m_outMessages.pop_front();

	return !m_outMessages.empty();
}

void net::ServerSession::clearOutMessages()
{
	m_outMessages.clear();
}

void net::MessageSizeLimits::setDefaultMaxBodySize(uint32_t maxBodySize)
{
	std::scoped_lock lock(m_mutex);
	m_defaultMaxBodySize = maxBodySize;
}

void net::MessageSizeLimits::setMaxBodySize(uint32_t messageType, uint32_t maxBodySize)
{
	std::scoped_lock lock(m_mutex);
	m_overrides[messageType] = maxBodySize;
}

uint32_t net::MessageSizeLimits::getMaxBodySize(uint32_t messageType) const
{
	std::scoped_lock lock(m_mutex);
	if (auto it = m_overrides.find(messageType); it != m_overrides.end())
		return it->second;

	return m_defaultMaxBodySize;
}