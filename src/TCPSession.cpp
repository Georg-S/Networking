#include "TCPSession.hpp"

#include <utility>
#include <boost/asio/read.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>

#include "TLSConfig.hpp"

net::TCPSession::TCPSession(tcp::socket socket, SessionRole role, uint32_t id)
	: ISession(id)
	, m_role(role)
	, m_stream(std::in_place_type<tcp::socket>, std::move(socket))
{
	m_connected.store(lowestLayer().is_open());
}

net::TCPSession::TCPSession(tcp::socket socket, boost::asio::ssl::context& sslContext, SessionRole role, uint32_t id)
	: ISession(id)
	, m_role(role)
	, m_stream(std::in_place_type<SSLStream>, std::move(socket), sslContext)
{
	m_connected.store(lowestLayer().is_open());
}

net::TCPSession::~TCPSession()
{
	disconnect();
}

net::tcp::socket& net::TCPSession::lowestLayer()
{
	return const_cast<tcp::socket&>(std::as_const(*this).lowestLayer());
}

const net::tcp::socket& net::TCPSession::lowestLayer() const
{
	if (auto* ssl = std::get_if<SSLStream>(&m_stream))
		return ssl->next_layer();

	return std::get<tcp::socket>(m_stream);
}

bool net::TCPSession::needsHandshake() const
{
	return isTLS();
}

void net::TCPSession::asyncHandshake(
	boost::asio::io_context& context,
	std::chrono::milliseconds timeout,
	CompletionHandler handler)
{
	if (!isTLS())
	{
		handler({});

		return;
	}

	auto self = shared_from_this();
	auto timer = std::make_shared<boost::asio::steady_timer>(context, timeout);
	auto completed = std::make_shared<bool>(false);
	auto sharedHandler = std::make_shared<CompletionHandler>(std::move(handler));

	timer->async_wait([self, completed, sharedHandler](const boost::system::error_code& ec)
	{
		if (ec || *completed)
			return;

		*completed = true;
		self->disconnect();
		if (*sharedHandler)
			(*sharedHandler)(boost::asio::error::timed_out);
	});

	const auto handshakeType = (m_role == SessionRole::Server)
		? boost::asio::ssl::stream_base::server
		: boost::asio::ssl::stream_base::client;

	sslStream().async_handshake(handshakeType,
		[self, timer, completed, sharedHandler](const boost::system::error_code& ec)
		{
			if (*completed)
				return;

			*completed = true;
			timer->cancel();

			if (ec)
				self->disconnect();

			if (*sharedHandler)
				(*sharedHandler)(ec);
		});
}

void net::TCPSession::asyncReadMessage(
	std::shared_ptr<Message> targetMessage,
	HeaderValidator validator,
	ReadMessageHandler handler)
{
	auto self = std::static_pointer_cast<TCPSession>(shared_from_this());
	auto headerBuf = boost::asio::buffer(&targetMessage->header, Message::headerSize());

	std::visit([&](auto& stream)
	{
		boost::asio::async_read(stream, headerBuf,
			[self, targetMessage = std::move(targetMessage), validator = std::move(validator), handler = std::move(handler)]
			(const boost::system::error_code& ec, std::size_t) mutable
			{
				if (ec)
				{
					handler(ec, false);

					return;
				}

				if (validator && !validator(targetMessage->header))
				{
					handler({}, true);

					return;
				}

				targetMessage->resize();
				if (targetMessage->bodySize() == 0)
				{
					handler({}, false);

					return;
				}

				auto bodyBuf = boost::asio::buffer(targetMessage->getBodyStart(), targetMessage->bodySize());
				std::visit([&](auto& innerStream)
				{
					boost::asio::async_read(innerStream, bodyBuf,
						[self, targetMessage = std::move(targetMessage), handler = std::move(handler)]
						(const boost::system::error_code& bodyEc, std::size_t) mutable
						{
							handler(bodyEc, false);
						});
				}, self->m_stream);
			});
	}, m_stream);
}

void net::TCPSession::asyncWriteMessage(
	std::shared_ptr<Message> message,
	CompletionHandler handler)
{
	auto self = shared_from_this();
	auto writeBuf = boost::asio::buffer(message->getMessageStart(), message->messageSize());

	std::visit([&](auto& stream)
	{
		boost::asio::async_write(stream, writeBuf,
			[self, message = std::move(message), handler = std::move(handler)]
			(const boost::system::error_code& ec, std::size_t)
			{
				handler(ec);
			});
	}, m_stream);
}

void net::TCPSession::disconnect()
{
	m_connected.store(false);
	auto& socket = lowestLayer();
	if (socket.is_open())
	{
		boost::system::error_code ec;
		socket.close(ec);
	}
}

void net::TCPSession::asyncDisconnect(
	boost::asio::io_context& context,
	std::chrono::milliseconds timeout,
	std::function<void()> onComplete)
{
	if (!isTLS() || !m_connected.exchange(false))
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

bool net::TCPSession::isTLS() const
{
	return std::holds_alternative<SSLStream>(m_stream);
}

bool net::TCPSession::needsGracefulDisconnect() const
{
	return isTLS();
}

bool net::TCPSession::isNormalDisconnect(const boost::system::error_code& ec) const
{
	return net::isNormalDisconnect(ec);
}

net::SSLStream& net::TCPSession::sslStream()
{
	return std::get<SSLStream>(m_stream);
}
