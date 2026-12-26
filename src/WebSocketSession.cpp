#include "WebSocketSession.hpp"

#include <iostream>
#include <string_view>
#include <utility>
#include <variant>
#include <boost/asio/buffer.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/websocket.hpp>
#include <boost/beast/websocket/ssl.hpp>

#include "TLSConfig.hpp"

static std::string_view stripQueryString(std::string_view target)
{
	const size_t queryPos = target.find('?');
	if (queryPos != std::string_view::npos)
		return target.substr(0, queryPos);

	return target;
}

namespace net
{
	using SSLStream = boost::asio::ssl::stream<tcp::socket>;
	using WSStream = boost::beast::websocket::stream<tcp::socket>;
	using WSSStream = boost::beast::websocket::stream<SSLStream>;

	struct WebSocketSession::Impl
	{
		SessionRole role;
		std::string hostHeader;
		std::string targetPath;
		std::variant<WSStream, WSSStream> stream;
		boost::beast::flat_buffer readBuffer;

		Impl(tcp::socket socket, SessionRole r, std::string host, std::string path, uint32_t maxFrameBodySize)
			: role(r)
			, hostHeader(std::move(host))
			, targetPath(std::move(path))
			, stream(std::in_place_type<WSStream>, std::move(socket))
		{
			configure(maxFrameBodySize);
		}

		Impl(
			tcp::socket socket,
			boost::asio::ssl::context& sslContext,
			SessionRole r,
			std::string host,
			std::string path,
			uint32_t maxFrameBodySize)
			: role(r)
			, hostHeader(std::move(host))
			, targetPath(std::move(path))
			, stream(std::in_place_type<WSSStream>, std::move(socket), sslContext)
		{
			configure(maxFrameBodySize);
		}

		void configure(uint32_t maxFrameBodySize)
		{
			const uint64_t maxMessageBytes = static_cast<uint64_t>(maxFrameBodySize) + Message::headerSize();
			std::visit([maxMessageBytes](auto& ws)
			{
				ws.binary(true);
				ws.read_message_max(maxMessageBytes);
			}, stream);
		}

		void sendHTTPRejectAndFinish(
			std::shared_ptr<WebSocketSession> self,
			unsigned httpVersion,
			bool isUpgrade,
			std::function<void(const boost::system::error_code&)> finish)
		{
			namespace http = boost::beast::http;
			auto res = std::make_shared<http::response<http::string_body>>(
				isUpgrade ? http::status::not_found : http::status::bad_request,
				httpVersion);
			res->set(http::field::content_type, "text/plain");
			res->keep_alive(false);
			res->body() = isUpgrade ? "Not Found\n" : "WebSocket Upgrade Required\n";
			res->prepare_payload();

			std::visit([&](auto& ws)
			{
				http::async_write(ws.next_layer(), *res,
					[self, res, finish](const boost::system::error_code&, std::size_t)
					{
						finish(boost::beast::websocket::error::upgrade_declined);
					});
			}, stream);
		}

		void acceptUpgradeRequest(
			std::shared_ptr<WebSocketSession> self,
			std::shared_ptr<boost::beast::http::request<boost::beast::http::string_body>> req,
			std::function<void(const boost::system::error_code&)> finish)
		{
			readBuffer.consume(readBuffer.size());
			std::visit([&](auto& ws)
			{
				ws.async_accept(*req, [self, req, finish](const boost::system::error_code& acceptEc)
				{
					finish(acceptEc);
				});
			}, stream);
		}

		void startWebSocketHandshake(
			std::shared_ptr<WebSocketSession> self,
			std::shared_ptr<bool> completed,
			std::function<void(const boost::system::error_code&)> finish)
		{
			if (*completed)
				return;

			if (role == SessionRole::Client)
			{
				std::visit([&](auto& ws)
				{
					ws.async_handshake(hostHeader, targetPath,
						[self, finish](const boost::system::error_code& ec)
						{
							finish(ec);
						});
				}, stream);

				return;
			}

			if (targetPath.empty())
			{
				std::visit([&](auto& ws)
				{
					ws.async_accept([self, finish](const boost::system::error_code& ec)
					{
						finish(ec);
					});
				}, stream);

				return;
			}

			namespace http = boost::beast::http;
			auto req = std::make_shared<http::request<http::string_body>>();
			std::visit([&](auto& ws)
			{
				http::async_read(ws.next_layer(), readBuffer, *req,
					[this, self, req, completed, finish](const boost::system::error_code& readEc, std::size_t)
					{
						if (*completed)
							return;

						if (readEc)
						{
							finish(readEc);

							return;
						}

						const std::string_view rawTarget(req->target().data(), req->target().size());
						const bool isUpgrade = boost::beast::websocket::is_upgrade(*req);
						const bool pathMatches = stripQueryString(rawTarget) == targetPath;

						if (!isUpgrade || !pathMatches)
						{
							sendHTTPRejectAndFinish(self, req->version(), isUpgrade, finish);

							return;
						}

						acceptUpgradeRequest(self, req, finish);
					});
			}, stream);
		}
	};
}

net::WebSocketSession::WebSocketSession(
	tcp::socket socket,
	const WebSocketServerConfig& config,
	uint32_t maxFrameBodySize,
	uint32_t id)
	: ISession(id)
	, m_impl(std::make_unique<Impl>(std::move(socket), SessionRole::Server, std::string{}, config.targetPath, maxFrameBodySize))
{
	m_connected.store(lowestLayer().is_open());
}

net::WebSocketSession::WebSocketSession(
	tcp::socket socket,
	boost::asio::ssl::context& sslContext,
	const WebSocketServerConfig& config,
	uint32_t maxFrameBodySize,
	uint32_t id)
	: ISession(id)
	, m_impl(std::make_unique<Impl>(std::move(socket), sslContext, SessionRole::Server, std::string{}, config.targetPath, maxFrameBodySize))
{
	m_connected.store(lowestLayer().is_open());
}

net::WebSocketSession::WebSocketSession(
	tcp::socket socket,
	std::string hostHeader,
	const WebSocketClientConfig& config,
	uint32_t maxFrameBodySize)
	: ISession(SERVER)
	, m_impl(std::make_unique<Impl>(
		std::move(socket),
		SessionRole::Client,
		std::move(hostHeader),
		config.targetPath.empty() ? std::string("/") : config.targetPath,
		maxFrameBodySize))
{
	m_connected.store(lowestLayer().is_open());
}

net::WebSocketSession::WebSocketSession(
	tcp::socket socket,
	boost::asio::ssl::context& sslContext,
	std::string hostHeader,
	const WebSocketClientConfig& config,
	uint32_t maxFrameBodySize)
	: ISession(SERVER)
	, m_impl(std::make_unique<Impl>(
		std::move(socket),
		sslContext,
		SessionRole::Client,
		std::move(hostHeader),
		config.targetPath.empty() ? std::string("/") : config.targetPath,
		maxFrameBodySize))
{
	m_connected.store(lowestLayer().is_open());
}

net::WebSocketSession::~WebSocketSession()
{
	disconnect();
}

net::tcp::socket& net::WebSocketSession::lowestLayer()
{
	return const_cast<tcp::socket&>(std::as_const(*this).lowestLayer());
}

const net::tcp::socket& net::WebSocketSession::lowestLayer() const
{
	return std::visit([](const auto& ws) -> const tcp::socket&
	{
		return boost::beast::get_lowest_layer(ws);
	}, m_impl->stream);
}

bool net::WebSocketSession::needsHandshake() const
{
	return true;
}

void net::WebSocketSession::asyncHandshake(
	boost::asio::io_context& context,
	std::chrono::milliseconds timeout,
	CompletionHandler handler)
{
	auto self = std::static_pointer_cast<WebSocketSession>(shared_from_this());
	auto timer = std::make_shared<boost::asio::steady_timer>(context, timeout);
	auto completed = std::make_shared<bool>(false);
	auto sharedHandler = std::make_shared<CompletionHandler>(std::move(handler));

	std::function<void(const boost::system::error_code&)> finish =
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
	};

	timer->async_wait([finish](const boost::system::error_code& ec)
	{
		if (!ec)
			finish(boost::asio::error::timed_out);
	});

	if (!isTLS())
	{
		m_impl->startWebSocketHandshake(self, completed, finish);

		return;
	}

	const auto tlsRole = (m_impl->role == SessionRole::Server)
		? boost::asio::ssl::stream_base::server
		: boost::asio::ssl::stream_base::client;

	std::get<WSSStream>(m_impl->stream).next_layer().async_handshake(tlsRole,
		[self, completed, finish](const boost::system::error_code& ec)
		{
			if (*completed)
				return;

			if (ec)
			{
				finish(ec);

				return;
			}

			self->m_impl->startWebSocketHandshake(self, completed, finish);
		});
}

void net::WebSocketSession::asyncReadMessage(
	std::shared_ptr<Message> targetMessage,
	HeaderValidator validator,
	ReadMessageHandler handler)
{
	auto self = std::static_pointer_cast<WebSocketSession>(shared_from_this());
	m_impl->readBuffer.consume(m_impl->readBuffer.size());

	std::visit([&](auto& ws)
	{
		ws.async_read(m_impl->readBuffer,
			[self, targetMessage = std::move(targetMessage), validator = std::move(validator), handler = std::move(handler)]
			(const boost::system::error_code& ec, std::size_t) mutable
			{
				if (ec)
				{
					handler(ec, false);

					return;
				}

				auto& buf = self->m_impl->readBuffer;
				const bool gotBinary = std::visit([](const auto& innerWs) { return innerWs.got_binary(); }, self->m_impl->stream);
				if (!gotBinary)
				{
					std::cout << "WebSocket received non-binary frame ... closing session" << std::endl;
					buf.consume(buf.size());
					handler({}, true);

					return;
				}

				if (buf.size() < Message::headerSize())
				{
					std::cout << "WebSocket frame smaller than message header ... closing session" << std::endl;
					buf.consume(buf.size());
					handler({}, true);

					return;
				}

				boost::asio::buffer_copy(
					boost::asio::buffer(&targetMessage->header, Message::headerSize()),
					buf.data());

				if (validator && !validator(targetMessage->header))
				{
					buf.consume(buf.size());
					handler({}, true);

					return;
				}

				const uint64_t expectedFrameSize = static_cast<uint64_t>(Message::headerSize()) + targetMessage->header.bodySize;
				if (buf.size() != expectedFrameSize)
				{
					std::cout << "WebSocket frame size (" << buf.size()
						<< ") does not match header (" << expectedFrameSize << ") ... closing session" << std::endl;
					buf.consume(buf.size());
					handler({}, true);

					return;
				}

				targetMessage->resize();
				if (targetMessage->bodySize() > 0)
				{
					buf.consume(Message::headerSize());
					boost::asio::buffer_copy(
						boost::asio::buffer(targetMessage->getBodyStart(), targetMessage->bodySize()),
						buf.data());
				}

				buf.consume(buf.size());
				handler({}, false);
			});
	}, m_impl->stream);
}

void net::WebSocketSession::asyncWriteMessage(
	std::shared_ptr<Message> message,
	CompletionHandler handler)
{
	auto self = shared_from_this();
	auto writeBuf = boost::asio::buffer(message->getMessageStart(), message->messageSize());

	std::visit([&](auto& ws)
	{
		ws.async_write(writeBuf,
			[self, message = std::move(message), handler = std::move(handler)]
			(const boost::system::error_code& ec, std::size_t)
			{
				handler(ec);
			});
	}, m_impl->stream);
}

void net::WebSocketSession::disconnect()
{
	m_connected.store(false);
	auto& socket = lowestLayer();
	if (socket.is_open())
	{
		boost::system::error_code ec;
		socket.close(ec);
	}
}

void net::WebSocketSession::asyncDisconnect(
	boost::asio::io_context& context,
	std::chrono::milliseconds timeout,
	std::function<void()> onComplete)
{
	const bool wsOpen = std::visit([](const auto& ws) { return ws.is_open(); }, m_impl->stream);
	if (!m_connected.exchange(false) || !wsOpen)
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

	std::visit([&](auto& ws)
	{
		ws.async_close(boost::beast::websocket::close_code::normal,
			[finish](const boost::system::error_code&)
			{
				finish();
			});
	}, m_impl->stream);
}

bool net::WebSocketSession::isTLS() const
{
	return std::holds_alternative<WSSStream>(m_impl->stream);
}

bool net::WebSocketSession::needsGracefulDisconnect() const
{
	return true;
}

bool net::WebSocketSession::isNormalDisconnect(const boost::system::error_code& ec) const
{
	return net::isNormalDisconnect(ec) || ec == boost::beast::websocket::error::closed;
}
