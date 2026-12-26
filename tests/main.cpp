#define DOCTEST_CONFIG_IMPLEMENT
#include "doctest.h"

#include <chrono>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "Certificate.hpp"
#include "TCPClient.hpp"
#include "TCPServer.hpp"

namespace
{
	enum TestMessageType : uint32_t
	{
		ECHO = net::SYSTEM_MESSAGES_END,
		BROADCAST_MSG,
		PING
	};
}

static constexpr uint16_t kDefaultPort = 45123;
static constexpr auto kTimeout = std::chrono::seconds(5);
static constexpr auto kPollInterval = std::chrono::milliseconds(5);

static const test::TempCertBundle& getCertBundle()
{
	static const test::TempCertBundle certs;

	return certs;
}

static std::shared_ptr<net::ServerMessage> waitForServerMessage(
	net::TCPServer& server,
	std::chrono::milliseconds timeout = kTimeout)
{
	const auto deadline = std::chrono::steady_clock::now() + timeout;
	while (std::chrono::steady_clock::now() < deadline)
	{
		if (auto msg = server.getAndRemoveFirstMessage())
			return msg;
		std::this_thread::sleep_for(kPollInterval);
	}

	return nullptr;
}

static std::shared_ptr<net::Message> waitForClientMessage(
	net::TCPClient& client,
	std::chrono::milliseconds timeout = kTimeout)
{
	const auto deadline = std::chrono::steady_clock::now() + timeout;
	while (std::chrono::steady_clock::now() < deadline)
	{
		if (auto msg = client.getAndRemoveFirstMessage())
			return msg;
		std::this_thread::sleep_for(kPollInterval);
	}

	return nullptr;
}

static uint32_t connectAndAuthenticate(
	net::TCPServer& server,
	net::TCPClient& client,
	const std::string& token)
{
	client.connectToServer();

	auto clientConn = waitForClientMessage(client);
	REQUIRE(clientConn != nullptr);
	CHECK(clientConn->header.messageType == net::NEW_CONNECTION);
	CHECK(client.isConnected());

	auto serverConn = waitForServerMessage(server);
	REQUIRE(serverConn != nullptr);
	CHECK(serverConn->header.messageType == net::NEW_CONNECTION);
	const uint32_t clientId = serverConn->fromID;

	net::DataBuffer authBuf;
	authBuf.addDataToBuffer(token);
	client.sendMessage(std::make_shared<net::Message>(net::SERVER, net::AUTHENTICATION, authBuf));

	auto authMsg = waitForServerMessage(server);
	REQUIRE(authMsg != nullptr);
	CHECK(authMsg->header.messageType == net::AUTHENTICATION);
	CHECK(authMsg->fromID == clientId);

	auto receivedBuf = authMsg->getBodyAsDataBuffer();
	std::string receivedToken;
	receivedBuf.getDataFromBuffer(&receivedToken);
	CHECK(receivedToken == token);

	server.setAuthenticated(clientId, true);
	CHECK(server.isAuthenticated(clientId));

	return clientId;
}

static void runEchoBroadcastAndReconnect(
	uint16_t port,
	std::optional<net::TLSServerConfig> serverTLS,
	std::optional<net::TLSClientConfig> clientTLS,
	std::optional<net::WebSocketServerConfig> serverWS = std::nullopt,
	std::optional<net::WebSocketClientConfig> clientWS = std::nullopt)
{
	net::TCPServer server(1024);
	if (serverWS)
		server.addWebSocketListener("127.0.0.1", port, std::move(serverTLS), std::move(*serverWS));
	else
		server.addTCPListener("127.0.0.1", port, std::move(serverTLS));
	server.start();

	net::TCPClient clientA("127.0.0.1", port, clientTLS, clientWS);
	net::TCPClient clientB("127.0.0.1", port, clientTLS, clientWS);

	const uint32_t idA = connectAndAuthenticate(server, clientA, "token-A");
	const uint32_t idB = connectAndAuthenticate(server, clientB, "token-B");
	CHECK(idA != idB);
	CHECK(server.getCountOfConnectedClients() == 2);

	// 1) Round-trip echo with DataBuffer payload
	{
		net::DataBuffer payload;
		payload.addDataToBuffer(std::string("hello networking"));
		payload.addDataToBuffer(uint32_t{ 42 });
		clientA.sendMessage(std::make_shared<net::Message>(net::SERVER, ECHO, payload));

		auto serverMsg = waitForServerMessage(server);
		REQUIRE(serverMsg != nullptr);
		CHECK(serverMsg->header.messageType == ECHO);
		CHECK(serverMsg->fromID == idA);

		auto reply = std::make_shared<net::Message>(idA, ECHO, serverMsg->getBodyAsDataBuffer());
		server.sendMessage(reply);

		auto clientReply = waitForClientMessage(clientA);
		REQUIRE(clientReply != nullptr);
		CHECK(clientReply->header.messageType == ECHO);

		auto replyBuf = clientReply->getBodyAsDataBuffer();
		std::string text;
		uint32_t number = 0;
		replyBuf.getDataFromBuffer(&text);
		replyBuf.getDataFromBuffer(&number);
		CHECK(text == "hello networking");
		CHECK(number == 42);
	}

	// 2) Broadcast with temporary initializer_list ignoreIDs
	{
		net::DataBuffer bcastBuf;
		bcastBuf.addDataToBuffer(std::string("broadcast-payload"));
		server.broadcastMessage(std::make_shared<net::Message>(net::BROADCAST, BROADCAST_MSG, bcastBuf), { idA });

		auto msgB = waitForClientMessage(clientB);
		REQUIRE(msgB != nullptr);
		CHECK(msgB->header.messageType == BROADCAST_MSG);

		auto bufB = msgB->getBodyAsDataBuffer();
		std::string textB;
		bufB.getDataFromBuffer(&textB);
		CHECK(textB == "broadcast-payload");

		// Direct PING to client A should arrive without a preceding broadcast
		server.sendMessage(std::make_shared<net::Message>(idA, PING));
		auto msgA = waitForClientMessage(clientA);
		REQUIRE(msgA != nullptr);
		CHECK(msgA->header.messageType == PING);
	}

	// 3) Interleaved burst of queued messages to both clients (exercises per-session out-queues)
	{
		constexpr uint32_t kBurstCount = 20;
		for (uint32_t i = 0; i < kBurstCount; ++i)
		{
			net::DataBuffer bufA;
			bufA.addDataToBuffer(i);
			server.sendMessage(std::make_shared<net::Message>(idA, ECHO, bufA));

			net::DataBuffer bufB;
			bufB.addDataToBuffer(i + 1000);
			server.sendMessage(std::make_shared<net::Message>(idB, ECHO, bufB));
		}

		for (uint32_t i = 0; i < kBurstCount; ++i)
		{
			auto mA = waitForClientMessage(clientA);
			REQUIRE(mA != nullptr);
			CHECK(mA->header.messageType == ECHO);
			uint32_t valA = 0;
			mA->getBodyAsDataBuffer().getDataFromBuffer(&valA);
			CHECK(valA == i);

			auto mB = waitForClientMessage(clientB);
			REQUIRE(mB != nullptr);
			CHECK(mB->header.messageType == ECHO);
			uint32_t valB = 0;
			mB->getBodyAsDataBuffer().getDataFromBuffer(&valB);
			CHECK(valB == i + 1000);
		}
	}

	// 4) Disconnect client A and verify both client and server notifications
	{
		clientA.stop();
		CHECK_FALSE(clientA.isConnected());

		auto clientClosedMsg = waitForClientMessage(clientA);
		REQUIRE(clientClosedMsg != nullptr);
		CHECK(clientClosedMsg->header.messageType == net::CONNECTION_CLOSED);

		auto closedMsg = waitForServerMessage(server);
		REQUIRE(closedMsg != nullptr);
		CHECK(closedMsg->header.messageType == net::CONNECTION_CLOSED);
		CHECK(closedMsg->fromID == idA);
		CHECK(server.getCountOfConnectedClients() == 1);
	}

	// 5) Reconnect client A, re-authenticate, and exchange one more message
	{
		const uint32_t newIdA = connectAndAuthenticate(server, clientA, "token-A-reconnect");
		CHECK(server.getCountOfConnectedClients() == 2);

		net::DataBuffer payload;
		payload.addDataToBuffer(std::string("after-reconnect"));
		clientA.sendMessage(std::make_shared<net::Message>(net::SERVER, ECHO, payload));

		auto serverMsg = waitForServerMessage(server);
		REQUIRE(serverMsg != nullptr);
		CHECK(serverMsg->header.messageType == ECHO);
		CHECK(serverMsg->fromID == newIdA);
		server.sendMessage(std::make_shared<net::Message>(newIdA, ECHO, serverMsg->getBodyAsDataBuffer()));

		auto clientReply = waitForClientMessage(clientA);
		REQUIRE(clientReply != nullptr);
		CHECK(clientReply->header.messageType == ECHO);

		auto replyBuf = clientReply->getBodyAsDataBuffer();
		std::string text;
		replyBuf.getDataFromBuffer(&text);
		CHECK(text == "after-reconnect");
	}

	// 6) Server-initiated disconnect of client B (exercises graceful shutdown from server side)
	{
		server.disconnectClient(idB);

		auto serverClosedMsg = waitForServerMessage(server);
		REQUIRE(serverClosedMsg != nullptr);
		CHECK(serverClosedMsg->header.messageType == net::CONNECTION_CLOSED);
		CHECK(serverClosedMsg->fromID == idB);

		auto clientClosedMsg = waitForClientMessage(clientB);
		REQUIRE(clientClosedMsg != nullptr);
		CHECK(clientClosedMsg->header.messageType == net::CONNECTION_CLOSED);
		CHECK(server.getCountOfConnectedClients() == 1);
	}

	clientA.stop();
	clientB.stop();
	server.stop();
}

static void runServerStopAndRestart(
	uint16_t port,
	std::optional<net::TLSServerConfig> serverTLS,
	std::optional<net::TLSClientConfig> clientTLS,
	std::optional<net::WebSocketServerConfig> serverWS = std::nullopt,
	std::optional<net::WebSocketClientConfig> clientWS = std::nullopt)
{
	net::TCPServer server(1024);
	if (serverWS)
		server.addWebSocketListener("127.0.0.1", port, std::move(serverTLS), std::move(*serverWS));
	else
		server.addTCPListener("127.0.0.1", port, std::move(serverTLS));
	server.start();

	net::TCPClient client("127.0.0.1", port, clientTLS, clientWS);

	// 1) Connect and echo on first run
	{
		const uint32_t id = connectAndAuthenticate(server, client, "run-1");
		net::DataBuffer payload;
		payload.addDataToBuffer(std::string("first-run"));
		client.sendMessage(std::make_shared<net::Message>(net::SERVER, ECHO, payload));

		auto srvMsg = waitForServerMessage(server);
		REQUIRE(srvMsg != nullptr);
		CHECK(srvMsg->header.messageType == ECHO);
		CHECK(srvMsg->fromID == id);
		server.sendMessage(std::make_shared<net::Message>(id, ECHO, srvMsg->getBodyAsDataBuffer()));

		auto reply = waitForClientMessage(client);
		REQUIRE(reply != nullptr);
		CHECK(reply->header.messageType == ECHO);
	}

	// 2) Stop server: client disconnects and port is closed
	server.stop();
	CHECK(server.getCountOfConnectedClients() == 0);
	auto closedMsg = waitForClientMessage(client);
	REQUIRE(closedMsg != nullptr);
	CHECK(closedMsg->header.messageType == net::CONNECTION_CLOSED);

	client.connectToServer();
	auto unableMsg = waitForClientMessage(client);
	REQUIRE(unableMsg != nullptr);
	CHECK(unableMsg->header.messageType == net::UNABLE_TO_CONNECT);

	// 3) Restart server and verify a new connection + echo works cleanly
	server.start();
	{
		const uint32_t id = connectAndAuthenticate(server, client, "run-2");
		net::DataBuffer payload;
		payload.addDataToBuffer(std::string("second-run"));
		client.sendMessage(std::make_shared<net::Message>(net::SERVER, ECHO, payload));

		auto srvMsg = waitForServerMessage(server);
		REQUIRE(srvMsg != nullptr);
		CHECK(srvMsg->header.messageType == ECHO);
		CHECK(srvMsg->fromID == id);
		server.sendMessage(std::make_shared<net::Message>(id, ECHO, srvMsg->getBodyAsDataBuffer()));

		auto reply = waitForClientMessage(client);
		REQUIRE(reply != nullptr);
		CHECK(reply->header.messageType == ECHO);

		auto buf = reply->getBodyAsDataBuffer();
		std::string text;
		buf.getDataFromBuffer(&text);
		CHECK(text == "second-run");
	}

	client.stop();
	server.stop();
}

TEST_CASE("DataBuffer round-trips empty and non-empty vectors")
{
	net::DataBuffer buf;
	const std::vector<uint32_t> emptyVec;
	const std::vector<uint32_t> values{ 1, 2, 3 };
	const std::vector<std::string> emptyStrings;
	buf.addDataToBuffer(emptyVec);
	buf.addDataToBuffer(values);
	buf.addDataToBuffer(emptyStrings);

	std::vector<uint32_t> outEmpty{ 99 };
	std::vector<uint32_t> outValues;
	std::vector<std::string> outStrings{ "stale" };
	buf.getDataFromBuffer(&outEmpty);
	buf.getDataFromBuffer(&outValues);
	buf.getDataFromBuffer(&outStrings);

	CHECK(outEmpty.empty());
	CHECK(outValues == values);
	CHECK(outStrings.empty());
}

TEST_CASE("Invalid server IP throws std::invalid_argument")
{
	CHECK_THROWS_AS(net::TCPServer("not-a-valid-ip", kDefaultPort, 1024), std::invalid_argument);
}

TEST_CASE("Missing TLS files throw std::runtime_error naming the path")
{
	SUBCASE("Server with missing certificate")
	{
		bool matchedPath = false;
		try
		{
			net::TLSServerConfig cfg{ "nonexistent_server.crt", "nonexistent_server.key" };
			net::TCPServer tlsServer("127.0.0.1", kDefaultPort, 1024, cfg);
			FAIL("Expected std::runtime_error");
		}
		catch (const std::runtime_error& ex)
		{
			matchedPath = std::string(ex.what()).find("nonexistent_server.crt") != std::string::npos;
		}
		CHECK(matchedPath);
	}

	SUBCASE("Client with missing CA certificate")
	{
		bool matchedPath = false;
		try
		{
			net::TLSClientConfig cfg{ "nonexistent_ca.crt" };
			net::TCPClient tlsClient("127.0.0.1", kDefaultPort, cfg);
			FAIL("Expected std::runtime_error");
		}
		catch (const std::runtime_error& ex)
		{
			matchedPath = std::string(ex.what()).find("nonexistent_ca.crt") != std::string::npos;
		}
		CHECK(matchedPath);
	}
}

TEST_CASE("Plain TCP echo, broadcast, burst, and reconnect")
{
	runEchoBroadcastAndReconnect(45124, std::nullopt, std::nullopt);
}

TEST_CASE("TLS echo, broadcast, burst, and reconnect")
{
	const auto& certs = getCertBundle();
	runEchoBroadcastAndReconnect(
		45125,
		net::TLSServerConfig{ certs.serverCert(), certs.serverKey() },
		net::TLSClientConfig{ certs.caCert() });
}

TEST_CASE("TLS rejects client trusting wrong CA")
{
	constexpr uint16_t kPort = 45126;
	const auto& certs = getCertBundle();

	net::TCPServer server("127.0.0.1", kPort, 1024, net::TLSServerConfig{ certs.serverCert(), certs.serverKey() });
	server.start();

	net::TCPClient client("127.0.0.1", kPort, net::TLSClientConfig{ certs.otherCACert() });
	client.connectToServer();

	auto msg = waitForClientMessage(client);
	REQUIRE(msg != nullptr);
	CHECK(msg->header.messageType == net::UNABLE_TO_CONNECT);
	CHECK_FALSE(client.isConnected());
	CHECK(server.getCountOfConnectedClients() == 0);

	client.stop();
	server.stop();
}

TEST_CASE("TLS rejects server certificate without serverAuth")
{
	constexpr uint16_t kPort = 45127;
	const auto& certs = getCertBundle();

	net::TCPServer server("127.0.0.1", kPort, 1024, net::TLSServerConfig{ certs.clientOnlyCert(), certs.clientOnlyKey() });
	server.start();

	net::TCPClient client("127.0.0.1", kPort, net::TLSClientConfig{ certs.caCert() });
	client.connectToServer();

	auto msg = waitForClientMessage(client);
	REQUIRE(msg != nullptr);
	CHECK(msg->header.messageType == net::UNABLE_TO_CONNECT);
	CHECK_FALSE(client.isConnected());
	CHECK(server.getCountOfConnectedClients() == 0);

	client.stop();
	server.stop();
}

TEST_CASE("TLS server rejects plain-TCP client")
{
	constexpr uint16_t kPort = 45128;
	const auto& certs = getCertBundle();

	net::TCPServer server("127.0.0.1", kPort, 1024, net::TLSServerConfig{ certs.serverCert(), certs.serverKey() });
	server.start();

	net::TCPClient plainClient("127.0.0.1", kPort);
	plainClient.connectToServer();

	auto connMsg = waitForClientMessage(plainClient);
	REQUIRE(connMsg != nullptr);
	CHECK(connMsg->header.messageType == net::NEW_CONNECTION);

	// Send plain bytes; TLS server sees invalid ClientHello and closes the socket
	plainClient.sendMessage(std::make_shared<net::Message>(net::SERVER, net::AUTHENTICATION));

	auto closedMsg = waitForClientMessage(plainClient);
	REQUIRE(closedMsg != nullptr);
	CHECK(closedMsg->header.messageType == net::CONNECTION_CLOSED);
	CHECK(server.getCountOfConnectedClients() == 0);

	plainClient.stop();
	server.stop();
}

TEST_CASE("Plain TCP server stop and restart")
{
	runServerStopAndRestart(45129, std::nullopt, std::nullopt);
}

TEST_CASE("TLS server stop and restart")
{
	const auto& certs = getCertBundle();
	runServerStopAndRestart(
		45130,
		net::TLSServerConfig{ certs.serverCert(), certs.serverKey() },
		net::TLSClientConfig{ certs.caCert() });
}

TEST_CASE("Unauthenticated client is disconnected after timeout")
{
	constexpr uint16_t kPort = 45131;

	net::TCPServer server("127.0.0.1", kPort, 1024);
	server.setAuthenticationTimeout(std::chrono::milliseconds(150));
	server.start();

	net::TCPClient client("127.0.0.1", kPort);
	client.connectToServer();

	auto clientConn = waitForClientMessage(client);
	REQUIRE(clientConn != nullptr);
	CHECK(clientConn->header.messageType == net::NEW_CONNECTION);

	auto serverConn = waitForServerMessage(server);
	REQUIRE(serverConn != nullptr);
	CHECK(serverConn->header.messageType == net::NEW_CONNECTION);

	// Do NOT send AUTHENTICATION; server should kick the idle session after ~150 ms
	auto serverClosed = waitForServerMessage(server, std::chrono::seconds(2));
	REQUIRE(serverClosed != nullptr);
	CHECK(serverClosed->header.messageType == net::CONNECTION_CLOSED);
	CHECK(serverClosed->fromID == serverConn->fromID);

	auto clientClosed = waitForClientMessage(client, std::chrono::seconds(2));
	REQUIRE(clientClosed != nullptr);
	CHECK(clientClosed->header.messageType == net::CONNECTION_CLOSED);
	CHECK(server.getCountOfConnectedClients() == 0);

	client.stop();
	server.stop();
}

TEST_CASE("Max message body size enforced")
{
	SUBCASE("Server enforces default limit and per-message-type override")
	{
		constexpr uint16_t kPort = 45132;

		net::TCPServer server("127.0.0.1", kPort, 1024);
		server.setMaxMessageBodySize(64);
		server.setMaxMessageBodySize(ECHO, 256);
		server.start();

		net::TCPClient client("127.0.0.1", kPort);
		const uint32_t id = connectAndAuthenticate(server, client, "auth-ok");

		// 128-byte ECHO is allowed by the per-type override
		std::vector<std::byte> medium(128, std::byte{ 0x42 });
		client.sendMessage(std::make_shared<net::Message>(net::SERVER, ECHO, medium));
		auto allowedMsg = waitForServerMessage(server);
		REQUIRE(allowedMsg != nullptr);
		CHECK(allowedMsg->header.messageType == ECHO);
		CHECK(allowedMsg->bodySize() == 128);

		// 128-byte BROADCAST_MSG exceeds default 64-byte limit and is rejected
		client.sendMessage(std::make_shared<net::Message>(net::SERVER, BROADCAST_MSG, medium));

		auto serverClosed = waitForServerMessage(server);
		REQUIRE(serverClosed != nullptr);
		CHECK(serverClosed->header.messageType == net::CONNECTION_CLOSED);
		CHECK(serverClosed->fromID == id);

		auto clientClosed = waitForClientMessage(client);
		REQUIRE(clientClosed != nullptr);
		CHECK(clientClosed->header.messageType == net::CONNECTION_CLOSED);

		client.stop();
		server.stop();
	}

	SUBCASE("Client disconnects when receiving oversized message from server")
	{
		constexpr uint16_t kPort = 45133;

		net::TCPServer server("127.0.0.1", kPort, 1024);
		server.start();

		net::TCPClient client("127.0.0.1", kPort);
		client.setMaxMessageBodySize(64);
		const uint32_t id = connectAndAuthenticate(server, client, "auth-ok");

		std::vector<std::byte> oversized(128, std::byte{ 0x42 });
		server.sendMessage(std::make_shared<net::Message>(id, ECHO, oversized));

		auto clientClosed = waitForClientMessage(client);
		REQUIRE(clientClosed != nullptr);
		CHECK(clientClosed->header.messageType == net::CONNECTION_CLOSED);

		auto serverClosed = waitForServerMessage(server);
		REQUIRE(serverClosed != nullptr);
		CHECK(serverClosed->header.messageType == net::CONNECTION_CLOSED);
		CHECK(serverClosed->fromID == id);

		client.stop();
		server.stop();
	}
}

TEST_CASE("Unresolvable host reports UNABLE_TO_CONNECT")
{
	net::TCPClient client("nonexistent.invalid", 45134);
	// Should not throw synchronously and should report failure via UNABLE_TO_CONNECT on the I/O thread
	client.connectToServer();

	auto msg = waitForClientMessage(client, std::chrono::seconds(10));
	REQUIRE(msg != nullptr);
	CHECK(msg->header.messageType == net::UNABLE_TO_CONNECT);
	CHECK_FALSE(client.isConnected());

	client.stop();
}

TEST_CASE("Max allowed connections enforced")
{
	constexpr uint16_t kPort = 45135;
	const auto& certs = getCertBundle();
	const net::TLSServerConfig srvCfg{ certs.serverCert(), certs.serverKey() };
	const net::TLSClientConfig cliCfg{ certs.caCert() };

	net::TCPServer server("127.0.0.1", kPort, 1024, srvCfg);
	server.setMaxAllowedConnections(1);
	server.start();

	net::TCPClient clientA("127.0.0.1", kPort, cliCfg);
	const uint32_t idA = connectAndAuthenticate(server, clientA, "first");
	CHECK(server.getCountOfConnectedClients() == 1);

	// Second client should be denied while limit (1) is full
	net::TCPClient clientB("127.0.0.1", kPort, cliCfg);
	clientB.connectToServer();
	auto deniedMsg = waitForClientMessage(clientB);
	REQUIRE(deniedMsg != nullptr);
	CHECK(deniedMsg->header.messageType == net::UNABLE_TO_CONNECT);
	CHECK_FALSE(clientB.isConnected());
	CHECK(server.getCountOfConnectedClients() == 1);

	// Once first client disconnects, second client should be allowed
	clientA.stop();
	auto closedA = waitForServerMessage(server);
	REQUIRE(closedA != nullptr);
	CHECK(closedA->header.messageType == net::CONNECTION_CLOSED);
	CHECK(closedA->fromID == idA);

	connectAndAuthenticate(server, clientB, "second");
	CHECK(server.getCountOfConnectedClients() == 1);

	clientB.stop();
	server.stop();
}

TEST_CASE("TLS rejects classical ECDSA server certificate")
{
	constexpr uint16_t kPort = 45136;
	const auto& certs = getCertBundle();

	net::TCPServer server("127.0.0.1", kPort, 1024, net::TLSServerConfig{ certs.classicalCert(), certs.classicalKey() });
	server.start();

	net::TCPClient client("127.0.0.1", kPort, net::TLSClientConfig{ certs.caCert() });
	client.connectToServer();

	auto msg = waitForClientMessage(client);
	REQUIRE(msg != nullptr);
	CHECK(msg->header.messageType == net::UNABLE_TO_CONNECT);
	CHECK_FALSE(client.isConnected());
	CHECK(server.getCountOfConnectedClients() == 0);

	client.stop();
	server.stop();
}

TEST_CASE("Single TCPServer accepts clients across multiple listeners")
{
	constexpr uint16_t kPlainPort = 45137;
	constexpr uint16_t kTLSPort = 45138;
	const auto& certs = getCertBundle();

	net::TCPServer server(1024);
	server.addTCPListener("127.0.0.1", kPlainPort);
	server.addTCPListener("127.0.0.1", kTLSPort, net::TLSServerConfig{ certs.serverCert(), certs.serverKey() });
	CHECK(server.isTLSEnabled());
	server.start();

	net::TCPClient plainClient("127.0.0.1", kPlainPort);
	net::TCPClient tlsClient("127.0.0.1", kTLSPort, net::TLSClientConfig{ certs.caCert() });

	const uint32_t idPlain = connectAndAuthenticate(server, plainClient, "plain-user");
	const uint32_t idTLS = connectAndAuthenticate(server, tlsClient, "tls-user");
	CHECK(idPlain != idTLS);
	CHECK(server.getCountOfConnectedClients() == 2);

	// Broadcast from the single server reaches both listeners' clients
	net::DataBuffer bcastBuf;
	bcastBuf.addDataToBuffer(std::string("multi-listener-broadcast"));
	server.broadcastMessage(std::make_shared<net::Message>(net::BROADCAST, BROADCAST_MSG, bcastBuf));

	auto msgPlain = waitForClientMessage(plainClient);
	REQUIRE(msgPlain != nullptr);
	CHECK(msgPlain->header.messageType == BROADCAST_MSG);
	std::string textPlain;
	msgPlain->getBodyAsDataBuffer().getDataFromBuffer(&textPlain);
	CHECK(textPlain == "multi-listener-broadcast");

	auto msgTLS = waitForClientMessage(tlsClient);
	REQUIRE(msgTLS != nullptr);
	CHECK(msgTLS->header.messageType == BROADCAST_MSG);
	std::string textTLS;
	msgTLS->getBodyAsDataBuffer().getDataFromBuffer(&textTLS);
	CHECK(textTLS == "multi-listener-broadcast");

	plainClient.stop();
	tlsClient.stop();
	server.stop();
}

TEST_CASE("WebSocket (ws://) echo, broadcast, burst, and reconnect")
{
	runEchoBroadcastAndReconnect(
		45139,
		std::nullopt,
		std::nullopt,
		net::WebSocketServerConfig{ "/ws" },
		net::WebSocketClientConfig{ "/ws" });
}

TEST_CASE("WebSocket (wss:// PQ TLS) echo, broadcast, burst, and reconnect")
{
	const auto& certs = getCertBundle();
	runEchoBroadcastAndReconnect(
		45140,
		net::TLSServerConfig{ certs.serverCert(), certs.serverKey() },
		net::TLSClientConfig{ certs.caCert() },
		net::WebSocketServerConfig{ "/ws" },
		net::WebSocketClientConfig{ "/ws" });
}

TEST_CASE("Single TCPServer accepts TCP/TLS and WebSocket clients together")
{
	constexpr uint16_t kTCPTLSPort = 45141;
	constexpr uint16_t kWSSPort = 45142;
	constexpr uint16_t kWSPort = 45143;
	const auto& certs = getCertBundle();
	const net::TLSServerConfig srvTLS{ certs.serverCert(), certs.serverKey() };
	const net::TLSClientConfig cliTLS{ certs.caCert() };

	net::TCPServer server(1024);
	server.addTCPListener("127.0.0.1", kTCPTLSPort, srvTLS);
	server.addWebSocketListener("127.0.0.1", kWSSPort, srvTLS, net::WebSocketServerConfig{ "/ws" });
	server.addWebSocketListener("127.0.0.1", kWSPort, std::nullopt, net::WebSocketServerConfig{ "/ws" });
	server.start();

	net::TCPClient tcpClient("127.0.0.1", kTCPTLSPort, cliTLS);
	net::TCPClient wssClient("127.0.0.1", kWSSPort, cliTLS, net::WebSocketClientConfig{ "/ws" });
	net::TCPClient wsClient("127.0.0.1", kWSPort, std::nullopt, net::WebSocketClientConfig{ "/ws" });
	CHECK_FALSE(tcpClient.isWebSocketEnabled());
	CHECK(wssClient.isWebSocketEnabled());
	CHECK(wsClient.isWebSocketEnabled());

	const uint32_t idTCP = connectAndAuthenticate(server, tcpClient, "desktop-user");
	const uint32_t idWSS = connectAndAuthenticate(server, wssClient, "wss-user");
	const uint32_t idWS = connectAndAuthenticate(server, wsClient, "ws-user");
	CHECK(idTCP != idWSS);
	CHECK(idTCP != idWS);
	CHECK(idWSS != idWS);
	CHECK(server.getCountOfConnectedClients() == 3);

	// Broadcast excluding tcpClient reaches both wssClient and wsClient
	net::DataBuffer bcastBuf;
	bcastBuf.addDataToBuffer(std::string("cross-transport-msg"));
	server.broadcastMessage(std::make_shared<net::Message>(net::BROADCAST, BROADCAST_MSG, bcastBuf), { idTCP });

	for (auto* client : { &wssClient, &wsClient })
	{
		auto msg = waitForClientMessage(*client);
		REQUIRE(msg != nullptr);
		CHECK(msg->header.messageType == BROADCAST_MSG);
		std::string text;
		msg->getBodyAsDataBuffer().getDataFromBuffer(&text);
		CHECK(text == "cross-transport-msg");
	}

	// Direct PING to tcpClient confirms it did not receive the ignored broadcast
	server.sendMessage(std::make_shared<net::Message>(idTCP, PING));
	auto pingMsg = waitForClientMessage(tcpClient);
	REQUIRE(pingMsg != nullptr);
	CHECK(pingMsg->header.messageType == PING);

	tcpClient.stop();
	wssClient.stop();
	wsClient.stop();
	server.stop();
}

TEST_CASE("WebSocket validates target path and allows query string")
{
	constexpr uint16_t kPort = 45144;

	net::TCPServer server(1024);
	server.addWebSocketListener("127.0.0.1", kPort, std::nullopt, net::WebSocketServerConfig{ "/ws" });
	server.start();

	// 1) Wrong target path should be rejected (HTTP 404 -> UNABLE_TO_CONNECT)
	{
		net::TCPClient badClient("127.0.0.1", kPort, std::nullopt, net::WebSocketClientConfig{ "/wrong" });
		badClient.connectToServer();

		auto msg = waitForClientMessage(badClient);
		REQUIRE(msg != nullptr);
		CHECK(msg->header.messageType == net::UNABLE_TO_CONNECT);
		CHECK_FALSE(badClient.isConnected());
		CHECK(server.getCountOfConnectedClients() == 0);
		badClient.stop();
	}

	// 2) Matching path with query parameters should succeed
	{
		net::TCPClient okClient("127.0.0.1", kPort, std::nullopt, net::WebSocketClientConfig{ "/ws?room=42" });
		const uint32_t id = connectAndAuthenticate(server, okClient, "query-user");
		CHECK(server.getCountOfConnectedClients() == 1);
		(void)id;
		okClient.stop();
	}

	server.stop();
}

TEST_CASE("WebSocket (wss://) rejects wrong CA and plain ws:// client")
{
	const auto& certs = getCertBundle();
	const net::TLSServerConfig srvTLS{ certs.serverCert(), certs.serverKey() };

	// 1) Client trusting a different CA fails handshake
	{
		constexpr uint16_t kPort = 45145;
		net::TCPServer server(1024);
		server.addWebSocketListener("127.0.0.1", kPort, srvTLS, net::WebSocketServerConfig{ "/ws" });
		server.start();

		net::TCPClient client("127.0.0.1", kPort, net::TLSClientConfig{ certs.otherCACert() }, net::WebSocketClientConfig{ "/ws" });
		client.connectToServer();

		auto msg = waitForClientMessage(client);
		REQUIRE(msg != nullptr);
		CHECK(msg->header.messageType == net::UNABLE_TO_CONNECT);
		CHECK_FALSE(client.isConnected());
		CHECK(server.getCountOfConnectedClients() == 0);

		client.stop();
		server.stop();
	}

	// 2) Plain ws:// client connecting to wss:// server fails handshake
	{
		constexpr uint16_t kPort = 45146;
		net::TCPServer server(1024);
		server.addWebSocketListener("127.0.0.1", kPort, srvTLS, net::WebSocketServerConfig{ "/ws" });
		server.start();

		net::TCPClient plainWS("127.0.0.1", kPort, std::nullopt, net::WebSocketClientConfig{ "/ws" });
		plainWS.connectToServer();

		auto msg = waitForClientMessage(plainWS);
		REQUIRE(msg != nullptr);
		CHECK(msg->header.messageType == net::UNABLE_TO_CONNECT);
		CHECK_FALSE(plainWS.isConnected());
		CHECK(server.getCountOfConnectedClients() == 0);

		plainWS.stop();
		server.stop();
	}
}

TEST_CASE("WebSocket enforces authentication timeout and max message body size")
{
	// 1) Auth timeout kicks idle unauthenticated WebSocket client
	{
		constexpr uint16_t kPort = 45147;
		net::TCPServer server(1024);
		server.addWebSocketListener("127.0.0.1", kPort, std::nullopt, net::WebSocketServerConfig{ "/ws" });
		server.setAuthenticationTimeout(std::chrono::milliseconds(150));
		server.start();

		net::TCPClient client("127.0.0.1", kPort, std::nullopt, net::WebSocketClientConfig{ "/ws" });
		client.connectToServer();

		auto cliConn = waitForClientMessage(client);
		REQUIRE(cliConn != nullptr);
		CHECK(cliConn->header.messageType == net::NEW_CONNECTION);
		auto srvConn = waitForServerMessage(server);
		REQUIRE(srvConn != nullptr);
		CHECK(srvConn->header.messageType == net::NEW_CONNECTION);

		auto srvClosed = waitForServerMessage(server, std::chrono::seconds(2));
		REQUIRE(srvClosed != nullptr);
		CHECK(srvClosed->header.messageType == net::CONNECTION_CLOSED);
		CHECK(srvClosed->fromID == srvConn->fromID);

		auto cliClosed = waitForClientMessage(client, std::chrono::seconds(2));
		REQUIRE(cliClosed != nullptr);
		CHECK(cliClosed->header.messageType == net::CONNECTION_CLOSED);
		CHECK(server.getCountOfConnectedClients() == 0);

		client.stop();
		server.stop();
	}

	// 2) Per-message-type size limits + Beast read_message_max frame cap
	{
		constexpr uint16_t kPort = 45148;
		net::TCPServer server(1024);
		server.setMaxMessageBodySize(64);
		server.setMaxMessageBodySize(ECHO, 256);
		server.addWebSocketListener("127.0.0.1", kPort, std::nullopt, net::WebSocketServerConfig{ "/ws" });
		server.start();

		net::TCPClient client("127.0.0.1", kPort, std::nullopt, net::WebSocketClientConfig{ "/ws" });
		const uint32_t id = connectAndAuthenticate(server, client, "ws-size-ok");

		// 128-byte ECHO allowed by per-type override (256)
		std::vector<std::byte> medium(128, std::byte{ 0x55 });
		client.sendMessage(std::make_shared<net::Message>(net::SERVER, ECHO, medium));
		auto allowed = waitForServerMessage(server);
		REQUIRE(allowed != nullptr);
		CHECK(allowed->header.messageType == ECHO);
		CHECK(allowed->bodySize() == 128);

		// 128-byte BROADCAST_MSG rejected by default limit (64)
		client.sendMessage(std::make_shared<net::Message>(net::SERVER, BROADCAST_MSG, medium));
		auto srvClosed = waitForServerMessage(server);
		REQUIRE(srvClosed != nullptr);
		CHECK(srvClosed->header.messageType == net::CONNECTION_CLOSED);
		CHECK(srvClosed->fromID == id);

		auto cliClosed = waitForClientMessage(client);
		REQUIRE(cliClosed != nullptr);
		CHECK(cliClosed->header.messageType == net::CONNECTION_CLOSED);
		client.stop();

		// 2048-byte ECHO exceeds Beast's read_message_max cap (max configured = 1024 + header)
		net::TCPClient client2("127.0.0.1", kPort, std::nullopt, net::WebSocketClientConfig{ "/ws" });
		const uint32_t id2 = connectAndAuthenticate(server, client2, "ws-frame-cap");

		std::vector<std::byte> huge(2048, std::byte{ 0xAA });
		client2.sendMessage(std::make_shared<net::Message>(net::SERVER, ECHO, huge));
		auto srvClosed2 = waitForServerMessage(server);
		REQUIRE(srvClosed2 != nullptr);
		CHECK(srvClosed2->header.messageType == net::CONNECTION_CLOSED);
		CHECK(srvClosed2->fromID == id2);

		auto cliClosed2 = waitForClientMessage(client2);
		REQUIRE(cliClosed2 != nullptr);
		CHECK(cliClosed2->header.messageType == net::CONNECTION_CLOSED);

		client2.stop();
		server.stop();
	}
}

TEST_CASE("WebSocket (wss://) server stop and restart")
{
	const auto& certs = getCertBundle();
	runServerStopAndRestart(
		45149,
		net::TLSServerConfig{ certs.serverCert(), certs.serverKey() },
		net::TLSClientConfig{ certs.caCert() },
		net::WebSocketServerConfig{ "/ws" },
		net::WebSocketClientConfig{ "/ws" });
}

TEST_CASE("TLS opt-out requirePostQuantum=false allows classical ECDSA certificate over wss://")
{
	constexpr uint16_t kPort = 45150;
	const auto& certs = getCertBundle();

	net::TLSServerConfig srvCfg{ certs.classicalCert(), certs.classicalKey(), /*requirePostQuantum=*/false };
	net::TLSClientConfig cliCfg{ certs.caCert(), /*requirePostQuantum=*/false };

	net::TCPServer server(1024);
	server.addWebSocketListener("127.0.0.1", kPort, srvCfg, net::WebSocketServerConfig{ "/ws" });
	server.start();

	net::TCPClient client("127.0.0.1", kPort, cliCfg, net::WebSocketClientConfig{ "/ws" });
	const uint32_t id = connectAndAuthenticate(server, client, "classical-wss");

	net::DataBuffer payload;
	payload.addDataToBuffer(std::string("browser-compat-tls13"));
	client.sendMessage(std::make_shared<net::Message>(net::SERVER, ECHO, payload));

	auto srvMsg = waitForServerMessage(server);
	REQUIRE(srvMsg != nullptr);
	CHECK(srvMsg->header.messageType == ECHO);
	CHECK(srvMsg->fromID == id);
	server.sendMessage(std::make_shared<net::Message>(id, ECHO, srvMsg->getBodyAsDataBuffer()));

	auto reply = waitForClientMessage(client);
	REQUIRE(reply != nullptr);
	CHECK(reply->header.messageType == ECHO);
	std::string text;
	reply->getBodyAsDataBuffer().getDataFromBuffer(&text);
	CHECK(text == "browser-compat-tls13");

	client.stop();
	server.stop();
}

int main(int argc, char* argv[])
{
	// Optional mode for manual/scripted TLS server testing (e.g. with openssl s_client):
	//   NetworkingTest --tls-server <certFile> <keyFile> [port] [durationSeconds]
	if (argc >= 4 && std::string(argv[1]) == "--tls-server")
	{
		try
		{
			const uint16_t port = (argc >= 5) ? static_cast<uint16_t>(std::stoi(argv[4])) : kDefaultPort;
			const int durationSec = (argc >= 6) ? std::stoi(argv[5]) : 10;

			net::TLSServerConfig tlsCfg{ argv[2], argv[3] };
			net::TCPServer server("127.0.0.1", port, 1024, tlsCfg);
			server.start();
			std::cout << "TLS server listening on 127.0.0.1:" << port << " for " << durationSec << "s\n" << std::flush;

			std::this_thread::sleep_for(std::chrono::seconds(durationSec));
			server.stop();

			return 0;
		}
		catch (const std::exception& ex)
		{
			std::cerr << "[FAIL] " << ex.what() << "\n";

			return 1;
		}
	}

	doctest::Context context;
	context.applyCommandLine(argc, argv);

	return context.run();
}
