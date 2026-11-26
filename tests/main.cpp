#include <chrono>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>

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

static constexpr uint16_t kTestPort = 45123;
static constexpr auto kTimeout = std::chrono::seconds(5);
static constexpr auto kPollInterval = std::chrono::milliseconds(5);

static void require(bool condition, const std::string& description)
{
	if (!condition)
		throw std::runtime_error("Check failed: " + description);
}

static std::shared_ptr<net::ServerMessage> waitForServerMessage(net::TCPServer& server, std::chrono::milliseconds timeout = kTimeout)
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

static std::shared_ptr<net::Message> waitForClientMessage(net::TCPClient& client, std::chrono::milliseconds timeout = kTimeout)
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

static uint32_t connectAndAuthenticate(net::TCPServer& server, net::TCPClient& client, const std::string& token)
{
	client.connectToServer();

	auto clientConn = waitForClientMessage(client);
	require(clientConn && clientConn->header.messageType == net::NEW_CONNECTION,
		"client should receive NEW_CONNECTION");
	require(client.isConnected(), "client should report isConnected() == true");

	auto serverConn = waitForServerMessage(server);
	require(serverConn && serverConn->header.messageType == net::NEW_CONNECTION,
		"server should receive NEW_CONNECTION");
	const uint32_t clientId = serverConn->fromID;

	net::DataBuffer authBuf;
	authBuf.addDataToBuffer(token);
	client.sendMessage(std::make_shared<net::Message>(net::SERVER, net::AUTHENTICATION, authBuf));

	auto authMsg = waitForServerMessage(server);
	require(authMsg && authMsg->header.messageType == net::AUTHENTICATION && authMsg->fromID == clientId,
		"server should receive AUTHENTICATION from client");
	auto receivedBuf = authMsg->getBodyAsDataBuffer();
	std::string receivedToken;
	receivedBuf.getDataFromBuffer(&receivedToken);
	require(receivedToken == token, "authentication token should match");

	server.setAuthenticated(clientId, true);
	require(server.isAuthenticated(clientId), "client should be marked authenticated");

	return clientId;
}

static void testInvalidServerIpThrows()
{
	bool threw = false;
	try
	{
		net::TCPServer badServer("not-a-valid-ip", kTestPort, 1024);
	}
	catch (const std::invalid_argument&)
	{
		threw = true;
	}
	require(threw, "TCPServer with invalid IP should throw std::invalid_argument");
	std::cout << "[PASS] testInvalidServerIpThrows\n";
}

static void testMissingTLSFilesThrow()
{
	bool serverThrew = false;
	try
	{
		net::TLSServerConfig cfg{ "nonexistent_server.crt", "nonexistent_server.key" };
		net::TCPServer tlsServer("127.0.0.1", kTestPort, 1024, cfg);
	}
	catch (const std::runtime_error& ex)
	{
		serverThrew = std::string(ex.what()).find("nonexistent_server.crt") != std::string::npos;
	}
	require(serverThrew, "TCPServer with missing TLS cert should throw runtime_error naming the path");

	bool clientThrew = false;
	try
	{
		net::TLSClientConfig cfg{ "nonexistent_ca.crt" };
		net::TCPClient tlsClient("127.0.0.1", kTestPort, cfg);
	}
	catch (const std::runtime_error& ex)
	{
		clientThrew = std::string(ex.what()).find("nonexistent_ca.crt") != std::string::npos;
	}
	require(clientThrew, "TCPClient with missing TLS CA should throw runtime_error naming the path");

	std::cout << "[PASS] testMissingTLSFilesThrow\n";
}

static void testEchoBroadcastAndReconnect(
	const std::string& label,
	std::optional<net::TLSServerConfig> serverTLS,
	std::optional<net::TLSClientConfig> clientTLS)
{
	net::TCPServer server("127.0.0.1", kTestPort, 1024, std::move(serverTLS));
	server.start();

	net::TCPClient clientA("127.0.0.1", kTestPort, clientTLS);
	net::TCPClient clientB("127.0.0.1", kTestPort, clientTLS);

	const uint32_t idA = connectAndAuthenticate(server, clientA, "token-A");
	const uint32_t idB = connectAndAuthenticate(server, clientB, "token-B");
	require(idA != idB, "clients should receive distinct IDs");
	require(server.getCountOfConnectedClients() == 2, "server should track 2 connected clients");

	// 1) Round-trip echo with DataBuffer payload
	{
		net::DataBuffer payload;
		payload.addDataToBuffer(std::string("hello networking"));
		payload.addDataToBuffer(uint32_t{ 42 });
		clientA.sendMessage(std::make_shared<net::Message>(net::SERVER, ECHO, payload));

		auto serverMsg = waitForServerMessage(server);
		require(serverMsg && serverMsg->header.messageType == ECHO && serverMsg->fromID == idA,
			"server should receive ECHO from client A");

		auto reply = std::make_shared<net::Message>(idA, ECHO, serverMsg->getBodyAsDataBuffer());
		server.sendMessage(reply);

		auto clientReply = waitForClientMessage(clientA);
		require(clientReply && clientReply->header.messageType == ECHO,
			"client A should receive ECHO reply");
		auto replyBuf = clientReply->getBodyAsDataBuffer();
		std::string text;
		uint32_t number = 0;
		replyBuf.getDataFromBuffer(&text);
		replyBuf.getDataFromBuffer(&number);
		require(text == "hello networking" && number == 42, "echoed payload should match");
	}

	// 2) Broadcast with temporary initializer_list ignoreIDs (exercises bug fix 3.1)
	{
		net::DataBuffer bcastBuf;
		bcastBuf.addDataToBuffer(std::string("broadcast-payload"));
		server.broadcastMessage(std::make_shared<net::Message>(net::BROADCAST, BROADCAST_MSG, bcastBuf), { idA });

		auto msgB = waitForClientMessage(clientB);
		require(msgB && msgB->header.messageType == BROADCAST_MSG,
			"client B should receive broadcast message");
		auto bufB = msgB->getBodyAsDataBuffer();
		std::string textB;
		bufB.getDataFromBuffer(&textB);
		require(textB == "broadcast-payload", "broadcast payload should match");

		// Send a direct PING to client A and verify it arrives without a preceding broadcast
		server.sendMessage(std::make_shared<net::Message>(idA, PING));
		auto msgA = waitForClientMessage(clientA);
		require(msgA && msgA->header.messageType == PING,
			"client A should receive PING (and not the ignored broadcast)");
	}

	// 2b) Interleaved burst of queued messages to both clients (exercises per-session out-queues)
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
			require(mA && mA->header.messageType == ECHO, "client A should receive burst ECHO");
			uint32_t valA = 0;
			mA->getBodyAsDataBuffer().getDataFromBuffer(&valA);
			require(valA == i, "client A burst messages should arrive in FIFO order");

			auto mB = waitForClientMessage(clientB);
			require(mB && mB->header.messageType == ECHO, "client B should receive burst ECHO");
			uint32_t valB = 0;
			mB->getBodyAsDataBuffer().getDataFromBuffer(&valB);
			require(valB == i + 1000, "client B burst messages should arrive in FIFO order");
		}
	}

	// 3) Disconnect client A and verify both client and server notifications
	{
		clientA.stop();
		require(!clientA.isConnected(), "client A should report disconnected after stop()");

		auto clientClosedMsg = waitForClientMessage(clientA);
		require(clientClosedMsg && clientClosedMsg->header.messageType == net::CONNECTION_CLOSED,
			"client A should receive CONNECTION_CLOSED");

		auto closedMsg = waitForServerMessage(server);
		require(closedMsg && closedMsg->header.messageType == net::CONNECTION_CLOSED && closedMsg->fromID == idA,
			"server should receive CONNECTION_CLOSED for client A");
		require(server.getCountOfConnectedClients() == 1, "server should track 1 connected client");
	}

	// 4) Reconnect client A, re-authenticate, and exchange one more message
	{
		const uint32_t newIdA = connectAndAuthenticate(server, clientA, "token-A-reconnect");
		require(server.getCountOfConnectedClients() == 2, "server should track 2 connected clients after reconnect");

		net::DataBuffer payload;
		payload.addDataToBuffer(std::string("after-reconnect"));
		clientA.sendMessage(std::make_shared<net::Message>(net::SERVER, ECHO, payload));

		auto serverMsg = waitForServerMessage(server);
		require(serverMsg && serverMsg->header.messageType == ECHO && serverMsg->fromID == newIdA,
			"server should receive ECHO after reconnect");
		server.sendMessage(std::make_shared<net::Message>(newIdA, ECHO, serverMsg->getBodyAsDataBuffer()));

		auto clientReply = waitForClientMessage(clientA);
		require(clientReply && clientReply->header.messageType == ECHO,
			"client A should receive ECHO reply after reconnect");
		auto replyBuf = clientReply->getBodyAsDataBuffer();
		std::string text;
		replyBuf.getDataFromBuffer(&text);
		require(text == "after-reconnect", "post-reconnect echo payload should match");
	}

	// 5) Server-initiated disconnect of client B (exercises graceful TLS shutdown from server side)
	{
		server.disconnectClient(idB);

		auto serverClosedMsg = waitForServerMessage(server);
		require(serverClosedMsg && serverClosedMsg->header.messageType == net::CONNECTION_CLOSED && serverClosedMsg->fromID == idB,
			"server should receive CONNECTION_CLOSED for disconnected client B");

		auto clientClosedMsg = waitForClientMessage(clientB);
		require(clientClosedMsg && clientClosedMsg->header.messageType == net::CONNECTION_CLOSED,
			"client B should receive CONNECTION_CLOSED after server.disconnectClient()");
		require(server.getCountOfConnectedClients() == 1, "server should track 1 connected client after disconnecting B");
	}

	clientA.stop();
	clientB.stop();
	server.stop();
	std::cout << "[PASS] " << label << "\n";
}

static void testTLSNegativeCases(const test::TempCertBundle& certs)
{
	const net::TLSServerConfig validServerCfg{ certs.serverCert(), certs.serverKey() };
	const net::TLSClientConfig validClientCfg{ certs.caCert() };

	// 1) Client trusting a different CA should fail handshake with UNABLE_TO_CONNECT
	{
		net::TCPServer server("127.0.0.1", kTestPort, 1024, validServerCfg);
		server.start();

		net::TCPClient client("127.0.0.1", kTestPort, net::TLSClientConfig{ certs.otherCACert() });
		client.connectToServer();

		auto msg = waitForClientMessage(client);
		require(msg && msg->header.messageType == net::UNABLE_TO_CONNECT,
			"wrong CA should produce UNABLE_TO_CONNECT");
		require(!client.isConnected(), "client with wrong CA should not be connected");
		require(server.getCountOfConnectedClients() == 0, "server should not register failed TLS client");

		client.stop();
		server.stop();
		std::cout << "[PASS] testTLSRejectsWrongCA\n";
	}

	// 2) Server certificate signed by the right CA but without extendedKeyUsage=serverAuth should be rejected
	{
		net::TLSServerConfig clientOnlyServerCfg{ certs.clientOnlyCert(), certs.clientOnlyKey() };
		net::TCPServer server("127.0.0.1", kTestPort, 1024, clientOnlyServerCfg);
		server.start();

		net::TCPClient client("127.0.0.1", kTestPort, validClientCfg);
		client.connectToServer();

		auto msg = waitForClientMessage(client);
		require(msg && msg->header.messageType == net::UNABLE_TO_CONNECT,
			"cert without serverAuth should produce UNABLE_TO_CONNECT");
		require(!client.isConnected(), "client should reject cert without serverAuth");
		require(server.getCountOfConnectedClients() == 0, "server should not register rejected client");

		client.stop();
		server.stop();
		std::cout << "[PASS] testTLSRejectsCertWithoutServerAuth\n";
	}

	// 3) Plain-TCP client connecting to a TLS server should be disconnected cleanly without registering
	{
		net::TCPServer server("127.0.0.1", kTestPort, 1024, validServerCfg);
		server.start();

		net::TCPClient plainClient("127.0.0.1", kTestPort);
		plainClient.connectToServer();

		auto connMsg = waitForClientMessage(plainClient);
		require(connMsg && connMsg->header.messageType == net::NEW_CONNECTION,
			"plain TCP connect completes at TCP layer");

		// Send plain bytes; TLS server sees invalid ClientHello and closes the socket
		plainClient.sendMessage(std::make_shared<net::Message>(net::SERVER, net::AUTHENTICATION));

		auto closedMsg = waitForClientMessage(plainClient);
		require(closedMsg && closedMsg->header.messageType == net::CONNECTION_CLOSED,
			"TLS server should close plain-TCP client");
		require(server.getCountOfConnectedClients() == 0, "TLS server should never register plain-TCP client");

		plainClient.stop();
		server.stop();
		std::cout << "[PASS] testTLSRejectsPlainClient\n";
	}
}

static void testServerStopAndRestart(
	const std::string& label,
	std::optional<net::TLSServerConfig> serverTLS,
	std::optional<net::TLSClientConfig> clientTLS)
{
	net::TCPServer server("127.0.0.1", kTestPort, 1024, std::move(serverTLS));
	server.start();

	net::TCPClient client("127.0.0.1", kTestPort, clientTLS);

	// 1) Connect and echo on first run
	{
		const uint32_t id = connectAndAuthenticate(server, client, "run-1");
		net::DataBuffer payload;
		payload.addDataToBuffer(std::string("first-run"));
		client.sendMessage(std::make_shared<net::Message>(net::SERVER, ECHO, payload));

		auto srvMsg = waitForServerMessage(server);
		require(srvMsg && srvMsg->header.messageType == ECHO && srvMsg->fromID == id,
			"server should receive ECHO on first run");
		server.sendMessage(std::make_shared<net::Message>(id, ECHO, srvMsg->getBodyAsDataBuffer()));

		auto reply = waitForClientMessage(client);
		require(reply && reply->header.messageType == ECHO, "client should receive ECHO on first run");
	}

	// 2) Stop server: client disconnects and port is closed
	server.stop();
	require(server.getCountOfConnectedClients() == 0, "server should have 0 clients after stop()");
	auto closedMsg = waitForClientMessage(client);
	require(closedMsg && closedMsg->header.messageType == net::CONNECTION_CLOSED,
		"client should receive CONNECTION_CLOSED when server stops");

	client.connectToServer();
	auto unableMsg = waitForClientMessage(client);
	require(unableMsg && unableMsg->header.messageType == net::UNABLE_TO_CONNECT,
		"connecting while server is stopped should fail with UNABLE_TO_CONNECT");

	// 3) Restart server and verify a new connection + echo works cleanly
	server.start();
	{
		const uint32_t id = connectAndAuthenticate(server, client, "run-2");
		net::DataBuffer payload;
		payload.addDataToBuffer(std::string("second-run"));
		client.sendMessage(std::make_shared<net::Message>(net::SERVER, ECHO, payload));

		auto srvMsg = waitForServerMessage(server);
		require(srvMsg && srvMsg->header.messageType == ECHO && srvMsg->fromID == id,
			"server should receive ECHO after restart");
		server.sendMessage(std::make_shared<net::Message>(id, ECHO, srvMsg->getBodyAsDataBuffer()));

		auto reply = waitForClientMessage(client);
		require(reply && reply->header.messageType == ECHO, "client should receive ECHO after restart");
		auto buf = reply->getBodyAsDataBuffer();
		std::string text;
		buf.getDataFromBuffer(&text);
		require(text == "second-run", "echo payload after restart should match");
	}

	client.stop();
	server.stop();
	std::cout << "[PASS] " << label << "\n";
}

static void testAuthenticationTimeout()
{
	net::TCPServer server("127.0.0.1", kTestPort, 1024);
	server.setAuthenticationTimeout(std::chrono::milliseconds(150));
	server.start();

	net::TCPClient client("127.0.0.1", kTestPort);
	client.connectToServer();

	auto clientConn = waitForClientMessage(client);
	require(clientConn && clientConn->header.messageType == net::NEW_CONNECTION,
		"client should connect before auth timeout");
	auto serverConn = waitForServerMessage(server);
	require(serverConn && serverConn->header.messageType == net::NEW_CONNECTION,
		"server should register connection before auth timeout");

	// Do NOT send AUTHENTICATION; server should kick the idle session after ~150 ms
	auto serverClosed = waitForServerMessage(server, std::chrono::seconds(2));
	require(serverClosed && serverClosed->header.messageType == net::CONNECTION_CLOSED
		&& serverClosed->fromID == serverConn->fromID,
		"server should close unauthenticated session on timeout");

	auto clientClosed = waitForClientMessage(client, std::chrono::seconds(2));
	require(clientClosed && clientClosed->header.messageType == net::CONNECTION_CLOSED,
		"client should receive CONNECTION_CLOSED after auth timeout");
	require(server.getCountOfConnectedClients() == 0, "server should have 0 clients after auth timeout");

	client.stop();
	server.stop();
	std::cout << "[PASS] testAuthenticationTimeout\n";
}

static void testMaxMessageBodySizeEnforced()
{
	// 1) Server allows per-message-type override (ECHO up to 256) but rejects other types over default (64)
	{
		net::TCPServer server("127.0.0.1", kTestPort, 1024);
		server.setMaxMessageBodySize(64);
		server.setMaxMessageBodySize(ECHO, 256);
		server.start();

		net::TCPClient client("127.0.0.1", kTestPort);
		const uint32_t id = connectAndAuthenticate(server, client, "auth-ok");

		// 128-byte ECHO is allowed by the per-type override
		std::vector<std::byte> medium(128, std::byte{ 0x42 });
		client.sendMessage(std::make_shared<net::Message>(net::SERVER, ECHO, medium));
		auto allowedMsg = waitForServerMessage(server);
		require(allowedMsg && allowedMsg->header.messageType == ECHO && allowedMsg->bodySize() == 128,
			"server should allow ECHO within per-message-type override");

		// 128-byte BROADCAST_MSG exceeds default 64-byte limit and is rejected
		client.sendMessage(std::make_shared<net::Message>(net::SERVER, BROADCAST_MSG, medium));

		auto serverClosed = waitForServerMessage(server);
		require(serverClosed && serverClosed->header.messageType == net::CONNECTION_CLOSED && serverClosed->fromID == id,
			"server should disconnect client sending oversized message");
		auto clientClosed = waitForClientMessage(client);
		require(clientClosed && clientClosed->header.messageType == net::CONNECTION_CLOSED,
			"client should be disconnected after sending oversized message");

		client.stop();
		server.stop();
	}

	// 2) Client rejects oversized message from server
	{
		net::TCPServer server("127.0.0.1", kTestPort, 1024);
		server.start();

		net::TCPClient client("127.0.0.1", kTestPort);
		client.setMaxMessageBodySize(64);
		const uint32_t id = connectAndAuthenticate(server, client, "auth-ok");

		std::vector<std::byte> oversized(128, std::byte{ 0x42 });
		server.sendMessage(std::make_shared<net::Message>(id, ECHO, oversized));

		auto clientClosed = waitForClientMessage(client);
		require(clientClosed && clientClosed->header.messageType == net::CONNECTION_CLOSED,
			"client should disconnect when receiving oversized message");
		auto serverClosed = waitForServerMessage(server);
		require(serverClosed && serverClosed->header.messageType == net::CONNECTION_CLOSED && serverClosed->fromID == id,
			"server should see client disconnect after oversized message");

		client.stop();
		server.stop();
	}

	std::cout << "[PASS] testMaxMessageBodySizeEnforced\n";
}

static void testUnresolvableHostReportsUnableToConnect()
{
	net::TCPClient client("nonexistent.invalid", kTestPort);
	// Should not throw synchronously and should report failure via UNABLE_TO_CONNECT on the I/O thread
	client.connectToServer();

	auto msg = waitForClientMessage(client, std::chrono::seconds(10));
	require(msg && msg->header.messageType == net::UNABLE_TO_CONNECT,
		"unresolvable host should produce UNABLE_TO_CONNECT");
	require(!client.isConnected(), "client should not be connected on DNS failure");

	client.stop();
	std::cout << "[PASS] testUnresolvableHostReportsUnableToConnect\n";
}

static void testMaxAllowedConnections(const test::TempCertBundle& certs)
{
	net::TLSServerConfig srvCfg{ certs.serverCert(), certs.serverKey() };
	net::TLSClientConfig cliCfg{ certs.caCert() };

	net::TCPServer server("127.0.0.1", kTestPort, 1024, srvCfg);
	server.setMaxAllowedConnections(1);
	server.start();

	net::TCPClient clientA("127.0.0.1", kTestPort, cliCfg);
	const uint32_t idA = connectAndAuthenticate(server, clientA, "first");
	require(server.getCountOfConnectedClients() == 1, "server should have 1 client");

	// Second client should be denied while limit (1) is full
	net::TCPClient clientB("127.0.0.1", kTestPort, cliCfg);
	clientB.connectToServer();
	auto deniedMsg = waitForClientMessage(clientB);
	require(deniedMsg && deniedMsg->header.messageType == net::UNABLE_TO_CONNECT,
		"second client should be denied when maxAllowedConnections is reached");
	require(!clientB.isConnected(), "denied client should not be connected");
	require(server.getCountOfConnectedClients() == 1, "server should still have 1 client");

	// Once first client disconnects, second client should be allowed
	clientA.stop();
	auto closedA = waitForServerMessage(server);
	require(closedA && closedA->header.messageType == net::CONNECTION_CLOSED && closedA->fromID == idA,
		"server should receive CONNECTION_CLOSED for first client");

	connectAndAuthenticate(server, clientB, "second");
	require(server.getCountOfConnectedClients() == 1, "server should accept second client after slot frees");

	clientB.stop();
	server.stop();
	std::cout << "[PASS] testMaxAllowedConnections\n";
}

int main(int argc, char* argv[])
{
	try
	{
		// Optional mode for manual/scripted TLS server testing (e.g. with openssl s_client):
		//   NetworkingTest --tls-server <certFile> <keyFile> [port] [durationSeconds]
		if (argc >= 4 && std::string(argv[1]) == "--tls-server")
		{
			const uint16_t port = (argc >= 5) ? static_cast<uint16_t>(std::stoi(argv[4])) : kTestPort;
			const int durationSec = (argc >= 6) ? std::stoi(argv[5]) : 10;

			net::TLSServerConfig tlsCfg{ argv[2], argv[3] };
			net::TCPServer server("127.0.0.1", port, 1024, tlsCfg);
			server.start();
			std::cout << "TLS server listening on 127.0.0.1:" << port << " for " << durationSec << "s\n" << std::flush;

			std::this_thread::sleep_for(std::chrono::seconds(durationSec));
			server.stop();

			return 0;
		}

		testInvalidServerIpThrows();
		testMissingTLSFilesThrow();
		testEchoBroadcastAndReconnect("testPlainTCPEchoBroadcastAndReconnect", std::nullopt, std::nullopt);

		test::TempCertBundle certs;
		testEchoBroadcastAndReconnect(
			"testTLSEchoBroadcastAndReconnect",
			net::TLSServerConfig{ certs.serverCert(), certs.serverKey() },
			net::TLSClientConfig{ certs.caCert() });
		testTLSNegativeCases(certs);
		testServerStopAndRestart("testPlainTCPServerStopAndRestart", std::nullopt, std::nullopt);
		testServerStopAndRestart(
			"testTLSServerStopAndRestart",
			net::TLSServerConfig{ certs.serverCert(), certs.serverKey() },
			net::TLSClientConfig{ certs.caCert() });
		testAuthenticationTimeout();
		testMaxMessageBodySizeEnforced();
		testUnresolvableHostReportsUnableToConnect();
		testMaxAllowedConnections(certs);

		std::cout << "All NetworkingTest checks passed.\n";

		return 0;
	}
	catch (const std::exception& ex)
	{
		std::cerr << "[FAIL] " << ex.what() << "\n";

		return 1;
	}
}
