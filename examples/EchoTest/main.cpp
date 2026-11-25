#include <chrono>
#include <cstdint>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>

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

	constexpr uint16_t kTestPort = 45123;
	constexpr auto kTimeout = std::chrono::seconds(5);
	constexpr auto kPollInterval = std::chrono::milliseconds(5);

	void require(bool condition, const std::string& description)
	{
		if (!condition)
			throw std::runtime_error("Check failed: " + description);
	}

	std::shared_ptr<net::ServerMessage> waitForServerMessage(net::TCPServer& server, std::chrono::milliseconds timeout = kTimeout)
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

	std::shared_ptr<net::Message> waitForClientMessage(net::TCPClient& client, std::chrono::milliseconds timeout = kTimeout)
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

	uint32_t connectAndAuthenticate(net::TCPServer& server, net::TCPClient& client, const std::string& token)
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

	void testInvalidServerIpThrows()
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

	void testMissingTLSFilesThrow()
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

	void testPlainTcpEchoBroadcastAndReconnect()
	{
		net::TCPServer server("127.0.0.1", kTestPort, 1024);
		server.start();

		net::TCPClient clientA("127.0.0.1", kTestPort);
		net::TCPClient clientB("127.0.0.1", kTestPort);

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

		clientA.stop();
		clientB.stop();
		server.stop();
		std::cout << "[PASS] testPlainTcpEchoBroadcastAndReconnect\n";
	}
} // namespace

int main(int argc, char* argv[])
{
	try
	{
		// Optional mode for manual/scripted TLS server testing (e.g. with openssl s_client):
		//   EchoTest --tls-server <certFile> <keyFile> [port] [durationSeconds]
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
		testPlainTcpEchoBroadcastAndReconnect();
		std::cout << "All EchoTest checks passed.\n";

		return 0;
	}
	catch (const std::exception& ex)
	{
		std::cerr << "[FAIL] " << ex.what() << "\n";

		return 1;
	}
}
