#pragma once
#include <filesystem>
#include <memory>
#include <string>
#include <boost/asio/ssl/context.hpp>
#include <boost/system/error_code.hpp>

namespace net
{
	struct TLSServerConfig
	{
		std::filesystem::path certificateChainFile;
		std::filesystem::path privateKeyFile;
		/// When true (default), enforces hybrid PQ key exchange (X25519MLKEM768) and ML-DSA certificates/signatures.
		/// Set to false only when classical TLS 1.3 certificates (e.g. Let's Encrypt ECDSA for direct browser wss://) are required.
		bool requirePostQuantum = true;
	};

	struct TLSClientConfig
	{
		std::filesystem::path caFile;
		/// When true (default), enforces hybrid PQ key exchange and ML-DSA server certificates.
		bool requirePostQuantum = true;
	};

	std::unique_ptr<boost::asio::ssl::context> createServerSSLContext(const TLSServerConfig& config);
	std::unique_ptr<boost::asio::ssl::context> createClientSSLContext(const TLSClientConfig& config);
	bool isNormalDisconnect(const boost::system::error_code& ec);
	std::string formatTLSError(const boost::system::error_code& ec);
}
