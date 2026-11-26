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
	};

	struct TLSClientConfig
	{
		std::filesystem::path caFile;
	};

	std::unique_ptr<boost::asio::ssl::context> createServerSSLContext(const TLSServerConfig& config);
	std::unique_ptr<boost::asio::ssl::context> createClientSSLContext(const TLSClientConfig& config);
	bool isNormalDisconnect(const boost::system::error_code& ec);
	std::string formatTLSError(const boost::system::error_code& ec);
}
