#pragma once
#include <filesystem>
#include <memory>
#include <boost/asio/ssl/context.hpp>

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
}
