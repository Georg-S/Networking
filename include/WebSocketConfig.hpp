#pragma once
#include <string>

namespace net
{
	struct WebSocketServerConfig
	{
		/// Expected HTTP Upgrade request path (e.g. "/" or "/ws"). Empty accepts any path.
		std::string targetPath = "/";
	};

	struct WebSocketClientConfig
	{
		/// HTTP Upgrade request path sent to the server (e.g. "/" or "/ws").
		std::string targetPath = "/";
	};
}
