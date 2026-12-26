#include "TLSConfig.hpp"

#include <stdexcept>
#include <string>
#include <boost/asio/error.hpp>
#include <boost/asio/ssl/error.hpp>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

static std::string formatOpenSSLError(const boost::system::error_code& ec)
{
	if (const unsigned long err = ERR_peek_last_error(); err != 0)
	{
		ERR_clear_error();
		if (const char* reason = ERR_reason_error_string(err))
			return std::string(reason);
	}

	return ec.message();
}

static std::string popLastOpenSSLError()
{
	const unsigned long err = ERR_get_error();
	ERR_clear_error();
	if (err != 0)
	{
		if (const char* reason = ERR_reason_error_string(err))
			return std::string(reason);
	}

	return "unknown OpenSSL error";
}

static void requireExistingFile(const std::filesystem::path& path, const char* label)
{
	if (path.empty())
		throw std::invalid_argument(std::string("TLS ") + label + " path is empty");

	std::error_code fsEc;
	if (!std::filesystem::is_regular_file(path, fsEc))
		throw std::runtime_error(std::string("TLS ") + label + " not found: " + path.string());
}

static void applyHardenedTLS13Options(boost::asio::ssl::context& context, bool requirePostQuantum)
{
	boost::system::error_code ec;
	context.set_options(
		boost::asio::ssl::context::default_workarounds
		| boost::asio::ssl::context::no_sslv2
		| boost::asio::ssl::context::no_sslv3
		| boost::asio::ssl::context::no_tlsv1
		| boost::asio::ssl::context::no_tlsv1_1
		| boost::asio::ssl::context::no_tlsv1_2
		| boost::asio::ssl::context::single_dh_use,
		ec);
	if (ec)
		throw std::runtime_error("Failed to set TLS context options: " + formatOpenSSLError(ec));

	SSL_CTX_set_options(context.native_handle(), SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);

	if (SSL_CTX_set_min_proto_version(context.native_handle(), TLS1_3_VERSION) != 1)
		throw std::runtime_error("Failed to enforce TLS 1.3 minimum version: " + popLastOpenSSLError());

	if (requirePostQuantum)
	{
		// Enforce hybrid post-quantum key exchange (classical + NIST ML-KEM) so peers cannot downgrade to classical-only KEX
		if (SSL_CTX_set1_groups_list(context.native_handle(), "X25519MLKEM768:SecP384r1MLKEM1024") != 1)
			throw std::runtime_error("Failed to enforce post-quantum TLS key exchange groups: " + popLastOpenSSLError());

		// Enforce NIST FIPS 204 post-quantum handshake and certificate signatures
		if (SSL_CTX_set1_sigalgs_list(context.native_handle(), "mldsa65:mldsa87") != 1)
			throw std::runtime_error("Failed to enforce post-quantum TLS signature algorithms: " + popLastOpenSSLError());
	}
	else
	{
		// Browser-compatible TLS 1.3: still prefer hybrid PQ key exchange while allowing classical fallback and ECDSA/RSA certs
		if (SSL_CTX_set1_groups_list(context.native_handle(), "X25519MLKEM768:SecP384r1MLKEM1024:X25519:P-256:P-384") != 1)
			throw std::runtime_error("Failed to configure TLS key exchange groups: " + popLastOpenSSLError());
	}
}

std::unique_ptr<boost::asio::ssl::context> net::createServerSSLContext(const TLSServerConfig& config)
{
	requireExistingFile(config.certificateChainFile, "server certificate file");
	requireExistingFile(config.privateKeyFile, "server private key file");

	auto context = std::make_unique<boost::asio::ssl::context>(boost::asio::ssl::context::tls_server);
	applyHardenedTLS13Options(*context, config.requirePostQuantum);

	boost::system::error_code ec;
	const std::string certPath = config.certificateChainFile.string();
	context->use_certificate_chain_file(certPath, ec);
	if (ec)
		throw std::runtime_error("Failed to load TLS server certificate (" + certPath + "): " + formatOpenSSLError(ec));

	const std::string keyPath = config.privateKeyFile.string();
	context->use_private_key_file(keyPath, boost::asio::ssl::context::pem, ec);
	if (ec)
		throw std::runtime_error("Failed to load TLS server private key (" + keyPath + "): " + formatOpenSSLError(ec));

	if (SSL_CTX_check_private_key(context->native_handle()) != 1)
		throw std::runtime_error("TLS server private key does not match certificate: " + popLastOpenSSLError());

	return context;
}

std::unique_ptr<boost::asio::ssl::context> net::createClientSSLContext(const TLSClientConfig& config)
{
	requireExistingFile(config.caFile, "CA certificate file");

	auto context = std::make_unique<boost::asio::ssl::context>(boost::asio::ssl::context::tls_client);
	applyHardenedTLS13Options(*context, config.requirePostQuantum);

	boost::system::error_code ec;
	const std::string caPath = config.caFile.string();
	context->load_verify_file(caPath, ec);
	if (ec)
		throw std::runtime_error("Failed to load TLS CA certificate (" + caPath + "): " + formatOpenSSLError(ec));

	context->set_verify_mode(boost::asio::ssl::verify_peer, ec);
	if (ec)
		throw std::runtime_error("Failed to enable TLS peer verification: " + formatOpenSSLError(ec));

	if (SSL_CTX_set_purpose(context->native_handle(), X509_PURPOSE_SSL_SERVER) != 1)
		throw std::runtime_error("Failed to set TLS serverAuth certificate purpose: " + popLastOpenSSLError());

	return context;
}

bool net::isNormalDisconnect(const boost::system::error_code& ec)
{
	return ec == boost::asio::error::eof
		|| ec == boost::asio::error::operation_aborted
		|| ec == boost::asio::ssl::error::stream_truncated;
}

std::string net::formatTLSError(const boost::system::error_code& ec)
{
	if (ec.category() == boost::asio::error::get_ssl_category())
	{
		if (const char* reason = ERR_reason_error_string(static_cast<unsigned long>(ec.value())))
			return std::string(reason);
	}

	return ec.message();
}
