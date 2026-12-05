#include "Certificate.hpp"

#include <chrono>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

namespace
{
	struct EVPKeyDeleter { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
	struct X509Deleter { void operator()(X509* p) const { X509_free(p); } };
	struct BIODeleter { void operator()(BIO* p) const { BIO_free(p); } };

	using EVPKeyPtr = std::unique_ptr<EVP_PKEY, EVPKeyDeleter>;
	using X509Ptr = std::unique_ptr<X509, X509Deleter>;
	using BIOPtr = std::unique_ptr<BIO, BIODeleter>;
}

static void requireCertOp(bool condition, const std::string& description)
{
	if (!condition)
		throw std::runtime_error("Certificate generation failed: " + description);
}

static void addExtension(X509* cert, X509* issuer, int nid, const char* value)
{
	X509V3_CTX ctx;
	X509V3_set_ctx_nodb(&ctx);
	X509V3_set_ctx(&ctx, issuer ? issuer : cert, cert, nullptr, nullptr, 0);

	X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
	requireCertOp(ext != nullptr, std::string("failed to create X509 extension: ") + value);
	const int ok = X509_add_ext(cert, ext, -1);
	X509_EXTENSION_free(ext);
	requireCertOp(ok == 1, std::string("failed to attach X509 extension: ") + value);
}

static X509Ptr createCertificate(
	EVP_PKEY* subjectKey,
	const char* commonName,
	long serial,
	X509* issuerCert,
	EVP_PKEY* issuerKey,
	const std::vector<std::pair<int, const char*>>& extensions,
	const EVP_MD* signDigest = nullptr)
{
	X509Ptr cert(X509_new());
	requireCertOp(cert != nullptr, "X509_new failed");
	requireCertOp(X509_set_version(cert.get(), 2) == 1, "X509_set_version failed");
	requireCertOp(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial) == 1, "ASN1_INTEGER_set failed");
	requireCertOp(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60) != nullptr, "set notBefore failed");
	requireCertOp(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 86400) != nullptr, "set notAfter failed");
	requireCertOp(X509_set_pubkey(cert.get(), subjectKey) == 1, "X509_set_pubkey failed");

	X509_NAME* subject = X509_get_subject_name(cert.get());
	requireCertOp(X509_NAME_add_entry_by_txt(
		subject, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(commonName), -1, -1, 0) == 1,
		"X509_NAME_add_entry_by_txt failed");
	requireCertOp(X509_set_issuer_name(cert.get(), issuerCert ? X509_get_subject_name(issuerCert) : subject) == 1,
		"X509_set_issuer_name failed");

	for (const auto& [nid, value] : extensions)
		addExtension(cert.get(), issuerCert, nid, value);

	requireCertOp(X509_sign(cert.get(), issuerKey ? issuerKey : subjectKey, signDigest) > 0, "X509_sign failed");

	return cert;
}

static EVPKeyPtr generateMLDSA65Key()
{
	EVPKeyPtr key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65"));
	requireCertOp(key != nullptr, "failed to generate ML-DSA-65 key");

	return key;
}

static void writeCertPEM(const std::filesystem::path& path, X509* cert)
{
	BIOPtr bio(BIO_new_file(path.string().c_str(), "wb"));
	requireCertOp(bio != nullptr, "failed to open cert file for writing: " + path.string());
	requireCertOp(PEM_write_bio_X509(bio.get(), cert) == 1, "PEM_write_bio_X509 failed");
}

static void writeKeyPEM(const std::filesystem::path& path, EVP_PKEY* key)
{
	BIOPtr bio(BIO_new_file(path.string().c_str(), "wb"));
	requireCertOp(bio != nullptr, "failed to open key file for writing: " + path.string());
	requireCertOp(PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) == 1,
		"PEM_write_bio_PrivateKey failed");
}

test::TempCertBundle::TempCertBundle()
{
	const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
	m_dir = std::filesystem::temp_directory_path() / ("NetworkingTestCerts_" + std::to_string(stamp));
	std::filesystem::create_directories(m_dir);

	// 1) Primary post-quantum test CA (ML-DSA-65)
	EVPKeyPtr caKey = generateMLDSA65Key();
	X509Ptr caCertObj = createCertificate(caKey.get(), "NetworkingTest CA", 1, nullptr, nullptr, {
		{ NID_basic_constraints, "critical,CA:TRUE" },
		{ NID_key_usage, "critical,keyCertSign,cRLSign" }
	});
	writeCertPEM(caCert(), caCertObj.get());

	// 2) Valid post-quantum server certificate signed by primary CA (with serverAuth)
	EVPKeyPtr serverKeyObj = generateMLDSA65Key();
	X509Ptr serverCertObj = createCertificate(serverKeyObj.get(), "NetworkingTest Server", 2, caCertObj.get(), caKey.get(), {
		{ NID_key_usage, "critical,digitalSignature" },
		{ NID_ext_key_usage, "serverAuth" }
	});
	writeCertPEM(serverCert(), serverCertObj.get());
	writeKeyPEM(serverKey(), serverKeyObj.get());

	// 3) Unrelated second CA (for wrong-CA negative test)
	EVPKeyPtr otherCAKey = generateMLDSA65Key();
	X509Ptr otherCACertObj = createCertificate(otherCAKey.get(), "Other CA", 3, nullptr, nullptr, {
		{ NID_basic_constraints, "critical,CA:TRUE" },
		{ NID_key_usage, "critical,keyCertSign,cRLSign" }
	});
	writeCertPEM(otherCACert(), otherCACertObj.get());

	// 4) Certificate signed by primary CA, but clientAuth-only (no serverAuth)
	EVPKeyPtr clientOnlyKeyObj = generateMLDSA65Key();
	X509Ptr clientOnlyCertObj = createCertificate(clientOnlyKeyObj.get(), "Client Only", 4, caCertObj.get(), caKey.get(), {
		{ NID_key_usage, "critical,digitalSignature" },
		{ NID_ext_key_usage, "clientAuth" }
	});
	writeCertPEM(clientOnlyCert(), clientOnlyCertObj.get());
	writeKeyPEM(clientOnlyKey(), clientOnlyKeyObj.get());

	// 5) Classical ECDSA P-256 server cert signed by primary CA (for PQ-only negative test)
	EVPKeyPtr classicalKeyObj(EVP_EC_gen("P-256"));
	requireCertOp(classicalKeyObj != nullptr, "failed to generate classical ECDSA key");
	X509Ptr classicalCertObj = createCertificate(classicalKeyObj.get(), "Classical Server", 5, caCertObj.get(), caKey.get(), {
		{ NID_key_usage, "critical,digitalSignature" },
		{ NID_ext_key_usage, "serverAuth" }
	});
	writeCertPEM(classicalCert(), classicalCertObj.get());
	writeKeyPEM(classicalKey(), classicalKeyObj.get());
}

test::TempCertBundle::~TempCertBundle()
{
	std::error_code ec;
	std::filesystem::remove_all(m_dir, ec);
}

const std::filesystem::path& test::TempCertBundle::dir() const
{
	return m_dir;
}

std::filesystem::path test::TempCertBundle::caCert() const
{
	return m_dir / "ca.crt";
}

std::filesystem::path test::TempCertBundle::serverCert() const
{
	return m_dir / "server.crt";
}

std::filesystem::path test::TempCertBundle::serverKey() const
{
	return m_dir / "server.key";
}

std::filesystem::path test::TempCertBundle::otherCACert() const
{
	return m_dir / "other_ca.crt";
}

std::filesystem::path test::TempCertBundle::clientOnlyCert() const
{
	return m_dir / "client_only.crt";
}

std::filesystem::path test::TempCertBundle::clientOnlyKey() const
{
	return m_dir / "client_only.key";
}

std::filesystem::path test::TempCertBundle::classicalCert() const
{
	return m_dir / "classical.crt";
}

std::filesystem::path test::TempCertBundle::classicalKey() const
{
	return m_dir / "classical.key";
}
