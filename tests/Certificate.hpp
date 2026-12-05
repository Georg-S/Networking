#pragma once
#include <filesystem>

namespace test
{
	class TempCertBundle
	{
	public:
		TempCertBundle();
		~TempCertBundle();
		TempCertBundle(const TempCertBundle&) = delete;
		TempCertBundle& operator=(const TempCertBundle&) = delete;

		const std::filesystem::path& dir() const;
		std::filesystem::path caCert() const;
		std::filesystem::path serverCert() const;
		std::filesystem::path serverKey() const;
		std::filesystem::path otherCACert() const;
		std::filesystem::path clientOnlyCert() const;
		std::filesystem::path clientOnlyKey() const;
		std::filesystem::path classicalCert() const;
		std::filesystem::path classicalKey() const;

	private:
		std::filesystem::path m_dir;
	};
}
