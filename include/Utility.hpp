#pragma once
#include <cstdint>
#include <mutex>
#include <unordered_map>

namespace net
{
	class MessageSizeLimits
	{
	public:
		static constexpr uint32_t DefaultMaxBodySize = 16 * 1024 * 1024; // 16 MiB

		void setDefaultMaxBodySize(uint32_t maxBodySize);
		void setMaxBodySize(uint32_t messageType, uint32_t maxBodySize);
		uint32_t getMaxBodySize(uint32_t messageType) const;
		/// Returns the largest body size permitted across the default and all per-type overrides.
		uint32_t getMaxConfiguredBodySize() const;

	private:
		mutable std::mutex m_mutex;
		uint32_t m_defaultMaxBodySize = DefaultMaxBodySize;
		std::unordered_map<uint32_t, uint32_t> m_overrides;
	};
}
