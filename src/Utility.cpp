#include "Utility.hpp"

#include <algorithm>

void net::MessageSizeLimits::setDefaultMaxBodySize(uint32_t maxBodySize)
{
	std::scoped_lock lock(m_mutex);
	m_defaultMaxBodySize = maxBodySize;
}

void net::MessageSizeLimits::setMaxBodySize(uint32_t messageType, uint32_t maxBodySize)
{
	std::scoped_lock lock(m_mutex);
	m_overrides[messageType] = maxBodySize;
}

uint32_t net::MessageSizeLimits::getMaxBodySize(uint32_t messageType) const
{
	std::scoped_lock lock(m_mutex);
	if (auto it = m_overrides.find(messageType); it != m_overrides.end())
		return it->second;

	return m_defaultMaxBodySize;
}

uint32_t net::MessageSizeLimits::getMaxConfiguredBodySize() const
{
	std::scoped_lock lock(m_mutex);
	uint32_t maxSize = m_defaultMaxBodySize;
	for (const auto& [type, limit] : m_overrides)
		maxSize = std::max(maxSize, limit);

	return maxSize;
}
