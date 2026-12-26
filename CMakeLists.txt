set(CMAKE_CXX_STANDARD 17)
project(Networking)

set(HEADERS
	"include/ISession.hpp"
	"include/TCPSession.hpp"
	"include/WebSocketConfig.hpp"
	"include/WebSocketSession.hpp"
	"include/TCPServer.hpp"
	"include/TCPClient.hpp"
	"include/Message.hpp"
	"include/Utility.hpp"
	"include/ThreadSafeQueue.hpp"
	"include/TLSConfig.hpp"
	)

set(SOURCES
	"src/ISession.cpp"
	"src/TCPSession.cpp"
	"src/WebSocketSession.cpp"
	"src/TCPServer.cpp"
	"src/TCPClient.cpp"
	"src/Utility.cpp"
	"src/TLSConfig.cpp"
	)

# Boost (Asio + Beast) is header-only: prefer Boost's CMake config if installed (avoids deprecated FindBoost / CMP0167),
# otherwise fall back to locating the Boost headers directly via BOOST_ROOT or system paths.
find_package(Boost CONFIG QUIET)
if(NOT TARGET Boost::headers)
	find_path(BOOST_INCLUDE_DIR
		NAMES boost/asio.hpp
		HINTS "$ENV{BOOST_ROOT}" "${BOOST_ROOT}"
	)
	if(NOT BOOST_INCLUDE_DIR)
		message(FATAL_ERROR "Could not find Boost headers (boost/asio.hpp). Set BOOST_ROOT or CMAKE_PREFIX_PATH.")
	endif()
	add_library(Boost::headers INTERFACE IMPORTED)
	set_target_properties(Boost::headers PROPERTIES INTERFACE_INCLUDE_DIRECTORIES "${BOOST_INCLUDE_DIR}")
endif()

find_package(Threads REQUIRED)
if(WIN32 AND NOT DEFINED OPENSSL_USE_STATIC_LIBS)
	set(OPENSSL_USE_STATIC_LIBS TRUE)
endif()
find_package(OpenSSL 3.5 REQUIRED)

add_library(Networking STATIC ${SOURCES} ${HEADERS})
set_target_properties(Networking PROPERTIES LINKER_LANGUAGE CXX)
target_include_directories(Networking PUBLIC "include")
target_link_libraries(Networking PUBLIC Boost::headers Threads::Threads OpenSSL::SSL OpenSSL::Crypto)
if(WIN32)
	target_compile_definitions(Networking PUBLIC _WIN32_WINNT=0x0601)
	target_link_libraries(Networking PUBLIC crypt32 ws2_32)
endif()
if(MSVC)
	# Boost.Beast templates in WebSocketSession.cpp exceed MSVC's default COFF section limit in Debug builds
	set_source_files_properties("src/WebSocketSession.cpp" PROPERTIES COMPILE_OPTIONS "/bigobj")
endif()

if(NOT TARGET doctest::doctest)
	add_library(doctest INTERFACE)
	add_library(doctest::doctest ALIAS doctest)
	target_include_directories(doctest INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/doctest")
endif()
include("${CMAKE_CURRENT_SOURCE_DIR}/third_party/doctest/doctest.cmake")

option(NETWORKING_BUILD_TESTS "Build Networking test executables" OFF)
if(NETWORKING_BUILD_TESTS)
	add_executable(NetworkingTest
		"tests/main.cpp"
		"tests/Certificate.hpp"
		"tests/Certificate.cpp"
	)
	target_link_libraries(NetworkingTest PRIVATE Networking doctest::doctest)
	set_target_properties(NetworkingTest PROPERTIES FOLDER "Tests")
	doctest_discover_tests(NetworkingTest TEST_PREFIX "Networking.")
endif()
