set(CMAKE_CXX_STANDARD 17)
project(Networking)

set(HEADERS 
	"include/TCPServer.hpp"
	"include/TCPClient.hpp"
	"include/Message.hpp"
	"include/Utility.hpp"
	"include/ThreadSafeQueue.hpp"
	"include/TLSConfig.hpp"
	)

set(SOURCES 
	"src/TCPServer.cpp"
	"src/TCPClient.cpp"
	"src/Utility.cpp"
	"src/TLSConfig.cpp"
	)

if (MSVC)
	add_definitions(-D_WIN32_WINNT=0x0601)
endif (MSVC)

find_package(Boost REQUIRED) # Boost.Asio is header-only
set(OPENSSL_USE_STATIC_LIBS TRUE)
find_package(OpenSSL 3.5 REQUIRED)

add_library(Networking STATIC ${SOURCES} ${HEADERS})
set_target_properties(Networking PROPERTIES LINKER_LANGUAGE CXX)
target_include_directories(Networking PUBLIC "include" $ENV{BOOST_ROOT})
target_link_libraries(Networking PUBLIC Boost::headers OpenSSL::SSL OpenSSL::Crypto)
if(WIN32)
	target_link_libraries(Networking PUBLIC crypt32 ws2_32)
endif()

option(NETWORKING_BUILD_TESTS "Build Networking test executables" OFF)
if(NETWORKING_BUILD_TESTS)
	add_executable(NetworkingTest
		"tests/main.cpp"
		"tests/Certificate.hpp"
		"tests/Certificate.cpp"
	)
	target_link_libraries(NetworkingTest PRIVATE Networking)
	set_target_properties(NetworkingTest PROPERTIES FOLDER "Tests")
	add_test(NAME NetworkingTest COMMAND NetworkingTest)
endif()