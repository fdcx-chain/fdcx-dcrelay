cmake_minimum_required(VERSION 3.16)
project(fdcxdcrelay CXX)

# Like the node, miner and pool: build out-of-tree (cmake -B build), Release by default.
if(NOT CMAKE_BUILD_TYPE)
	set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_compile_options(-Wall -Wextra)

find_package(OpenSSL REQUIRED)

add_executable(fdcx-dcrelay src/main.cpp)
target_link_libraries(fdcx-dcrelay OpenSSL::SSL OpenSSL::Crypto)

if(WIN32)
	target_link_libraries(fdcx-dcrelay ws2_32)
endif()

install(TARGETS fdcx-dcrelay RUNTIME DESTINATION bin)
