cmake_minimum_required(VERSION 3.24)
project(lft VERSION 0.1.2 DESCRIPTION "Encrypted, resumable file transfer on a local network"
        LANGUAGES C CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

if(NOT (APPLE OR CMAKE_SYSTEM_NAME STREQUAL "Linux"))
  message(FATAL_ERROR "lft supports macOS and Linux.")
endif()

option(LFT_BUILD_TESTS "Build the tests" ${PROJECT_IS_TOP_LEVEL})
option(LFT_BUILD_FUZZERS "Build the libFuzzer targets (needs Clang with libFuzzer)" OFF)
option(LFT_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
set(LFT_SANITIZE "" CACHE STRING "Sanitizers to build with, for example address,undefined")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(cmake/Sodium.cmake)
find_package(Threads REQUIRED)
include(GNUInstallDirs)

if(LFT_SANITIZE)
  add_compile_options(-fsanitize=${LFT_SANITIZE} -fno-omit-frame-pointer
                      -fno-sanitize-recover=all)
  add_link_options(-fsanitize=${LFT_SANITIZE})
endif()

add_library(lft_core STATIC
  src/base/cancel.cpp
  src/base/error.cpp
  src/base/files.cpp
  src/base/flush.cpp
  src/base/text.cpp
  src/cli/arguments.cpp
  src/cli/commands.cpp
  src/cli/console.cpp
  src/crypto/channel.cpp
  src/crypto/handshake.cpp
  src/crypto/hash_thread.cpp
  src/crypto/identity.cpp
  src/crypto/pairing.cpp
  src/crypto/peers.cpp
  src/crypto/primitives.cpp
  src/fs/destination.cpp
  src/fs/hash_file.cpp
  src/fs/partial_file.cpp
  src/fs/path_rules.cpp
  src/fs/source.cpp
  src/net/socket.cpp
  src/proto/messages.cpp
  src/transfer/active_files.cpp
  src/transfer/authorise.cpp
  src/transfer/outgoing.cpp
  src/transfer/rate_limiter.cpp
  src/transfer/receiver.cpp
  src/transfer/sender.cpp)
target_include_directories(lft_core PUBLIC src)
target_link_libraries(lft_core PUBLIC lft::sodium Threads::Threads)
target_compile_definitions(lft_core PRIVATE LFT_VERSION="${PROJECT_VERSION}")
target_compile_options(lft_core PUBLIC -Wall -Wextra -Wpedantic -Wshadow
                       $<$<BOOL:${LFT_WARNINGS_AS_ERRORS}>:-Werror>)

add_executable(lft src/main.cpp)
target_link_libraries(lft PRIVATE lft_core)
install(TARGETS lft RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

if(LFT_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

if(LFT_BUILD_FUZZERS)
  add_subdirectory(fuzz)
endif()
