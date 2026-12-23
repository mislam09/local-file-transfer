# Provides the target lft::sodium.
#
# LFT_SODIUM=AUTO    use an installed libsodium, otherwise build the pinned release
# LFT_SODIUM=SYSTEM  require an installed libsodium
# LFT_SODIUM=PINNED  always build the pinned release

set(LFT_SODIUM AUTO CACHE STRING "Where libsodium comes from: AUTO, SYSTEM or PINNED")
set_property(CACHE LFT_SODIUM PROPERTY STRINGS AUTO SYSTEM PINNED)

# Before changing the hash, check the archive against the signature published next to it.
set(LFT_SODIUM_VERSION 1.0.23)
set(LFT_SODIUM_SHA256 7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4)

add_library(lft_sodium INTERFACE)
add_library(lft::sodium ALIAS lft_sodium)

if(NOT LFT_SODIUM STREQUAL "PINNED")
  find_path(SODIUM_INCLUDE_DIR sodium.h)
  find_library(SODIUM_LIBRARY NAMES sodium)
  if(SODIUM_INCLUDE_DIR AND SODIUM_LIBRARY)
    message(STATUS "libsodium: ${SODIUM_LIBRARY}")
    target_include_directories(lft_sodium SYSTEM INTERFACE ${SODIUM_INCLUDE_DIR})
    target_link_libraries(lft_sodium INTERFACE ${SODIUM_LIBRARY})
    return()
  endif()
  if(LFT_SODIUM STREQUAL "SYSTEM")
    message(FATAL_ERROR "libsodium was not found. Install it or configure with -DLFT_SODIUM=PINNED.")
  endif()
endif()

message(STATUS "libsodium: building pinned release ${LFT_SODIUM_VERSION}")
include(ExternalProject)
set(sodium_prefix ${CMAKE_BINARY_DIR}/libsodium)
set(sodium_archive ${sodium_prefix}/lib/libsodium.a)
find_program(LFT_MAKE NAMES gmake make REQUIRED)
ExternalProject_Add(libsodium_pinned
  URL https://github.com/jedisct1/libsodium/releases/download/${LFT_SODIUM_VERSION}-RELEASE/libsodium-${LFT_SODIUM_VERSION}.tar.gz
  URL_HASH SHA256=${LFT_SODIUM_SHA256}
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
  PREFIX ${sodium_prefix}
  CONFIGURE_COMMAND <SOURCE_DIR>/configure --prefix=${sodium_prefix} --disable-shared --enable-static
                    --with-pic --quiet CC=${CMAKE_C_COMPILER}
  BUILD_COMMAND ${LFT_MAKE} -j4 --quiet
  INSTALL_COMMAND ${LFT_MAKE} install --quiet
  BUILD_BYPRODUCTS ${sodium_archive}
  LOG_CONFIGURE TRUE LOG_BUILD TRUE LOG_INSTALL TRUE)
file(MAKE_DIRECTORY ${sodium_prefix}/include)
add_dependencies(lft_sodium libsodium_pinned)
target_include_directories(lft_sodium SYSTEM INTERFACE ${sodium_prefix}/include)
target_link_libraries(lft_sodium INTERFACE ${sodium_archive})
