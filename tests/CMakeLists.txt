# doctest is a single MIT-licensed header, pinned by hash.
include(FetchContent)
FetchContent_Declare(doctest
  URL https://raw.githubusercontent.com/doctest/doctest/v2.4.12/doctest/doctest.h
  URL_HASH SHA256=94029a7d32da24a56249658147dbd2b33ff0b9ed665295cbbaf19aafff5b0ced
  DOWNLOAD_NO_EXTRACT TRUE)
FetchContent_MakeAvailable(doctest)

add_executable(lft_unit_tests
  unit/main.cpp
  unit/arguments_test.cpp
  unit/destination_test.cpp
  unit/handshake_test.cpp
  unit/hash_thread_test.cpp
  unit/hostile_receiver_test.cpp
  unit/hostile_sender_test.cpp
  unit/identity_test.cpp
  unit/messages_test.cpp
  unit/partial_file_test.cpp
  unit/path_rules_test.cpp
  unit/socket_test.cpp
  unit/source_test.cpp
  unit/text_test.cpp)
target_include_directories(lft_unit_tests SYSTEM PRIVATE ${doctest_SOURCE_DIR})
target_link_libraries(lft_unit_tests PRIVATE lft_core)
add_test(NAME unit COMMAND lft_unit_tests)

# The program on a slow disk: this source replaces base/flush.cpp from the library.
add_executable(lft_slow_disk ${PROJECT_SOURCE_DIR}/src/main.cpp e2e/slow_flush.cpp)
target_link_libraries(lft_slow_disk PRIVATE lft_core)

find_package(Python3 3.9 COMPONENTS Interpreter)
if(Python3_FOUND)
  foreach(suite transfer pairing recovery faults disk slow_disk)
    add_test(NAME e2e_${suite}
             COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/e2e/test_${suite}.py)
    set_tests_properties(e2e_${suite} PROPERTIES
      ENVIRONMENT "LFT_BINARY=$<TARGET_FILE:lft>;LFT_SLOW_BINARY=$<TARGET_FILE:lft_slow_disk>"
      TIMEOUT 600)
  endforeach()
  # Both look for free ports in the same range without being able to retry.
  set_tests_properties(unit e2e_pairing PROPERTIES RESOURCE_LOCK ports)
else()
  message(STATUS "Python 3 was not found; the end-to-end tests are not registered.")
endif()
