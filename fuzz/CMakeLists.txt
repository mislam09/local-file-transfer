foreach(target messages paths)
  add_executable(fuzz_${target} fuzz_${target}.cpp)
  target_link_libraries(fuzz_${target} PRIVATE lft_core)
  target_link_options(fuzz_${target} PRIVATE -fsanitize=fuzzer)
endforeach()
# The library needs coverage instrumentation too, or the fuzzer runs blind.
target_compile_options(lft_core PRIVATE -fsanitize=fuzzer-no-link)
