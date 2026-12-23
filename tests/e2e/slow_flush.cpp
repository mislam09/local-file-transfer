#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <thread>

#include "base/files.h"

namespace {
void wait_for_disk(const char* variable) {
  const char* seconds = std::getenv(variable);
  std::this_thread::sleep_for(std::chrono::duration<double>(seconds ? std::atof(seconds) : 0));
}
}  // namespace

// Behaves like a disk that needs LFT_FLUSH_SECONDS for every file and LFT_FINAL_FLUSH_SECONDS for
// the flush at the end of a transfer.
bool lft::flush_file(int fd) {
  wait_for_disk("LFT_FLUSH_SECONDS");
  return ::fsync(fd) == 0;
}

void lft::flush_file_system(int) { wait_for_disk("LFT_FINAL_FLUSH_SECONDS"); }
