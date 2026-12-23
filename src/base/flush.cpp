#include <fcntl.h>
#include <unistd.h>

#include "base/files.h"

namespace lft {

bool flush_file(int fd) {
#ifdef F_BARRIERFSYNC
  // On macOS fsync() does not order writes inside the drive. The barrier does, and unlike
  // F_FULLFSYNC it does not wait for the drive to empty its cache.
  if (::fcntl(fd, F_BARRIERFSYNC) == 0) return true;
#endif
  return ::fsync(fd) == 0;
}

void flush_file_system(int directory_fd) {
#ifdef __APPLE__
  // One full flush makes everything written before it durable.
  if (::fcntl(directory_fd, F_FULLFSYNC) == 0) return;
  ::fsync(directory_fd);
#else
  ::syncfs(directory_fd);
#endif
}

}  // namespace lft
