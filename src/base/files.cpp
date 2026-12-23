#include "base/files.h"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>

#include <array>
#include <cerrno>

#include "base/error.h"

namespace lft {

std::optional<std::string> read_small_file(const std::filesystem::path& path, std::size_t limit) {
  const UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
  if (!fd) {
    if (errno == ENOENT) return {};
    throw_errno(ErrorKind::io, "cannot open " + path.string());
  }
  std::string content;
  std::array<char, 4096> chunk;
  for (;;) {
    const ssize_t count = ::read(fd.get(), chunk.data(), chunk.size());
    if (count < 0 && errno == EINTR) continue;
    if (count < 0) throw_errno(ErrorKind::io, "cannot read " + path.string());
    if (count == 0) return content;
    content.append(chunk.data(), static_cast<std::size_t>(count));
    if (content.size() > limit) throw Error(ErrorKind::io, path.string() + " is too large");
  }
}

void write_file_atomically(const std::filesystem::path& path, std::string_view content,
                           mode_t mode) {
  std::string temporary = path.string() + ".XXXXXX";
  const UniqueFd fd(::mkstemp(temporary.data()));
  if (!fd) throw_errno(ErrorKind::io, "cannot create a file next to " + path.string());
  try {
    std::string_view rest = content;
    while (!rest.empty()) {
      const ssize_t count = ::write(fd.get(), rest.data(), rest.size());
      if (count < 0 && errno == EINTR) continue;
      if (count < 0) throw_errno(ErrorKind::io, "cannot write " + path.string());
      rest.remove_prefix(static_cast<std::size_t>(count));
    }
    if (::fchmod(fd.get(), mode) != 0 || !flush_file(fd.get()) ||
        ::rename(temporary.c_str(), path.c_str()) != 0) {
      throw_errno(ErrorKind::io, "cannot write " + path.string());
    }
  } catch (...) {
    ::unlink(temporary.c_str());
    throw;
  }
}

FileLock FileLock::wait(const std::filesystem::path& path) {
  UniqueFd fd(::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600));
  if (!fd) throw_errno(ErrorKind::io, "cannot open " + path.string());
  while (::flock(fd.get(), LOCK_EX) != 0) {
    if (errno != EINTR) throw_errno(ErrorKind::io, "cannot lock " + path.string());
  }
  return FileLock(std::move(fd));
}

std::optional<FileLock> FileLock::try_lock(int directory_fd, const char* name) {
  UniqueFd fd(::openat(directory_fd, name, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
  if (!fd) throw_errno(ErrorKind::io, std::string("cannot open ") + name);
  if (::flock(fd.get(), LOCK_EX | LOCK_NB) != 0) {
    if (errno == EWOULDBLOCK) return {};
    throw_errno(ErrorKind::io, std::string("cannot lock ") + name);
  }
  return FileLock(std::move(fd));
}

bool flush_file(int fd) {
#ifdef F_BARRIERFSYNC
  // On macOS fsync() does not order writes inside the drive. The barrier does, and unlike
  // F_FULLFSYNC it does not wait for the drive to empty its cache.
  if (::fcntl(fd, F_BARRIERFSYNC) == 0) return true;
#endif
  return ::fsync(fd) == 0;
}

}  // namespace lft
