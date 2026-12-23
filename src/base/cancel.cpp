#include "base/cancel.h"

#include <fcntl.h>

#include <array>
#include <cerrno>

#include "base/error.h"

namespace lft {

Cancel::Cancel() {
  std::array<int, 2> ends{};
  if (::pipe(ends.data()) != 0) throw_errno(ErrorKind::io, "cannot create a pipe");
  read_end_ = UniqueFd(ends[0]);
  write_end_ = UniqueFd(ends[1]);
  for (const int fd : ends) {
    ::fcntl(fd, F_SETFD, FD_CLOEXEC);
    ::fcntl(fd, F_SETFL, O_NONBLOCK);
  }
}

void Cancel::request() noexcept {
  const int saved_errno = errno;
  requested_.store(true, std::memory_order_release);
  [[maybe_unused]] const auto written = ::write(write_end_.get(), "", 1);
  errno = saved_errno;
}

void Cancel::check() const {
  if (requested()) throw Error(ErrorKind::cancelled, "stopped");
}

}  // namespace lft
