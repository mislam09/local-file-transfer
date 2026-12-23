#include "fs/hash_file.h"

#include <unistd.h>

#include <algorithm>
#include <vector>

#include "base/error.h"

namespace lft {

std::size_t read_at(int fd, MutableBytes out, std::uint64_t offset) {
  std::size_t done = 0;
  while (done < out.size()) {
    const ssize_t count =
        ::pread(fd, out.data() + done, out.size() - done, static_cast<off_t>(offset + done));
    if (count == 0) break;
    if (count > 0) {
      done += static_cast<std::size_t>(count);
    } else if (errno != EINTR) {
      throw_errno(ErrorKind::io, "read failed");
    }
  }
  return done;
}

bool hash_file(int fd, std::uint64_t begin, std::uint64_t end, Hasher& hasher,
               const std::function<void()>& tick) {
  std::vector<std::uint8_t> buffer(256 * 1024);
  while (begin < end) {
    const auto want = static_cast<std::size_t>(std::min<std::uint64_t>(buffer.size(), end - begin));
    const std::size_t count = read_at(fd, MutableBytes(buffer).first(want), begin);
    hasher.update(Bytes(buffer).first(count));
    begin += count;
    if (count < want) return false;
    tick();
  }
  return true;
}

}  // namespace lft
