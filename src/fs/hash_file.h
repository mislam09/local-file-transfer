#pragma once

#include <cstdint>
#include <functional>

#include "crypto/primitives.h"

namespace lft {

// Feeds the bytes [begin, end) of a file to the hasher, calling `tick` after every block so that
// callers can stay responsive. Returns false when the file ends before `end`.
bool hash_file(int fd, std::uint64_t begin, std::uint64_t end, Hasher& hasher,
               const std::function<void()>& tick);

// pread() that retries on EINTR and only returns less than asked for at the end of the file.
std::size_t read_at(int fd, MutableBytes out, std::uint64_t offset);

}  // namespace lft
