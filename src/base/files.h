#pragma once

#include <sys/types.h>

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

#include "base/fd.h"

namespace lft {

// Returns nothing when the file does not exist. Throws for other errors and for files over the
// limit.
std::optional<std::string> read_small_file(const std::filesystem::path& path, std::size_t limit);

// Replaces the file through a temporary file and a rename, so readers see the old or the new
// content.
void write_file_atomically(const std::filesystem::path& path, std::string_view content,
                           mode_t mode);

// Holds an exclusive advisory lock on a file until destroyed.
class FileLock {
 public:
  static FileLock wait(const std::filesystem::path& path);
  static std::optional<FileLock> try_lock(int directory_fd, const char* name);

 private:
  explicit FileLock(UniqueFd fd) : fd_(std::move(fd)) {}
  UniqueFd fd_;
};

// Flushes a file's data so that it cannot be lost while a later rename survives.
bool flush_file(int fd);
// Makes everything durable that was written to the file system of an open directory, as far as the
// system allows.
void flush_file_system(int directory_fd);

}  // namespace lft
