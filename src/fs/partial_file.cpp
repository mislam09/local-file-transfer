#include "fs/partial_file.h"

#include <dirent.h>
#include <fcntl.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <optional>
#include <set>

#include "base/error.h"
#include "base/files.h"
#include "fs/hash_file.h"

namespace lft {
namespace {

// Flushing now and then keeps the final flush short even on slow disks.
constexpr std::uint64_t kFlushInterval = 256 * 1024 * 1024;

constexpr std::size_t kCheck = 8;
using JournalHeader = std::array<std::uint8_t, 8 + 8 + 8 + kCheck>;
using JournalRecord = std::array<std::uint8_t, 8 + 32 + kCheck>;

void put_u64(std::uint8_t* out, std::uint64_t value) {
  for (int i = 0; i < 8; ++i) out[i] = static_cast<std::uint8_t>(value >> (8 * i));
}

std::uint64_t get_u64(const std::uint8_t* in) {
  std::uint64_t value = 0;
  for (int i = 7; i >= 0; --i) value = value << 8 | in[i];
  return value;
}

JournalHeader make_header(const SourceStamp& stamp) {
  JournalHeader header{};
  std::memcpy(header.data(), "lftjrnl1", 8);
  put_u64(header.data() + 8, stamp.size);
  put_u64(header.data() + 16, static_cast<std::uint64_t>(stamp.modified_ns));
  const Digest check = hash_parts("lft journal header", {Bytes(header).first(24)});
  std::memcpy(header.data() + 24, check.data(), kCheck);
  return header;
}

// The check covers the header too, so records cannot be mistaken for those of another source.
JournalRecord make_record(const JournalHeader& header, std::uint64_t length, const Digest& digest) {
  JournalRecord record{};
  put_u64(record.data(), length);
  std::memcpy(record.data() + 8, digest.data(), digest.size());
  const Digest check = hash_parts("lft journal record", {header, Bytes(record).first(40)});
  std::memcpy(record.data() + 40, check.data(), kCheck);
  return record;
}

void write_at(int fd, Bytes data, std::uint64_t offset) {
  while (!data.empty()) {
    const ssize_t count = ::pwrite(fd, data.data(), data.size(), static_cast<off_t>(offset));
    if (count < 0) {
      if (errno == EINTR) continue;
      throw_errno(ErrorKind::io, "write failed");
    }
    data = data.subspan(static_cast<std::size_t>(count));
    offset += static_cast<std::uint64_t>(count);
  }
}

void truncate_to(int fd, std::uint64_t length) {
  while (::ftruncate(fd, static_cast<off_t>(length)) != 0) {
    if (errno != EINTR) throw_errno(ErrorKind::io, "cannot truncate a partial file");
  }
}

UniqueFd open_state_file(int directory, const std::string& name, int extra_flags) {
  const int flags = O_RDWR | O_NOFOLLOW | O_CLOEXEC | extra_flags;
  UniqueFd fd(::openat(directory, name.c_str(), flags, 0600));
  // A crash between seal() and publish() leaves the final, possibly read-only, permissions.
  if (!fd && errno == EACCES && ::fchmodat(directory, name.c_str(), 0600, 0) == 0) {
    fd = UniqueFd(::openat(directory, name.c_str(), flags, 0600));
  }
  return fd;
}

template <typename Visitor>
void for_each_state_file(const Destination& destination, Visitor&& visit) {
  UniqueFd fd(::openat(destination.state_fd(), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  const std::unique_ptr<DIR, int (*)(DIR*)> directory(::fdopendir(fd.get()), &::closedir);
  if (!directory) throw_errno(ErrorKind::io, "cannot list partial files");
  fd.release();
  while (const dirent* entry = ::readdir(directory.get())) {
    const std::string_view name = entry->d_name;
    if (name.ends_with(".part") || name.ends_with(".journal") || name.ends_with(kProbeSuffix)) {
      visit(std::string(name));
    }
  }
}

}  // namespace

bool PartialFile::can_resume(const Destination& destination, const std::string& key) {
  return ::faccessat(destination.state_fd(), (key + ".journal").c_str(), F_OK,
                     AT_SYMLINK_NOFOLLOW) == 0;
}

PartialFile::PartialFile(const Destination& destination, HashThread& hash_thread, std::string key,
                         const SourceStamp& stamp, const std::function<void()>& tick)
    : destination_(destination), hash_thread_(hash_thread), key_(std::move(key)), stamp_(stamp) {
  data_ = open_state_file(destination_.state_fd(), data_name(), O_CREAT);
  if (!data_) throw_errno(ErrorKind::io, "cannot create a partial file");
  journal_ = open_state_file(destination_.state_fd(), journal_name(), 0);
  if (journal_) resume(tick);
  if (length_ == 0) restart();
}

PartialFile::~PartialFile() {
  hash_thread_.wait();
  if (finished_) return;
  if (length_ < kCheckpointInterval) {
    discard();
    return;
  }
  try {
    write_checkpoint();
  } catch (const std::exception&) {
    // The disk may be full. Earlier checkpoints still describe the data that did arrive.
  }
}

void PartialFile::resume(const std::function<void()>& tick) {
  const JournalHeader expected = make_header(stamp_);
  JournalHeader header{};
  if (read_at(journal_.get(), header, 0) != header.size() || header != expected) return;
  journal_length_ = header.size();

  Hasher running;
  std::uint64_t position = 0;
  for (;;) {
    JournalRecord record{};
    if (read_at(journal_.get(), record, journal_length_) != record.size()) break;
    const std::uint64_t length = get_u64(record.data());
    Digest digest;
    std::memcpy(digest.data(), record.data() + 8, digest.size());
    if (record != make_record(header, length, digest)) break;
    if (length <= position || length > stamp_.size) break;
    if (!hash_file(data_.get(), position, length, running, tick)) break;
    if (running.digest() != digest) break;
    position = length;
    journal_length_ += record.size();
    hasher_ = running;
    length_ = checkpoint_ = flushed_ = length;
  }
  truncate_to(data_.get(), length_);
  truncate_to(journal_.get(), journal_length_);
}

Digest PartialFile::digest() {
  hash_thread_.wait();
  return hasher_.digest();
}

void PartialFile::append(Bytes data) {
  // Hashing starts first to overlap with the write. If the write fails, the digest is ahead of the
  // file and the last checkpoint will not match, which costs one interval when resuming.
  hash_thread_.update(hasher_, data);
  write_at(data_.get(), data, length_);
  length_ += data.size();
  if (length_ - checkpoint_ >= kCheckpointInterval) write_checkpoint();
  if (length_ - flushed_ >= kFlushInterval) {
    if (!flush_file(data_.get())) throw_errno(ErrorKind::io, "write failed");
    flushed_ = length_;
  }
}

void PartialFile::write_checkpoint() {
  if (checkpoint_ == length_) return;
  const JournalHeader header = make_header(stamp_);
  if (!journal_) {
    journal_ = open_state_file(destination_.state_fd(), journal_name(), O_CREAT | O_TRUNC);
    if (!journal_) throw_errno(ErrorKind::io, "cannot create a journal");
    write_at(journal_.get(), header, 0);
    journal_length_ = header.size();
  }
  const JournalRecord record = make_record(header, length_, digest());
  write_at(journal_.get(), record, journal_length_);
  journal_length_ += record.size();
  checkpoint_ = length_;
}

void PartialFile::restart() {
  // The journal goes first: data without a journal is never trusted.
  journal_.reset();
  ::unlinkat(destination_.state_fd(), journal_name().c_str(), 0);
  truncate_to(data_.get(), 0);
  hash_thread_.wait();
  hasher_ = Hasher();
  length_ = checkpoint_ = flushed_ = journal_length_ = 0;
}

void PartialFile::remove(const Destination& destination, const std::string& key) noexcept {
  ::unlinkat(destination.state_fd(), (key + ".journal").c_str(), 0);
  ::unlinkat(destination.state_fd(), (key + ".part").c_str(), 0);
}

void PartialFile::discard() noexcept {
  remove(destination_, key_);
  finished_ = true;
}

void PartialFile::seal(mode_t mode) {
  // Floor division, so that times before 1970 keep a non-negative nanosecond part.
  constexpr std::int64_t kSecond = 1'000'000'000;
  std::int64_t seconds = stamp_.modified_ns / kSecond;
  std::int64_t nanoseconds = stamp_.modified_ns % kSecond;
  if (nanoseconds < 0) {
    nanoseconds += kSecond;
    --seconds;
  }
  std::array<timespec, 2> times{};
  times[0].tv_nsec = UTIME_OMIT;
  times[1].tv_sec = static_cast<time_t>(seconds);
  times[1].tv_nsec = static_cast<long>(nanoseconds);
  // The file belongs to this process, so a refusal means that the file system (FAT, for example)
  // cannot store the value. The contents matter more.
  auto applied = [](int status) { return status == 0 || errno == EPERM || errno == ENOTSUP; };
  if (!applied(::fchmod(data_.get(), (mode & 0777) & ~destination_.umask_bits()))) {
    throw_errno(ErrorKind::io, "cannot set permissions");
  }
  if (!applied(::futimens(data_.get(), times.data()))) {
    throw_errno(ErrorKind::io, "cannot set the modification time");
  }
  if (!flush_file(data_.get())) throw_errno(ErrorKind::io, "write failed");
}

void PartialFile::mark_published() noexcept {
  if (journal_) ::unlinkat(destination_.state_fd(), journal_name().c_str(), 0);
  finished_ = true;
}

PartialSummary sweep_partial_files(const Destination& destination) {
  std::set<std::string> data;
  std::set<std::string> journals;
  for_each_state_file(destination, [&](const std::string& name) {
    if (name.ends_with(kProbeSuffix)) {
      ::unlinkat(destination.state_fd(), name.c_str(), 0);
      return;
    }
    const auto dot = name.rfind('.');
    (name.ends_with(".part") ? data : journals).insert(name.substr(0, dot));
  });
  PartialSummary summary;
  for (const std::string& key : data) {
    const std::string name = key + ".part";
    struct stat info {};
    if (journals.erase(key) == 0) {
      ::unlinkat(destination.state_fd(), name.c_str(), 0);
    } else if (::fstatat(destination.state_fd(), name.c_str(), &info, AT_SYMLINK_NOFOLLOW) == 0) {
      ++summary.files;
      summary.bytes += static_cast<std::uint64_t>(info.st_size);
    }
  }
  for (const std::string& key : journals) {
    ::unlinkat(destination.state_fd(), (key + ".journal").c_str(), 0);
  }
  return summary;
}

PartialSummary remove_partial_files(const Destination& destination) {
  const PartialSummary summary = sweep_partial_files(destination);
  for_each_state_file(destination, [&](const std::string& name) {
    ::unlinkat(destination.state_fd(), name.c_str(), 0);
  });
  return summary;
}

}  // namespace lft
