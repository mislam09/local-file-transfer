#pragma once

#include <cstdint>
#include <functional>
#include <string>

#include "base/fd.h"
#include "crypto/hash_thread.h"
#include "crypto/primitives.h"
#include "fs/destination.h"

namespace lft {

// The version of the source file that a transfer is about.
struct SourceStamp {
  std::uint64_t size = 0;
  std::int64_t modified_ns = 0;
  bool operator==(const SourceStamp&) const = default;
};

// A file that is still being received, stored in the destination's state directory as
// <key>.part, with <key>.journal next to it once it is worth resuming.
//
// The journal is append-only. It names the source version and then lists checkpoints: a length and
// the digest of all bytes up to it. After a crash the data file is read again from the start and
// compared with the checkpoints; only the part up to the last matching one is kept. Nothing is
// assumed about which writes reached the disk, or in which order.
class PartialFile {
 public:
  static constexpr std::uint64_t kCheckpointInterval = 4 * 1024 * 1024;

  // True when an earlier attempt left something that may be resumed.
  static bool can_resume(const Destination& destination, const std::string& key);
  // Deletes what an earlier attempt left, if anything.
  static void remove(const Destination& destination, const std::string& key) noexcept;

  // Opens or creates the file. Data from an earlier attempt is verified, which can take a while;
  // `tick` is called throughout. Data that belongs to another source version is dropped. New data
  // is hashed on the given thread, which several files can share as long as they take turns.
  PartialFile(const Destination& destination, HashThread& hash_thread, std::string key,
              const SourceStamp& stamp, const std::function<void()>& tick);

  // Keeps verified data for a later attempt unless the file was published or discarded.
  ~PartialFile();
  PartialFile(const PartialFile&) = delete;
  PartialFile& operator=(const PartialFile&) = delete;

  std::uint64_t length() const { return length_; }
  Digest digest();

  void append(Bytes data);
  void restart();
  void discard() noexcept;

  // Applies the metadata and flushes the data. The file is then ready for Destination::publish().
  void seal(mode_t mode);
  std::string data_name() const { return key_ + ".part"; }
  // Call after a successful publish.
  void mark_published() noexcept;

 private:
  std::string journal_name() const { return key_ + ".journal"; }
  void resume(const std::function<void()>& tick);
  void write_checkpoint();

  const Destination& destination_;
  HashThread& hash_thread_;
  std::string key_;
  SourceStamp stamp_;
  UniqueFd data_;
  UniqueFd journal_;
  std::uint64_t journal_length_ = 0;
  Hasher hasher_;  // may be in use by hash_thread_
  std::uint64_t length_ = 0;
  std::uint64_t checkpoint_ = 0;  // length covered by the last journal record
  std::uint64_t flushed_ = 0;
  bool finished_ = false;
};

struct PartialSummary {
  std::size_t files = 0;
  std::uint64_t bytes = 0;
};

// Removes leftovers that cannot be resumed and returns what remains.
PartialSummary sweep_partial_files(const Destination& destination);
// Removes everything and returns what was there.
PartialSummary remove_partial_files(const Destination& destination);

}  // namespace lft
