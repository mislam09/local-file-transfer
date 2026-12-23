#pragma once

#include <condition_variable>
#include <mutex>
#include <thread>
#include <vector>

#include "crypto/primitives.h"

namespace lft {

// Hashes large blocks on a second thread, so that hashing overlaps with encryption and disk access.
// These take similar amounts of processor time, and a single file has no other parallelism.
class HashThread {
 public:
  HashThread() = default;
  ~HashThread();
  HashThread(const HashThread&) = delete;
  HashThread& operator=(const HashThread&) = delete;

  // Adds a block to the hasher. The block is copied and may be reused at once; the hasher may not
  // be touched until wait() has returned. Small blocks are hashed right here.
  void update(Hasher& hasher, Bytes block);

  // Returns when nothing is left to hash.
  void wait();

 private:
  static constexpr std::size_t kSmallBlock = 32 * 1024;
  void run();

  std::mutex mutex_;
  std::condition_variable changed_;
  Hasher* target_ = nullptr;  // set while block_ still has to be hashed
  std::vector<std::uint8_t> block_;
  bool stop_ = false;
  std::thread thread_;  // started for the first large block
};

}  // namespace lft
