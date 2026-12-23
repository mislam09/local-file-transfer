#pragma once

#include <atomic>

#include "base/fd.h"

namespace lft {

// A one-way stop signal that blocking calls can poll. Once requested, fd() stays readable, so every
// thread that waits on it wakes up.
class Cancel {
 public:
  Cancel();

  void request() noexcept;  // async-signal-safe
  bool requested() const noexcept { return requested_.load(std::memory_order_acquire); }
  int fd() const noexcept { return read_end_.get(); }

  // Throws Error{cancelled} once a stop has been requested.
  void check() const;

 private:
  static_assert(std::atomic<bool>::is_always_lock_free);
  std::atomic<bool> requested_ = false;
  UniqueFd read_end_;
  UniqueFd write_end_;
};

}  // namespace lft
