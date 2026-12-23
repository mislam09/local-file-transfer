#pragma once

#include <chrono>
#include <cstdint>
#include <mutex>

#include "base/cancel.h"

namespace lft {

// Spreads sending evenly over time. Shared by all streams of a transfer.
class RateLimiter {
 public:
  // Zero means unlimited.
  explicit RateLimiter(std::uint64_t bytes_per_second) : rate_(bytes_per_second) {}

  // The largest block to send at once, small enough that a slow limit still sends several blocks a
  // second and the peer does not run into its idle timeout.
  std::size_t block_size(std::size_t preferred) const;

  // Waits until the bytes may be sent. Throws Error{cancelled} when stopped.
  void wait(std::size_t bytes, const Cancel& cancel);

 private:
  using Clock = std::chrono::steady_clock;
  const std::uint64_t rate_;
  std::mutex mutex_;
  Clock::time_point next_{};
};

// Sleeps unless a stop is requested, in which case it throws Error{cancelled}.
void sleep_for(std::chrono::nanoseconds duration, const Cancel& cancel);

}  // namespace lft
