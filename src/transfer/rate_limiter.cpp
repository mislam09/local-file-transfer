#include "transfer/rate_limiter.h"

#include <poll.h>

#include <algorithm>

namespace lft {

std::size_t RateLimiter::block_size(std::size_t preferred) const {
  if (rate_ == 0) return preferred;
  return static_cast<std::size_t>(std::clamp<std::uint64_t>(rate_ / 8, 1024, preferred));
}

void RateLimiter::wait(std::size_t bytes, const Cancel& cancel) {
  if (rate_ == 0) return;
  Clock::time_point turn;
  {
    const std::lock_guard lock(mutex_);
    turn = std::max(next_, Clock::now());
    next_ = turn + std::chrono::nanoseconds(static_cast<std::uint64_t>(
                       1e9 * static_cast<double>(bytes) / static_cast<double>(rate_)));
  }
  sleep_for(turn - Clock::now(), cancel);
}

void sleep_for(std::chrono::nanoseconds duration, const Cancel& cancel) {
  const auto end = std::chrono::steady_clock::now() + duration;
  for (;;) {
    cancel.check();
    const auto left =
        std::chrono::ceil<std::chrono::milliseconds>(end - std::chrono::steady_clock::now());
    if (left.count() <= 0) return;
    pollfd fd{cancel.fd(), POLLIN, 0};
    ::poll(&fd, 1, static_cast<int>(std::min<long long>(left.count(), 60'000)));
  }
}

}  // namespace lft
