#pragma once

#include <chrono>

#include "crypto/channel.h"
#include "transfer/authorise.h"

namespace lft {

// Tells the peer that this side is busy, not dead, while it hashes or waits without sending.
class Heartbeat {
 public:
  explicit Heartbeat(SecureChannel& channel) : channel_(channel) {}

  void tick() {
    const auto now = Socket::Clock::now();
    if (now - last_ < kInterval) return;
    last_ = now;
    send_message(channel_, KeepAlive{});
  }

  static constexpr auto kInterval = std::chrono::seconds(2);

 private:
  SecureChannel& channel_;
  Socket::Clock::time_point last_ = Socket::Clock::now();
};

}  // namespace lft
