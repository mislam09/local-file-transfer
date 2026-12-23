#pragma once

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>

#include "crypto/channel.h"
#include "proto/messages.h"

namespace lft {

// The sending half of a connection to a peer that waits for this side. A thread of its own sends
// keep-alives while the connection's thread is busy, because a single disk operation can take
// longer than the peer's patience. Everything for this peer has to be sent through here.
class Outgoing {
 public:
  explicit Outgoing(SecureChannel& channel);
  ~Outgoing();
  Outgoing(const Outgoing&) = delete;
  Outgoing& operator=(const Outgoing&) = delete;

  void send(const Message& message);
  // Ends the stream, and with it the keep-alives.
  void send_last(const Message& message);

  // Keep-alives stop while the connection's thread waits for the peer, which may not read then.
  void set_busy(bool busy);

  // Closes the connection. May be called by another connection's thread.
  void cut() noexcept;
  // True after cut(), and once a keep-alive could not be delivered.
  bool lost() const { return lost_; }
  // Throws when the connection is lost.
  void check() const;

 private:
  void run();

  SecureChannel& channel_;
  std::mutex mutex_;  // guards sending, busy_ and ended_
  std::condition_variable changed_;
  bool busy_ = false;
  bool ended_ = false;
  std::atomic<bool> lost_ = false;
  std::thread thread_;
};

}  // namespace lft
