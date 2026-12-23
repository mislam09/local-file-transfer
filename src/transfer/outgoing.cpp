#include "transfer/outgoing.h"

#include <exception>

#include "base/error.h"
#include "transfer/authorise.h"
#include "transfer/heartbeat.h"

namespace lft {

Outgoing::Outgoing(SecureChannel& channel) : channel_(channel), thread_([this] { run(); }) {}

Outgoing::~Outgoing() {
  {
    const std::lock_guard lock(mutex_);
    ended_ = true;
  }
  changed_.notify_all();
  thread_.join();
}

void Outgoing::send(const Message& message) {
  const std::lock_guard lock(mutex_);
  send_message(channel_, message);
}

void Outgoing::send_last(const Message& message) {
  const std::lock_guard lock(mutex_);
  ended_ = true;
  send_last_message(channel_, message);
}

void Outgoing::set_busy(bool busy) {
  const std::lock_guard lock(mutex_);
  busy_ = busy;
}

void Outgoing::cut() noexcept {
  lost_ = true;
  channel_.socket().shutdown();
}

void Outgoing::check() const {
  if (lost_) throw Error(ErrorKind::network, "lost the connection");
}

void Outgoing::run() {
  std::unique_lock lock(mutex_);
  while (!changed_.wait_for(lock, Heartbeat::kInterval, [this] { return ended_; })) {
    if (!busy_) continue;
    try {
      send_message(channel_, KeepAlive{});
    } catch (const std::exception&) {
      cut();  // part of a record may be on its way, so nothing can follow it
      return;
    }
  }
}

}  // namespace lft
