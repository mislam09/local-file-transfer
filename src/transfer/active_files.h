#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>

#include "proto/messages.h"
#include "transfer/outgoing.h"

namespace lft {

// Makes sure that only one connection writes a given partial file.
class ActiveFiles {
 public:
  class Claim {
   public:
    Claim(Claim&& other) noexcept
        : owner_(std::exchange(other.owner_, nullptr)), key_(std::move(other.key_)) {}
    Claim& operator=(Claim&&) = delete;
    ~Claim();

   private:
    friend class ActiveFiles;
    Claim(ActiveFiles& owner, std::string key) : owner_(&owner), key_(std::move(key)) {}
    ActiveFiles* owner_;
    std::string key_;
  };

  // A sender that lost its connection comes back with the same transfer ID, possibly while the old
  // connection still looks alive here. In that case the old one is cut off. A holder without a
  // connection lets go once it has saved its state, and is waited for however long its disk takes.
  // Any other holder is waited for briefly. Returns nothing when the file stays busy. `tick` is
  // called throughout and may throw to end the wait.
  std::optional<Claim> claim(const std::string& key, const TransferId& transfer,
                             Outgoing& connection, const std::function<void()>& tick);

 private:
  struct Holder {
    TransferId transfer;
    Outgoing* connection;
    std::uint64_t ticket;  // orders the claims by when they were made
  };
  // Long enough to notice that the holder's peer is gone: the first keep-alive after that is
  // rejected, and the next one fails.
  static constexpr auto kPatience = std::chrono::seconds(10);

  std::mutex mutex_;
  std::condition_variable released_;
  std::map<std::string, Holder> holders_;
  std::uint64_t next_ticket_ = 0;
};

}  // namespace lft
