#pragma once

#include <chrono>
#include <condition_variable>
#include <map>
#include <mutex>
#include <optional>
#include <string>

#include "net/socket.h"
#include "proto/messages.h"

namespace lft {

// Makes sure that only one connection writes a given partial file.
class ActiveFiles {
 public:
  class Claim {
   public:
    Claim(Claim&& other) noexcept : owner_(std::exchange(other.owner_, nullptr)),
                                    key_(std::move(other.key_)) {}
    Claim& operator=(Claim&&) = delete;
    ~Claim();

   private:
    friend class ActiveFiles;
    Claim(ActiveFiles& owner, std::string key) : owner_(&owner), key_(std::move(key)) {}
    ActiveFiles* owner_;
    std::string key_;
  };

  // A sender that lost its connection comes back with the same transfer ID, possibly while the old
  // connection still looks alive here. In that case the old one is cut off. A claim by any other
  // transfer is waited for briefly. Returns nothing when the file stays busy.
  std::optional<Claim> claim(const std::string& key, const TransferId& transfer, Socket& socket);

 private:
  struct Holder {
    TransferId transfer;
    Socket* socket;
  };
  static constexpr auto kPatience = std::chrono::seconds(5);

  std::mutex mutex_;
  std::condition_variable released_;
  std::map<std::string, Holder> holders_;
};

}  // namespace lft
