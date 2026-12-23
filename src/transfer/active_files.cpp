#include "transfer/active_files.h"

namespace lft {

std::optional<ActiveFiles::Claim> ActiveFiles::claim(const std::string& key,
                                                     const TransferId& transfer, Socket& socket) {
  std::unique_lock lock(mutex_);
  if (const auto holder = holders_.find(key); holder != holders_.end() &&
                                              holder->second.transfer == transfer &&
                                              holder->second.socket != &socket) {
    holder->second.socket->shutdown();
  }
  if (!released_.wait_for(lock, kPatience, [&] { return !holders_.contains(key); })) return {};
  holders_.emplace(key, Holder{transfer, &socket});
  return Claim(*this, key);
}

ActiveFiles::Claim::~Claim() {
  if (owner_ == nullptr) return;
  const std::lock_guard lock(owner_->mutex_);
  owner_->holders_.erase(key_);
  owner_->released_.notify_all();
}

}  // namespace lft
