#include "transfer/active_files.h"

namespace lft {

std::optional<ActiveFiles::Claim> ActiveFiles::claim(const std::string& key,
                                                     const TransferId& transfer,
                                                     Outgoing& connection,
                                                     const std::function<void()>& tick) {
  const auto give_up = std::chrono::steady_clock::now() + kPatience;
  std::unique_lock lock(mutex_);
  const std::uint64_t ticket = next_ticket_++;
  for (;;) {
    const auto found = holders_.find(key);
    if (found == holders_.end()) break;
    const Holder& holder = found->second;
    // An older connection of the same transfer: the sender has replaced it. The ticket keeps a
    // replaced connection that is itself still waiting from cutting off its successor.
    if (holder.transfer == transfer && holder.connection != &connection && holder.ticket < ticket) {
      holder.connection->cut();
    }
    if (!holder.connection->lost() && std::chrono::steady_clock::now() >= give_up) return {};
    released_.wait_for(lock, std::chrono::milliseconds(100));
    tick();
  }
  holders_.emplace(key, Holder{transfer, &connection, ticket});
  return Claim(*this, key);
}

ActiveFiles::Claim::~Claim() {
  if (owner_ == nullptr) return;
  const std::lock_guard lock(owner_->mutex_);
  owner_->holders_.erase(key_);
  owner_->released_.notify_all();
}

}  // namespace lft
