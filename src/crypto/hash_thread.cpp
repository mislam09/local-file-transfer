#include "crypto/hash_thread.h"

namespace lft {

HashThread::~HashThread() {
  if (!thread_.joinable()) return;
  {
    const std::lock_guard lock(mutex_);
    stop_ = true;
  }
  changed_.notify_all();
  thread_.join();
}

void HashThread::update(Hasher& hasher, Bytes block) {
  wait();
  if (block.size() < kSmallBlock) {
    hasher.update(block);
    return;
  }
  if (!thread_.joinable()) thread_ = std::thread([this] { run(); });
  {
    const std::lock_guard lock(mutex_);
    block_.assign(block.begin(), block.end());
    target_ = &hasher;
  }
  changed_.notify_all();
}

void HashThread::wait() {
  if (!thread_.joinable()) return;
  std::unique_lock lock(mutex_);
  changed_.wait(lock, [this] { return target_ == nullptr; });
}

void HashThread::run() {
  std::unique_lock lock(mutex_);
  for (;;) {
    changed_.wait(lock, [this] { return target_ != nullptr || stop_; });
    if (target_ == nullptr) return;
    // The owner stays out of block_ and the hasher until target_ is cleared.
    lock.unlock();
    target_->update(block_);
    lock.lock();
    target_ = nullptr;
    changed_.notify_all();
  }
}

}  // namespace lft
