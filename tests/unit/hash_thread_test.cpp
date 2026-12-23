#include "crypto/hash_thread.h"

#include <random>

#include "support.h"

using namespace lft;

TEST_CASE("hashing on a second thread gives the same digest as hashing in place") {
  std::mt19937 random(7);
  HashThread thread;
  for (int file = 0; file < 20; ++file) {
    Hasher expected;
    Hasher actual;
    std::vector<std::uint8_t> block;
    for (int i = 0; i < 40; ++i) {
      // Small blocks are hashed by the caller, large ones by the thread. Both have to keep order.
      block.assign(random() % 2 == 0 ? random() % 2000 : 30'000 + random() % 100'000,
                   static_cast<std::uint8_t>(random()));
      expected.update(block);
      thread.update(actual, block);
      block.assign(block.size(), 0);  // the caller may reuse its buffer at once
    }
    thread.wait();
    CHECK(actual.digest() == expected.digest());
  }
}
