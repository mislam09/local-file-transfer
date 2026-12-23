#include "proto/messages.h"

#include <random>

#include "crypto/channel.h"
#include "support.h"

using namespace lft;

namespace {

std::vector<std::uint8_t> encoded(const Message& message) {
  std::vector<std::uint8_t> out;
  encode(message, out);
  return out;
}

std::vector<Message> one_of_each() {
  static const std::vector<std::uint8_t> contents = {1, 2, 3};
  Digest digest;
  digest.fill(7);
  return {Trust{TrustState::ask},
          PairCommit{digest},
          PairNonce{{1, 2, 3}},
          PairAnswer{true},
          Begin{{9, 8, 7}, true, false, 12, 1ull << 40},
          Ready{},
          Offer{5, EntryKind::file, 0644, 1ull << 33, -5, "dir/file.txt"},
          Decision{5, Action::compare, 4096, digest},
          Compared{5, digest},
          Start{5, 1ull << 32},
          Data{contents},
          End{digest},
          Abort{"changed"},
          Result{5, FileStatus::conflict, "exists"},
          KeepAlive{},
          Finish{},
          Finished{}};
}

}  // namespace

TEST_CASE("every message survives encoding and decoding") {
  const auto messages = one_of_each();
  REQUIRE(messages.size() == std::variant_size_v<Message>);
  for (const Message& message : messages) {
    CAPTURE(message.index());
    const auto record = encoded(message);
    const Message copy = decode(record);
    CHECK(copy.index() == message.index());
    CHECK(encoded(copy) == record);
  }
  const auto record = encoded(messages[6]);
  const auto offer = std::get<Offer>(decode(record));
  CHECK(offer.path == "dir/file.txt");
  CHECK(offer.size == 1ull << 33);
  CHECK(offer.modified_ns == -5);
  CHECK(offer.mode == 0644);
}

TEST_CASE("cut-off and extended messages are rejected") {
  for (const Message& message : one_of_each()) {
    CAPTURE(message.index());
    const auto record = encoded(message);
    const bool is_data = std::holds_alternative<Data>(message);
    // A shorter Data record is still a valid Data record, as long as one byte is left.
    for (std::size_t length = 0; length < (is_data ? 2 : record.size()); ++length) {
      CHECK_THROWS_AS(decode(Bytes(record).first(length)), Error);
    }
    auto longer = record;
    longer.push_back(0);
    if (!is_data) CHECK_THROWS_AS(decode(longer), Error);
  }
}

TEST_CASE("fields out of range are rejected") {
  CHECK_THROWS_AS(decode(std::vector<std::uint8_t>{0}), Error);
  CHECK_THROWS_AS(decode(std::vector<std::uint8_t>{std::variant_size_v<Message> + 1}), Error);
  CHECK_THROWS_AS(decode(std::vector<std::uint8_t>{255}), Error);

  auto trust = encoded(Trust{TrustState::refuse});
  trust[1] = 3;
  CHECK_THROWS_AS(decode(trust), Error);
  auto answer = encoded(PairAnswer{true});
  answer[1] = 2;
  CHECK_THROWS_AS(decode(answer), Error);

  CHECK_THROWS_AS(decode(encoded(Offer{0, EntryKind::file, 04755, 0, 0, "setuid"})), Error);
  CHECK_THROWS_AS(decode(encoded(Offer{0, EntryKind::file, 0644, 1ull << 63, 0, "huge"})), Error);
  CHECK_THROWS_AS(decode(encoded(Start{0, 1ull << 63})), Error);
}

TEST_CASE("a length field cannot claim more than the limit") {
  auto offer = encoded(Offer{0, EntryKind::file, 0644, 0, 0, std::string(kMaxPath, 'a')});
  CHECK_NOTHROW(decode(offer));
  const std::size_t length_at = offer.size() - kMaxPath - 2;
  offer[length_at] = 0xFF;
  offer[length_at + 1] = 0xFF;
  offer.resize(length_at + 2 + 0xFFFF, 'a');
  CHECK_THROWS_AS(decode(offer), Error);
}

TEST_CASE("record lengths are checked before anything is read") {
  auto parse = [](std::uint32_t value) {
    const std::array<std::uint8_t, 4> field = {
        static_cast<std::uint8_t>(value >> 24), static_cast<std::uint8_t>(value >> 16),
        static_cast<std::uint8_t>(value >> 8), static_cast<std::uint8_t>(value)};
    return parse_record_length(field);
  };
  const auto overhead = static_cast<std::uint32_t>(SecureChannel::kOverhead);
  const auto largest = static_cast<std::uint32_t>(SecureChannel::kMaxPlaintext) + overhead;
  CHECK(parse(overhead + 1) == overhead + 1);
  CHECK(parse(largest) == largest);
  for (const std::uint32_t bad : {0u, overhead, largest + 1, 0x7FFFFFFFu, 0xFFFFFFFFu}) {
    CAPTURE(bad);
    CHECK_THROWS_AS(parse(bad), Error);
  }
}

TEST_CASE("damaged messages are either rejected or decode to a canonical message") {
  std::mt19937 random(12345);
  const auto messages = one_of_each();
  for (int round = 0; round < 50'000; ++round) {
    auto record = encoded(messages[random() % messages.size()]);
    for (unsigned edits = 1 + random() % 4; edits > 0; --edits) {
      switch (random() % 3) {
        case 0:
          record[random() % record.size()] = static_cast<std::uint8_t>(random());
          break;
        case 1:
          record.resize(1 + random() % record.size());
          break;
        case 2:
          record.push_back(static_cast<std::uint8_t>(random()));
          break;
      }
    }
    try {
      const Message message = decode(record);
      REQUIRE(encoded(message) == record);
    } catch (const Error& error) {
      REQUIRE(error.kind() == ErrorKind::protocol);
    }
  }
}
