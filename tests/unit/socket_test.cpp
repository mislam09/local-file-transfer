#include "net/socket.h"

#include <sys/socket.h>

#include <thread>

#include "support.h"

using namespace lft;
using namespace std::chrono_literals;
using test::error_kind;

namespace {
std::pair<Socket, Socket> make_pair(const Cancel& cancel) {
  std::array<int, 2> fds{};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds.data()) == 0);
  return {Socket(UniqueFd(fds[0]), "a", cancel), Socket(UniqueFd(fds[1]), "b", cancel)};
}
}  // namespace

TEST_CASE("endpoints") {
  auto text = [](std::string_view input) {
    const auto endpoint = parse_endpoint(input);
    return endpoint ? endpoint->to_string() : "invalid";
  };
  CHECK(text("host") == "host:18300");
  CHECK(text("10.0.0.1:99") == "10.0.0.1:99");
  CHECK(text("fe80::1") == "[fe80::1]:18300");
  CHECK(text("[fe80::1]:99") == "[fe80::1]:99");
  for (const char* bad : {"", ":99", "host:", "host:0", "host:65536", "host:9x", "[::1", "[::1]9",
                          "[::1]:", "a b", "a\nb"}) {
    CAPTURE(bad);
    CHECK(text(bad) == "invalid");
  }
}

TEST_CASE("large writes arrive complete when the reader is slow") {
  const Cancel cancel;
  auto [writer, reader] = make_pair(cancel);
  std::vector<std::uint8_t> sent(3'000'000);
  for (std::size_t i = 0; i < sent.size(); ++i) sent[i] = static_cast<std::uint8_t>(i * 31 >> 3);
  std::thread thread([&, w = &writer] { w->write_all(sent); });
  std::vector<std::uint8_t> received(sent.size());
  // Mixes reads smaller and larger than the internal buffer.
  std::size_t position = 0;
  for (std::size_t step = 1; position < received.size(); step = step * 3 % 200'003) {
    const std::size_t count = std::min(step, received.size() - position);
    reader.read_exact(MutableBytes(received).subspan(position, count));
    position += count;
  }
  thread.join();
  CHECK(received == sent);
}

TEST_CASE("a silent peer runs into the idle timeout") {
  const Cancel cancel;
  auto [quiet, waiting] = make_pair(cancel);
  waiting.set_idle_timeout(50ms);
  std::array<std::uint8_t, 4> byte;
  CHECK(error_kind([&, w = &waiting] { w->read_exact(byte); }) == ErrorKind::network);
}

TEST_CASE("a peer that does not read runs into the idle timeout") {
  const Cancel cancel;
  auto [writer, stuck] = make_pair(cancel);
  writer.set_idle_timeout(50ms);
  const std::vector<std::uint8_t> data(20'000'000);
  CHECK(error_kind([&, w = &writer] { w->write_all(data); }) == ErrorKind::network);
}

TEST_CASE("a deadline ends a trickle that never becomes idle") {
  const Cancel cancel;
  auto [trickle, victim] = make_pair(cancel);
  std::atomic<bool> stop = false;
  std::thread thread([&, t = &trickle] {
    const std::array<std::uint8_t, 1> byte{};
    while (!stop) {
      try {
        t->write_all(byte);
      } catch (const Error&) {
        return;
      }
      std::this_thread::sleep_for(5ms);
    }
  });
  victim.set_idle_timeout(10s);
  victim.set_deadline(Socket::Clock::now() + 100ms);
  std::vector<std::uint8_t> data(100'000);
  const auto start = Socket::Clock::now();
  CHECK(error_kind([&, v = &victim] { v->read_exact(data); }) == ErrorKind::network);
  CHECK(Socket::Clock::now() - start < 5s);
  stop = true;
  thread.join();
}

TEST_CASE("cancellation and shutdown wake a blocked reader") {
  Cancel cancel;
  auto [a, b] = make_pair(cancel);
  std::array<std::uint8_t, 1> byte;
  std::thread closer([&, s = &b] {
    std::this_thread::sleep_for(30ms);
    s->shutdown();
  });
  CHECK(error_kind([&, s = &b] { s->read_exact(byte); }) == ErrorKind::network);
  closer.join();

  auto [c, d] = make_pair(cancel);
  std::thread canceller([&] {
    std::this_thread::sleep_for(30ms);
    cancel.request();
  });
  CHECK(error_kind([&, s = &d] { s->read_exact(byte); }) == ErrorKind::cancelled);
  canceller.join();
}

TEST_CASE("writing to a closed peer is an error and not a signal") {
  const Cancel cancel;
  auto [writer, reader] = make_pair(cancel);
  {
    const Socket closed = std::move(reader);
  }
  const std::vector<std::uint8_t> data(1'000'000);
  CHECK(error_kind([&, w = &writer] { w->write_all(data); }) == ErrorKind::network);
}

TEST_CASE("a peer that has left is noticed without losing what it sent") {
  const Cancel cancel;
  auto [writer, reader] = make_pair(cancel);
  CHECK_FALSE(reader.peer_has_left());
  const std::vector<std::uint8_t> sent = {1, 2, 3, 4};
  writer.write_all(Bytes(sent).first(3));
  std::array<std::uint8_t, 2> first{};
  reader.read_exact(first);
  CHECK_FALSE(reader.peer_has_left());
  writer.write_all(Bytes(sent).last(1));
  CHECK_FALSE(reader.peer_has_left());
  CHECK(reader.readable_now());
  {
    const Socket closed = std::move(writer);
  }
  CHECK(reader.peer_has_left());
  CHECK(reader.peer_has_left());
  std::array<std::uint8_t, 2> rest{};
  reader.read_exact(rest);
  CHECK(first == std::array<std::uint8_t, 2>{1, 2});
  CHECK(rest == std::array<std::uint8_t, 2>{3, 4});
  CHECK(error_kind([&, r = &reader] { r->read_exact(rest); }) == ErrorKind::network);
}
