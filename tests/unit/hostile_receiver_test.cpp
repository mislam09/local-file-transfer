// A sender facing a trusted receiver that breaks the rules.

#include <functional>
#include <thread>

#include "support.h"
#include "transfer/sender.h"

using namespace lft;

namespace {

struct NobodyToAsk : Approver {
  bool can_ask() const override { return false; }
  bool approve(const PairingRequest&) override { return false; }
  void show_code(const PairingRequest&) override {}
};

struct Quiet : SendEvents {
  void connected(const Peer&, const std::string&) override {}
  void reconnecting(const std::string&) override {}
  void file_finished(const FileOutcome&, std::uint64_t) override {}
  void progress(const SendProgress&) override {}
};

Listener listen_on_free_port() {
  for (std::uint16_t port = kDefaultPort;; ++port) {
    try {
      return Listener("", port);
    } catch (const Error&) {
      if (port == kDefaultPort + 39) throw;
    }
  }
}

// Sends one small file to a receiver that behaves as given once the offer has arrived. Returns the
// summary, or throws what the sender threw.
SendSummary send_to(const std::function<void(SecureChannel&)>& behaviour) {
  const test::TempDir directory;
  test::write_file(directory / "f", "0123456789");
  const Identity sender = Identity::generate("sender");
  const Identity receiver = Identity::generate("receiver");
  PeerStore peers(directory.path());
  peers.add(receiver.key(), "receiver", "");
  const Cancel cancel;

  Listener listener = listen_on_free_port();
  std::thread thread([&] {
    try {
      auto socket = listener.accept(std::chrono::seconds(10), cancel);
      Session session = server_handshake(std::move(*socket), receiver);
      send_message(session.channel, Trust{TrustState::trusted});
      expect_message<Trust>(session.channel);
      expect_message<Begin>(session.channel);
      send_message(session.channel, Ready{});
      expect_message<Offer>(session.channel);
      behaviour(session.channel);
      for (;;) receive_message(session.channel);
    } catch (const Error&) {
      // The sender hung up, as it should.
    }
  });
  const std::vector<std::filesystem::path> items = {directory / "f"};
  const SourceTree tree = scan_sources(items, cancel);
  SendOptions options;
  options.target = {"127.0.0.1", listener.port()};
  options.retry_for = std::chrono::seconds(0);
  NobodyToAsk approver;
  Quiet events;
  try {
    SendSummary summary = send_tree(tree, options, sender, peers, approver, events, cancel);
    thread.join();
    return summary;
  } catch (...) {
    thread.join();
    throw;
  }
}

ErrorKind failure_of(const std::function<void(SecureChannel&)>& behaviour) {
  return test::error_kind([&] { send_to(behaviour); });
}

}  // namespace

TEST_CASE("answers that make no sense end the transfer") {
  const Digest digest{};
  CHECK(failure_of([&](SecureChannel& c) {
          send_message(c, Decision{7, Action::send, 0, digest});  // never offered
        }) == ErrorKind::protocol);
  CHECK(failure_of([&](SecureChannel& c) {
          send_message(c, Decision{0, Action::send, 11, digest});  // beyond the end of the file
        }) == ErrorKind::protocol);
  CHECK(failure_of([](SecureChannel& c) {
          send_message(c, Result{7, FileStatus::received, ""});
        }) == ErrorKind::protocol);
  CHECK(failure_of([](SecureChannel& c) { send_message(c, Finished{}); }) == ErrorKind::protocol);
  CHECK(failure_of([](SecureChannel& c) { send_message(c, Data{as_bytes("x")}); }) ==
        ErrorKind::protocol);
}

TEST_CASE("a receiver cannot keep the sender busy by asking again and again") {
  const auto ask_twice = [](Action first, Action second) {
    return failure_of([=](SecureChannel& c) {
      send_message(c, Decision{0, first, 0, Digest{}});
      send_message(c, Decision{0, second, 0, Digest{}});
    });
  };
  CHECK(ask_twice(Action::compare, Action::compare) == ErrorKind::protocol);
  CHECK(ask_twice(Action::send, Action::compare) == ErrorKind::protocol);
  CHECK(ask_twice(Action::send, Action::send) == ErrorKind::protocol);
}

TEST_CASE("a false claim about existing data does not shorten the file") {
  std::string received;
  std::uint64_t start = 99;
  const SendSummary summary = send_to([&](SecureChannel& c) {
    send_message(c, Decision{0, Action::send, 5, Digest{}});  // not the digest of the first 5 bytes
    start = expect_message<Start>(c).offset;
    received = as_text(std::get<Data>(receive_message(c)).bytes);
    const auto end = expect_message<End>(c);
    Hasher hasher;
    hasher.update(as_bytes(received));
    CHECK(end.digest == hasher.digest());
    send_message(c, Result{0, FileStatus::received, ""});
    expect_message<Finish>(c);
    send_last_message(c, Finished{});
  });
  CHECK(start == 0);
  CHECK(received == "0123456789");
  CHECK(summary.files_received == 1);
}

TEST_CASE("a receiver that vanishes without confirming is a failed transfer") {
  CHECK(failure_of([](SecureChannel& c) {
          send_message(c, Decision{0, Action::send, 0, Digest{}});
          expect_message<Start>(c);
          c.socket().shutdown();
        }) == ErrorKind::network);
}
