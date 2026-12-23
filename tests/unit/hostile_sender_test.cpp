// A receiver facing a peer that breaks the rules.

#include <atomic>
#include <functional>
#include <mutex>
#include <thread>

#include "crypto/pairing.h"
#include "support.h"
#include "transfer/receiver.h"

using namespace lft;
using namespace std::string_literals;
namespace stdfs = std::filesystem;

namespace {

struct NobodyToAsk : Approver {
  bool can_ask() const override { return false; }
  bool approve(const PairingRequest&) override { return false; }
  void show_code(const PairingRequest&) override {}
};

// Confirms every code and remembers what was shown.
struct TrustingPerson : Approver {
  std::mutex mutex;
  std::vector<std::string> codes;

  bool can_ask() const override { return true; }
  bool approve(const PairingRequest& request) override {
    const std::lock_guard lock(mutex);
    codes.push_back(request.code);
    return true;
  }
  void show_code(const PairingRequest&) override {}
};

struct TotalsOnly : ReceiveEvents {
  std::atomic<std::uint64_t> finished = 0;
  std::atomic<std::uint64_t> received = 0;
  std::atomic<std::uint64_t> refused = 0;
  std::atomic<std::uint64_t> bytes_done = 0;
  std::atomic<std::uint64_t> progress_reports = 0;
  std::atomic<std::uint64_t> bytes_shown = 0;

  void listening(std::uint16_t, const PartialSummary&) override {}
  void transfer_started(const IncomingTransfer&) override {}
  void transfer_finished(const IncomingTransfer& transfer) override {
    received = transfer.files_received.load();
    refused = transfer.refused.load();
    bytes_done = transfer.bytes_done.load();
    ++finished;
  }
  void file_finished(const Offer&, const Result&) override {}
  void connection_failed(const std::string&, const std::string&) override {}
  void progress(const std::vector<std::shared_ptr<const IncomingTransfer>>& active) override {
    if (active.empty()) return;
    bytes_shown = active.front()->bytes_shown;
    ++progress_reports;
  }
};

void wait_until(const std::function<bool()>& condition) {
  for (int i = 0; i < 500 && !condition(); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  CHECK(condition());
}

struct LiveReceiver {
  test::TempDir directory;
  test::TempDir config;
  Identity own = Identity::generate("receiver");
  Identity attacker = Identity::generate("attacker");
  PeerStore peers{config.path()};
  NobodyToAsk nobody;
  TotalsOnly events;
  Cancel cancel;
  std::uint16_t port = 0;
  std::unique_ptr<Receiver> receiver;
  std::thread thread;

  explicit LiveReceiver(Approver* person = nullptr) {
    Approver& approver = person == nullptr ? nobody : *person;
    peers.add(attacker.key(), "attacker", "");
    ReceiveOptions options;
    options.directory = directory / "in";
    for (port = kDefaultPort; !receiver; ++port) {
      options.port = port;
      try {
        receiver = std::make_unique<Receiver>(options, own, peers, approver, events, cancel);
      } catch (const Error& error) {
        if (error.kind() != ErrorKind::network || port > kDefaultPort + 39) throw;
      }
    }
    --port;
    thread = std::thread([this] { receiver->run(); });
  }
  ~LiveReceiver() {
    cancel.request();
    thread.join();
  }

  std::size_t files_in(const stdfs::path& root) const {
    std::size_t count = 0;
    for (const auto& entry : stdfs::recursive_directory_iterator(root)) {
      count += entry.is_regular_file() && entry.path().filename() != "lock";
    }
    return count;
  }
};

// An authorised connection that sends whatever a test wants.
struct Attack {
  Cancel cancel;
  Session session;
  TransferId id;

  static TransferId new_id() {
    TransferId id{};
    randombytes_buf(id.data(), id.size());
    return id;
  }

  explicit Attack(LiveReceiver& target, bool begin = true, const TransferId& transfer = new_id())
      : session(client_handshake(
            Socket::connect({"127.0.0.1", target.port}, std::chrono::seconds(5), cancel),
            target.attacker)),
        id(transfer) {
    send(Trust{TrustState::trusted});
    CHECK(expect_message<Trust>(session.channel).state == TrustState::trusted);
    if (!begin) return;
    send(Begin{id, true, false, 1, 3000});
    expect_message<Ready>(session.channel);
  }

  void send(const Message& message) { send_message(session.channel, message); }

  Result offer(const std::string& path, EntryKind kind = EntryKind::file) {
    send(Offer{0, kind, 0644, 1, 0, path});
    return expect_message<Result>(session.channel);
  }
  Decision accepted_offer(std::uint64_t index, const std::string& path, std::uint64_t size) {
    send(Offer{index, EntryKind::file, 0644, size, 0, path});
    return expect_message<Decision>(session.channel);
  }

  // The receiver must end the connection instead of answering.
  bool is_cut_off() {
    try {
      for (;;) receive_message(session.channel);
    } catch (const Error& error) {
      return error.kind() == ErrorKind::network;
    }
  }
};

const std::vector<std::uint8_t> kBlock(1000, 'x');

}  // namespace

TEST_CASE("paths that lead out of the destination are refused one by one") {
  LiveReceiver target;
  test::write_file(target.directory / "outside", "untouched");
  Attack attack(target);
  for (const auto& path : {"../outside"s, "/tmp/x"s, "a/../../outside"s, ".."s, ""s, "nul\0byte"s,
                           "C:\\x"s, ".lft-partial/lock"s, ".Lft-Partial/x.part"s, "a//b"s}) {
    CAPTURE(path);
    CHECK(attack.offer(path).status == FileStatus::failed);
    CHECK(attack.offer(path, EntryKind::directory).status == FileStatus::failed);
  }
  // The connection still works for honest names.
  CHECK(attack.accepted_offer(1, "fine", 1).offset == 0);
  CHECK(test::read_file(target.directory / "outside") == "untouched");
  CHECK(target.files_in(target.directory.path()) == 1);
}

TEST_CASE("messages out of order end the connection") {
  LiveReceiver target;
  auto cut_off_after = [&](auto&& misbehave) {
    Attack attack(target);
    misbehave(attack);
    return attack.is_cut_off();
  };
  CHECK(cut_off_after([](Attack& a) { a.send(Data{kBlock}); }));
  CHECK(cut_off_after([](Attack& a) { a.send(End{}); }));
  CHECK(cut_off_after([](Attack& a) { a.send(Abort{}); }));
  CHECK(cut_off_after([](Attack& a) { a.send(Start{7, 0}); }));
  CHECK(cut_off_after([](Attack& a) { a.send(Compared{7, {}}); }));
  CHECK(cut_off_after([](Attack& a) { a.send(Begin{}); }));
  CHECK(cut_off_after([](Attack& a) { a.send(Decision{}); }));
  CHECK(cut_off_after([](Attack& a) { a.send(Finish{}); }));  // not the last record
  CHECK(cut_off_after([](Attack& a) {
    a.accepted_offer(1, "f", 5000);
    a.send(Offer{1, EntryKind::file, 0644, 1, 0, "same-index"});
  }));
  CHECK(cut_off_after([](Attack& a) {
    a.accepted_offer(1, "f", 5000);
    a.send(Start{1, 4000});  // an offset that was never agreed on
  }));
  CHECK(cut_off_after([](Attack& a) {
    a.accepted_offer(1, "f", 5000);
    send_last_message(a.session.channel, Finish{});  // with a file still open
  }));
  CHECK(cut_off_after([](Attack& a) {
    a.accepted_offer(1, "f", 999);
    a.send(Start{1, 0});
    a.send(Data{kBlock});  // one byte more than announced
  }));
  CHECK(cut_off_after([](Attack& a) {
    a.accepted_offer(1, "f", 1001);
    a.send(Start{1, 0});
    a.send(Data{kBlock});
    a.send(End{});  // one byte short
  }));
  CHECK(cut_off_after([](Attack& a) {
    for (std::uint64_t i = 0; i <= kMaxOutstandingOffers; ++i) {
      a.send(Offer{i, EntryKind::file, 0644, 1, 0, "f" + std::to_string(i)});
    }
  }));
  CHECK(target.files_in(target.directory / "in") == 0);
}

TEST_CASE("contents that do not match their digest are never published") {
  LiveReceiver target;
  Attack attack(target);
  attack.accepted_offer(1, "f", kBlock.size());
  attack.send(Start{1, 0});
  attack.send(Data{kBlock});
  attack.send(End{});
  const auto result = expect_message<Result>(attack.session.channel);
  CHECK(result.status == FileStatus::failed);
  CHECK(target.files_in(target.directory / "in") == 0);

  // The same file with the right digest is fine.
  Hasher hasher;
  hasher.update(kBlock);
  attack.accepted_offer(2, "f", kBlock.size());
  attack.send(Start{2, 0});
  attack.send(Data{kBlock});
  attack.send(End{hasher.digest()});
  CHECK(expect_message<Result>(attack.session.channel).status == FileStatus::received);
  CHECK(target.files_in(target.directory / "in") == 1);
}

TEST_CASE("a file that the previous connection finishes at the last moment is not received twice") {
  LiveReceiver target;
  Hasher hasher;
  hasher.update(kBlock);
  Attack old(target);
  old.accepted_offer(1, "f", kBlock.size());
  old.send(Start{1, 0});
  old.send(Data{kBlock});
  // Another transfer offers the file while the first one still writes it, and has to wait.
  Attack next(target);
  next.send(Offer{1, EntryKind::file, 0644, kBlock.size(), 0, "f"});
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  CHECK_FALSE(next.session.channel.socket().readable_now());
  old.send(End{hasher.digest()});
  CHECK(expect_message<Result>(next.session.channel).status == FileStatus::unchanged);
}

TEST_CASE("bytes received before a reconnect are counted once") {
  LiveReceiver target;
  Hasher hasher;
  for (int i = 0; i < 3; ++i) hasher.update(kBlock);
  Attack first(target);
  first.accepted_offer(1, "f", 3 * kBlock.size());
  first.send(Start{1, 0});
  first.send(Data{kBlock});
  first.session.channel.socket().shutdown();

  Attack second(target, true, first.id);
  second.accepted_offer(1, "f", 3 * kBlock.size());  // so little data is not kept for resuming
  second.send(Start{1, 0});
  second.send(Data{kBlock});
  second.send(Data{kBlock});
  second.send(Data{kBlock});
  second.send(End{hasher.digest()});
  CHECK(expect_message<Result>(second.session.channel).status == FileStatus::received);
  send_last_message(second.session.channel, Finish{});
  expect_message<Finished>(second.session.channel);
  wait_until([&] { return target.events.finished == 1; });
  CHECK(target.events.bytes_done.load() == 3 * kBlock.size());
}

TEST_CASE("the progress does not fall when a connection is replaced") {
  LiveReceiver target;
  Attack first(target);
  first.accepted_offer(1, "f", 3 * kBlock.size());
  first.send(Start{1, 0});
  first.send(Data{kBlock});
  wait_until([&] { return target.events.bytes_shown == kBlock.size(); });
  first.session.channel.socket().shutdown();

  // The sender is back but has not said yet where it continues.
  Attack second(target, true, first.id);
  second.accepted_offer(1, "f", 3 * kBlock.size());
  const std::uint64_t before = target.events.progress_reports;
  wait_until([&] { return target.events.progress_reports >= before + 2; });
  CHECK(target.events.bytes_shown.load() == kBlock.size());
}

TEST_CASE("a sender that comes back after the end only gets the last message again") {
  LiveReceiver target;
  Attack first(target);
  send_last_message(first.session.channel, Finish{});
  wait_until([&] { return target.events.finished == 1; });

  Attack second(target, true, first.id);
  send_last_message(second.session.channel, Finish{});
  expect_message<Finished>(second.session.channel);
  CHECK(target.events.finished.load() == 1);

  Attack third(target, true, first.id);
  third.send(Offer{0, EntryKind::file, 0644, 1, 0, "late"});
  CHECK(third.is_cut_off());
}

TEST_CASE("an entry that is offered again counts with its latest result") {
  LiveReceiver target;
  const auto file = target.directory / "in" / "f";
  test::write_file(file, "in the way");
  Attack first(target);
  CHECK(first.offer("f").status == FileStatus::conflict);
  first.session.channel.socket().shutdown();
  stdfs::remove(file);

  Attack second(target, true, first.id);
  Hasher hasher;
  hasher.update(as_bytes("x"));
  second.accepted_offer(0, "f", 1);
  second.send(Start{0, 0});
  second.send(Data{as_bytes("x")});
  second.send(End{hasher.digest()});
  CHECK(expect_message<Result>(second.session.channel).status == FileStatus::received);
  second.session.channel.socket().shutdown();

  Attack third(target, true, first.id);
  CHECK(third.offer("f").status == FileStatus::received);  // not "unchanged"
  send_last_message(third.session.channel, Finish{});
  expect_message<Finished>(third.session.channel);
  CHECK(target.events.received.load() == 1);
  CHECK(target.events.refused.load() == 0);
  CHECK(target.events.bytes_done.load() == 1);
}

TEST_CASE("a sender learns nothing about an existing file but whether its own is equal") {
  LiveReceiver target;
  const auto file = target.directory / "in" / "diary";
  test::write_file(file, "secret");
  Attack attack(target);
  auto guess = [&](std::string_view contents) {
    const auto decision = attack.accepted_offer(1, "diary", 6);
    CHECK(decision.action == Action::compare);
    CHECK(decision.digest == Digest{});
    Hasher hasher;
    hasher.update(as_bytes(contents));
    attack.send(Compared{1, hasher.digest()});
    return expect_message<Result>(attack.session.channel).status;
  };
  CHECK(guess("public") == FileStatus::conflict);
  CHECK(guess("secret") == FileStatus::unchanged);
  CHECK(test::read_file(file) == "secret");
}

TEST_CASE("files larger than the disk are refused before any data is sent") {
  LiveReceiver target;
  Attack attack(target);
  attack.send(Offer{0, EntryKind::file, 0644, INT64_MAX, 0, "endless"});
  const auto result = expect_message<Result>(attack.session.channel);
  CHECK(result.status == FileStatus::failed);
  CHECK(result.reason.starts_with("not enough disk space"));
}

TEST_CASE("a secondary connection cannot open a transfer") {
  LiveReceiver target;
  Attack attack(target, false);
  attack.send(Begin{{1, 2, 3}, false, false, 1, 1});
  CHECK(attack.is_cut_off());
}

TEST_CASE("an unknown device gets no further than the trust exchange") {
  LiveReceiver target;
  const Identity stranger = Identity::generate("stranger");
  Cancel cancel;
  Session session = client_handshake(
      Socket::connect({"127.0.0.1", target.port}, std::chrono::seconds(5), cancel), stranger);
  // Claims to be trusted and starts right away.
  send_message(session.channel, Trust{TrustState::trusted});
  CHECK(expect_message<Trust>(session.channel).state == TrustState::refuse);
  try {
    send_message(session.channel, Begin{{1}, true, false, 1, 1});
    send_message(session.channel, Offer{0, EntryKind::file, 0644, 1, 0, "f"});
    receive_message(session.channel);
    FAIL("the receiver answered");
  } catch (const Error& error) {
    CHECK(error.kind() == ErrorKind::network);
  }
  CHECK(target.files_in(target.directory / "in") == 0);
}

namespace {

// Meets a receiver that does not know this device, up to the point where the client has revealed
// its nonce. The commitment is made for `committed`.
struct FirstContact {
  Cancel cancel;
  Identity stranger = Identity::generate("stranger");
  Session session;
  PairingNonce server_nonce{};

  FirstContact(LiveReceiver& target, const PairingNonce& committed, const PairingNonce& revealed)
      : session(client_handshake(
            Socket::connect({"127.0.0.1", target.port}, std::chrono::seconds(5), cancel),
            stranger)) {
    SecureChannel& channel = session.channel;
    send_message(channel, Trust{TrustState::trusted});
    CHECK(expect_message<Trust>(channel).state == TrustState::ask);
    send_message(channel, PairCommit{commit_to_nonce(session.transcript, committed)});
    server_nonce = expect_message<PairNonce>(channel).nonce;
    send_message(channel, PairNonce{revealed});
  }
};

}  // namespace

TEST_CASE("a nonce that differs from the committed one ends the first contact without a question") {
  TrustingPerson person;
  {
    LiveReceiver target(&person);
    // A machine in the middle would search for this nonce after it has seen the receiver's.
    FirstContact contact(target, make_pairing_nonce(), make_pairing_nonce());
    send_message(contact.session.channel, PairAnswer{true});
    CHECK(test::error_kind([&] { expect_message<PairAnswer>(contact.session.channel); }) ==
          ErrorKind::network);
    CHECK_FALSE(target.peers.find(contact.stranger.key()));
  }
  CHECK(person.codes.empty());
}

TEST_CASE("a stranger cannot start pairing when nobody is there to approve it") {
  LiveReceiver target;
  const Identity stranger = Identity::generate("stranger");
  Cancel cancel;
  Session session = client_handshake(
      Socket::connect({"127.0.0.1", target.port}, std::chrono::seconds(5), cancel), stranger);
  SecureChannel& channel = session.channel;
  const PairingNonce nonce = make_pairing_nonce();
  CHECK(test::error_kind([&] {
          send_message(channel, Trust{TrustState::trusted});
          CHECK(expect_message<Trust>(channel).state == TrustState::refuse);
          send_message(channel, PairCommit{commit_to_nonce(session.transcript, nonce)});
          expect_message<PairNonce>(channel);
          send_message(channel, PairNonce{nonce});
          send_message(channel, PairAnswer{true});
          expect_message<PairAnswer>(channel);
        }) == ErrorKind::network);
  CHECK_FALSE(target.peers.find(stranger.key()));
}

TEST_CASE("a device is trusted only after both sides have confirmed the same code") {
  TrustingPerson person;
  LiveReceiver target(&person);
  const PairingNonce nonce = make_pairing_nonce();
  {
    FirstContact contact(target, nonce, nonce);
    CHECK(expect_message<PairAnswer>(contact.session.channel).approved);
    {
      const std::lock_guard lock(person.mutex);
      REQUIRE(person.codes.size() == 1);
      CHECK(person.codes[0] ==
            pairing_code(contact.session.transcript, nonce, contact.server_nonce));
    }
    CHECK_FALSE(target.peers.find(contact.stranger.key()));
    send_message(contact.session.channel, PairAnswer{false});
    CHECK(test::error_kind([&] { expect_message<Ready>(contact.session.channel); }) ==
          ErrorKind::network);
    CHECK_FALSE(target.peers.find(contact.stranger.key()));
  }
  FirstContact contact(target, nonce, nonce);
  CHECK(expect_message<PairAnswer>(contact.session.channel).approved);
  send_message(contact.session.channel, PairAnswer{true});
  send_message(contact.session.channel, Begin{{1}, true, false, 0, 0});
  expect_message<Ready>(contact.session.channel);
  CHECK(target.peers.find(contact.stranger.key()));
}
