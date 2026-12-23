#include "crypto/handshake.h"

#include <sys/socket.h>

#include <cstring>
#include <functional>
#include <future>
#include <optional>
#include <thread>

#include "crypto/pairing.h"
#include "support.h"

using namespace lft;
using test::error_kind;

namespace {

struct Wire {
  Cancel cancel;
  UniqueFd client;
  UniqueFd server;

  Wire() {
    std::array<int, 2> fds{};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds.data()) == 0);
    client = UniqueFd(fds[0]);
    server = UniqueFd(fds[1]);
  }
  Socket client_socket() { return make(client, "server"); }
  Socket server_socket() { return make(server, "client"); }

  std::chrono::milliseconds idle_timeout{10'000};

 private:
  Socket make(UniqueFd& fd, const char* peer) {
    Socket socket(std::move(fd), peer, cancel);
    socket.set_idle_timeout(idle_timeout);
    return socket;
  }
};

using Outcome = std::variant<Session, ErrorKind>;

Outcome attempt(auto&& function) {
  try {
    return function();
  } catch (const Error& error) {
    return error.kind();
  }
}

std::pair<Session, Session> connect_pair(Wire& wire, const Identity& client,
                                         const Identity& server) {
  auto other = std::async(std::launch::async,
                          [&] { return server_handshake(wire.server_socket(), server); });
  Session c = client_handshake(wire.client_socket(), client);
  return {std::move(c), other.get()};
}

std::vector<std::uint8_t> bytes_of(std::string_view text) { return {text.begin(), text.end()}; }

// Forwards one direction, changing a single byte at the given offset.
void relay(int from, int to, std::optional<std::size_t> flip_at) {
  std::array<std::uint8_t, 512> buffer;
  std::size_t position = 0;
  for (;;) {
    const ssize_t count = ::recv(from, buffer.data(), buffer.size(), 0);
    if (count <= 0) break;
    const auto length = static_cast<std::size_t>(count);
    if (flip_at && *flip_at >= position && *flip_at < position + length) {
      buffer[*flip_at - position] ^= 1;
    }
    position += length;
    if (::send(to, buffer.data(), length, 0) != count) break;
  }
  ::shutdown(to, SHUT_WR);
}

}  // namespace

TEST_CASE("both sides learn who they are talking to and can exchange records") {
  Wire wire;
  const Identity alice = Identity::generate("alice");
  const Identity bob = Identity::generate("bob");
  auto [client, server] = connect_pair(wire, alice, bob);
  CHECK(client.peer_key == bob.key());
  CHECK(client.peer_name == "bob");
  CHECK(server.peer_key == alice.key());
  CHECK(server.peer_name == "alice");
  CHECK(client.transcript == server.transcript);

  client.channel.send(bytes_of("ping"));
  CHECK(as_text(server.channel.receive()) == "ping");
  server.channel.send_last(bytes_of("pong"));
  CHECK(as_text(client.channel.receive()) == "pong");
  CHECK(client.channel.received_last());
  CHECK(error_kind([&, c = &client] { c->channel.receive(); }) == ErrorKind::protocol);
}

TEST_CASE("every connection has fresh keys") {
  const Identity alice = Identity::generate("alice");
  const Identity bob = Identity::generate("bob");
  Wire first;
  Wire second;
  const auto a = connect_pair(first, alice, bob);
  const auto b = connect_pair(second, alice, bob);
  CHECK(a.first.transcript != b.first.transcript);
}

TEST_CASE("changing any byte of the handshake makes it fail") {
  const Identity alice = Identity::generate("alice");
  const Identity bob = Identity::generate("bob");
  // Hello (38), stream header (24), length (4), identity record (32 + 64 + name + 17).
  const std::size_t client_total = 38 + 24 + 4 + 96 + 5 + 17;
  const std::size_t server_total = 38 + 24 + 4 + 96 + 3 + 17;
  for (const bool towards_server : {true, false}) {
    const std::size_t total = towards_server ? client_total : server_total;
    for (std::size_t offset = 0; offset < total; offset += offset < 70 ? 1 : 7) {
      Wire left;
      Wire right;
      // A changed length can leave a side waiting for bytes that never come.
      left.idle_timeout = right.idle_timeout = std::chrono::milliseconds(300);
      std::thread up(relay, left.server.get(), right.client.get(),
                     towards_server ? std::optional(offset) : std::nullopt);
      std::thread down(relay, right.client.get(), left.server.get(),
                       towards_server ? std::nullopt : std::optional(offset));
      auto server = std::async(std::launch::async, [&] {
        return attempt([&] { return server_handshake(right.server_socket(), bob); });
      });
      Outcome client = attempt([&] { return client_handshake(left.client_socket(), alice); });
      bool agreed = false;
      if (auto* session = std::get_if<Session>(&client)) {
        // The client may finish first. The keys must then differ, so nothing it says is accepted.
        session->channel.send(bytes_of("hello"));
        session->channel.socket().shutdown();
      }
      client = ErrorKind::io;  // closes the connection, which ends both relays
      Outcome other = server.get();
      if (auto* session = std::get_if<Session>(&other)) {
        try {
          session->channel.receive();
          agreed = true;
        } catch (const Error&) {
        }
      }
      other = ErrorKind::io;
      up.join();
      down.join();
      CAPTURE(towards_server);
      CAPTURE(offset);
      REQUIRE_FALSE(agreed);
    }
  }
}

namespace {

using Statement = std::function<Digest(const Digest& hellos, const DeviceKey& peer)>;

// The other end of a handshake, written after docs/protocol.md and not with src/crypto/handshake.
// It can present any device key together with any signature, which an Identity cannot.
void present(Socket socket, bool as_client, const DeviceKey& claimed, const Identity& signer,
             const Statement& statement) {
  using Bytes32 = std::array<std::uint8_t, 32>;
  Bytes32 public_key;
  Bytes32 secret_key;
  crypto_kx_keypair(public_key.data(), secret_key.data());
  std::vector<std::uint8_t> hello = {'L', 'F', 'T', 'P', 0, 1};
  hello.insert(hello.end(), public_key.begin(), public_key.end());
  std::vector<std::uint8_t> peer_hello(hello.size());
  socket.write_all(hello);
  socket.read_exact(peer_hello);

  Bytes32 receive;
  Bytes32 send;
  const auto derive = as_client ? crypto_kx_client_session_keys : crypto_kx_server_session_keys;
  REQUIRE(derive(receive.data(), send.data(), public_key.data(), secret_key.data(),
                 peer_hello.data() + 6) == 0);
  const Digest hellos =
      hash_parts("lft v1 hellos", {as_client ? hello : peer_hello, as_client ? peer_hello : hello});
  ChannelKey send_key;
  ChannelKey receive_key;
  const std::string up = "lft v1 handshake client to server";
  const std::string down = "lft v1 handshake server to client";
  hash_parts({send_key.data(), send_key.size()}, as_client ? up : down, {hellos}, send);
  hash_parts({receive_key.data(), receive_key.size()}, as_client ? down : up, {hellos}, receive);
  SecureChannel channel(std::move(socket), send_key, receive_key);

  DeviceKey peer{};
  if (!as_client) std::memcpy(peer.data(), channel.receive().data(), peer.size());
  const Signature signature = signer.sign(statement(hellos, peer));
  std::vector<std::uint8_t> message(claimed.begin(), claimed.end());
  message.insert(message.end(), signature.begin(), signature.end());
  message.insert(message.end(), {'e', 'v', 'e'});
  channel.send(message);
  if (as_client) channel.receive();
}

}  // namespace

TEST_CASE("nobody can present the key of another device") {
  const Identity alice = Identity::generate("alice");
  const Identity bob = Identity::generate("bob");
  const Identity eve = Identity::generate("eve");

  // Alice's side of a handshake with someone who claims Bob's key.
  auto meet = [&](bool as_client, const Identity& signer, const Statement& statement) {
    Wire wire;
    std::thread other([&] {
      try {
        present(wire.server_socket(), as_client, bob.key(), signer, statement);
      } catch (const Error&) {
        // Alice hung up.
      }
    });
    Outcome outcome = attempt([&] {
      return as_client ? server_handshake(wire.client_socket(), alice)
                       : client_handshake(wire.client_socket(), alice);
    });
    other.join();
    if (const auto* session = std::get_if<Session>(&outcome)) {
      CHECK(session->peer_key == bob.key());
      return true;
    }
    CHECK(std::get<ErrorKind>(outcome) == ErrorKind::untrusted);
    return false;
  };
  const Statement client = [&](const Digest& hellos, const DeviceKey&) {
    return hash_parts("lft v1 client identity", {hellos, bob.key()});
  };
  const Statement server = [&](const Digest& hellos, const DeviceKey& peer) {
    return hash_parts("lft v1 server identity", {hellos, peer, bob.key()});
  };
  CHECK(meet(true, bob, client));
  CHECK(meet(false, bob, server));

  CHECK_FALSE(meet(true, eve, client));
  CHECK_FALSE(meet(false, eve, server));
  // Bob's own signature is of no use when he made it in another role, for another device or on
  // another connection.
  CHECK_FALSE(meet(true, bob, server));
  CHECK_FALSE(meet(false, bob, client));
  CHECK_FALSE(meet(false, bob, [&](const Digest& hellos, const DeviceKey&) {
    return server(hellos, eve.key());
  }));
  CHECK_FALSE(meet(true, bob,
                   [&](const Digest&, const DeviceKey& peer) { return client(Digest{}, peer); }));
  CHECK_FALSE(meet(false, bob,
                   [&](const Digest&, const DeviceKey& peer) { return server(Digest{}, peer); }));
}

TEST_CASE("a peer cannot use a name that hides something") {
  const Identity alice = Identity::generate("alice");
  for (const char* name : {"", "studio\x1b[2J", "studio\xE2\x80\x8B", "\xFF"}) {
    Wire wire;
    const Identity peer = Identity::generate(name);
    std::thread other(
        [&] { attempt([&] { return client_handshake(wire.client_socket(), peer); }); });
    CHECK(error_kind([&] { server_handshake(wire.server_socket(), alice); }) ==
          ErrorKind::protocol);
    other.join();
  }
}

TEST_CASE("other programs and other versions are told apart") {
  const Identity bob = Identity::generate("bob");
  auto against = [&](std::string_view hello) {
    Wire wire;
    const std::string message = std::string(hello) + std::string(38 - hello.size(), 'x');
    REQUIRE(::send(wire.client.get(), message.data(), message.size(), 0) == 38);
    try {
      server_handshake(wire.server_socket(), bob);
    } catch (const Error& error) {
      CHECK(error.kind() == ErrorKind::protocol);
      return std::string(error.what());
    }
    return std::string("accepted");
  };
  CHECK(against("GET / HTTP/1.1") == "client is not running lft");
  using namespace std::string_literals;
  CHECK(against("LFTP\x00\x02"s) ==
        "client speaks protocol version 2, this program speaks version 1");
}

TEST_CASE("an all-zero exchange key is refused") {
  using namespace std::string_literals;
  const Identity bob = Identity::generate("bob");
  Wire wire;
  const std::string hello = "LFTP\x00\x01"s + std::string(32, '\0');
  REQUIRE(::send(wire.client.get(), hello.data(), hello.size(), 0) == 38);
  CHECK(error_kind([&] { server_handshake(wire.server_socket(), bob); }) == ErrorKind::protocol);
}

TEST_CASE("records cannot be replayed, reordered or reflected") {
  const Identity alice = Identity::generate("alice");
  const Identity bob = Identity::generate("bob");
  auto keys_reversed = [](const ChannelKey& a, const ChannelKey& b, bool swap) {
    return swap ? std::pair<const ChannelKey&, const ChannelKey&>(b, a)
                : std::pair<const ChannelKey&, const ChannelKey&>(a, b);
  };
  ChannelKey up;
  ChannelKey down;
  randombytes_buf(up.data(), up.size());
  randombytes_buf(down.data(), down.size());

  // Capture what one side writes, then feed variations of it to the other side.
  auto record = [&](const std::vector<std::string>& texts) {
    Wire wire;
    const auto [send_key, receive_key] = keys_reversed(up, down, false);
    std::vector<std::vector<std::uint8_t>> pieces;
    SecureChannel channel(wire.client_socket(), send_key, receive_key);
    for (const std::string& text : texts) {
      channel.send(bytes_of(text));
      std::vector<std::uint8_t> piece(4096);
      const ssize_t count = ::recv(wire.server.get(), piece.data(), piece.size(), 0);
      piece.resize(static_cast<std::size_t>(count));
      pieces.push_back(piece);
    }
    return pieces;
  };
  auto deliver = [&](const std::vector<std::vector<std::uint8_t>>& pieces, bool reflect) {
    Wire wire;
    for (const auto& piece : pieces) ::send(wire.client.get(), piece.data(), piece.size(), 0);
    ::shutdown(wire.client.get(), SHUT_WR);
    const auto [send_key, receive_key] = keys_reversed(down, up, reflect);
    SecureChannel channel(wire.server_socket(), send_key, receive_key);
    std::string received;
    try {
      for (std::size_t i = 0; i < pieces.size(); ++i) received += as_text(channel.receive());
    } catch (const Error&) {
      received += "!";
    }
    return received;
  };
  const auto pieces = record({"a", "b", "c"});
  CHECK(deliver(pieces, false) == "abc");
  CHECK(deliver({pieces[0], pieces[1], pieces[1]}, false) == "ab!");
  CHECK(deliver({pieces[0], pieces[2]}, false) == "a!");
  CHECK(deliver(pieces, true) == "!");
}

TEST_CASE("the pairing code depends on everything that a middleman would have to match") {
  const Digest transcript = hash_parts("test", {as_bytes("one")});
  const Digest other_transcript = hash_parts("test", {as_bytes("two")});
  const PairingNonce client = make_pairing_nonce();
  const PairingNonce server = make_pairing_nonce();
  const std::string code = pairing_code(transcript, client, server);
  CHECK(code.size() == 7);
  CHECK(code == pairing_code(transcript, client, server));
  CHECK(commit_to_nonce(transcript, client) != commit_to_nonce(transcript, server));
  CHECK(commit_to_nonce(transcript, client) != commit_to_nonce(other_transcript, client));

  // Codes are six digits, so unrelated ones match now and then. Many matches would be a bug.
  int matches = 0;
  for (int i = 0; i < 2000; ++i) {
    const PairingNonce nonce = make_pairing_nonce();
    matches += pairing_code(transcript, nonce, server) == code;
    matches += pairing_code(transcript, client, nonce) == code;
    matches += pairing_code(other_transcript, nonce, nonce) == code;
  }
  CHECK(matches <= 2);
}
