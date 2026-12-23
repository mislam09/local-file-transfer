#include "crypto/handshake.h"

#include <algorithm>
#include <cstring>
#include <tuple>

#include "base/error.h"

namespace lft {
namespace {

constexpr std::array<std::uint8_t, 4> kMagic = {'L', 'F', 'T', 'P'};
constexpr auto kHandshakeTimeout = std::chrono::seconds(10);

using ExchangeKey = std::array<std::uint8_t, crypto_kx_PUBLICKEYBYTES>;
using ExchangeSecret = Secret<crypto_kx_SECRETKEYBYTES>;
using Hello = std::array<std::uint8_t, kMagic.size() + 2 + crypto_kx_PUBLICKEYBYTES>;

struct Ephemeral {
  ExchangeKey public_key;
  ExchangeSecret secret_key;
  Ephemeral() { crypto_kx_keypair(public_key.data(), secret_key.data()); }
};

Hello make_hello(const ExchangeKey& key) {
  Hello hello;
  auto out = std::ranges::copy(kMagic, hello.begin()).out;
  *out++ = static_cast<std::uint8_t>(kProtocolVersion >> 8);
  *out++ = static_cast<std::uint8_t>(kProtocolVersion & 0xFF);
  std::ranges::copy(key, out);
  return hello;
}

ExchangeKey parse_hello(const Hello& hello, const std::string& peer) {
  if (!std::ranges::equal(std::span(hello).first<kMagic.size()>(), kMagic)) {
    throw Error(ErrorKind::protocol, peer + " is not running lft");
  }
  const unsigned version = unsigned{hello[4]} << 8 | hello[5];
  if (version != kProtocolVersion) {
    throw Error(ErrorKind::protocol, peer + " speaks protocol version " + std::to_string(version) +
                                         ", this program speaks version " +
                                         std::to_string(kProtocolVersion));
  }
  ExchangeKey key;
  std::ranges::copy(std::span(hello).last<crypto_kx_PUBLICKEYBYTES>(), key.begin());
  return key;
}

// The raw output of the key exchange. Keys are named after the direction they protect, so both
// sides use the same names.
struct SharedSecrets {
  Secret<crypto_kx_SESSIONKEYBYTES> to_server;
  Secret<crypto_kx_SESSIONKEYBYTES> to_client;
};

struct DirectionKeys {
  ChannelKey to_server;
  ChannelKey to_client;

  DirectionKeys(const SharedSecrets& shared, std::string_view stage, const Digest& transcript) {
    const std::string label(stage);
    hash_parts({to_server.data(), to_server.size()}, label + " client to server", {transcript},
               shared.to_server);
    hash_parts({to_client.data(), to_client.size()}, label + " server to client", {transcript},
               shared.to_client);
  }
};

// Identity message: public key, signature, then the device name up to the end of the record.
std::vector<std::uint8_t> make_identity_message(const Identity& identity, const Digest& to_sign) {
  const Signature signature = identity.sign(to_sign);
  std::vector<std::uint8_t> message;
  message.insert(message.end(), identity.key().begin(), identity.key().end());
  message.insert(message.end(), signature.begin(), signature.end());
  message.insert(message.end(), identity.name().begin(), identity.name().end());
  return message;
}

struct PeerIdentity {
  DeviceKey key;
  Signature signature;
  std::string name;
};

PeerIdentity parse_identity_message(Bytes message) {
  PeerIdentity peer;
  constexpr std::size_t kFixed = std::tuple_size_v<DeviceKey> + std::tuple_size_v<Signature>;
  if (message.size() < kFixed) throw Error(ErrorKind::protocol, "malformed identity message");
  std::memcpy(peer.key.data(), message.data(), peer.key.size());
  std::memcpy(peer.signature.data(), message.data() + peer.key.size(), peer.signature.size());
  peer.name = as_text(message.subspan(kFixed));
  if (!is_valid_device_name(peer.name)) {
    throw Error(ErrorKind::protocol, "the peer sent an invalid device name");
  }
  return peer;
}

Digest client_statement(const Digest& hellos, const DeviceKey& client) {
  return hash_parts("lft v1 client identity", {hellos, client});
}

Digest server_statement(const Digest& hellos, const DeviceKey& client, const DeviceKey& server) {
  return hash_parts("lft v1 server identity", {hellos, client, server});
}

void check_signature(const PeerIdentity& peer, const Digest& statement) {
  if (!verify_signature(peer.key, statement, peer.signature)) {
    throw Error(ErrorKind::untrusted, "the peer could not prove its identity");
  }
}

[[noreturn]] void reject_exchange_key() {
  throw Error(ErrorKind::protocol, "the peer sent an unusable key");
}

}  // namespace

Session client_handshake(Socket socket, const Identity& identity) {
  socket.set_deadline(Socket::Clock::now() + kHandshakeTimeout);
  const Ephemeral ephemeral;
  const Hello client_hello = make_hello(ephemeral.public_key);
  socket.write_all(client_hello);
  Hello server_hello;
  socket.read_exact(server_hello);
  const ExchangeKey server_key = parse_hello(server_hello, socket.peer_address());

  SharedSecrets shared;
  if (crypto_kx_client_session_keys(shared.to_client.data(), shared.to_server.data(),
                                    ephemeral.public_key.data(), ephemeral.secret_key.data(),
                                    server_key.data()) != 0) {
    reject_exchange_key();
  }
  const Digest hellos = hash_parts("lft v1 hellos", {client_hello, server_hello});
  const DirectionKeys early(shared, "lft v1 handshake", hellos);
  SecureChannel channel(std::move(socket), early.to_server, early.to_client);

  const auto client_message =
      make_identity_message(identity, client_statement(hellos, identity.key()));
  channel.send(client_message);
  const Bytes server_message = channel.receive();
  PeerIdentity server = parse_identity_message(server_message);
  check_signature(server, server_statement(hellos, identity.key(), server.key));

  const Digest transcript =
      hash_parts("lft v1 transcript", {hellos, client_message, server_message});
  const DirectionKeys traffic(shared, "lft v1 traffic", transcript);
  Session session{SecureChannel(channel.release_socket(), traffic.to_server, traffic.to_client),
                  server.key, std::move(server.name), transcript};
  session.channel.socket().set_deadline({});
  return session;
}

Session server_handshake(Socket socket, const Identity& identity) {
  socket.set_deadline(Socket::Clock::now() + kHandshakeTimeout);
  const Ephemeral ephemeral;
  Hello client_hello;
  socket.read_exact(client_hello);
  const Hello server_hello = make_hello(ephemeral.public_key);
  // Answer once the magic matches, even for another version, so that the client can name it.
  if (std::ranges::equal(std::span(client_hello).first<kMagic.size()>(), kMagic)) {
    socket.write_all(server_hello);
  }
  const ExchangeKey client_key = parse_hello(client_hello, socket.peer_address());

  SharedSecrets shared;
  if (crypto_kx_server_session_keys(shared.to_server.data(), shared.to_client.data(),
                                    ephemeral.public_key.data(), ephemeral.secret_key.data(),
                                    client_key.data()) != 0) {
    reject_exchange_key();
  }
  const Digest hellos = hash_parts("lft v1 hellos", {client_hello, server_hello});
  const DirectionKeys early(shared, "lft v1 handshake", hellos);
  SecureChannel channel(std::move(socket), early.to_client, early.to_server);

  const Bytes client_message = channel.receive();
  PeerIdentity client = parse_identity_message(client_message);
  check_signature(client, client_statement(hellos, client.key));
  const auto server_message =
      make_identity_message(identity, server_statement(hellos, client.key, identity.key()));
  channel.send(server_message);

  const Digest transcript =
      hash_parts("lft v1 transcript", {hellos, client_message, server_message});
  const DirectionKeys traffic(shared, "lft v1 traffic", transcript);
  Session session{SecureChannel(channel.release_socket(), traffic.to_client, traffic.to_server),
                  client.key, std::move(client.name), transcript};
  session.channel.socket().set_deadline({});
  return session;
}

}  // namespace lft
