#pragma once

#include "crypto/channel.h"
#include "crypto/identity.h"

namespace lft {

inline constexpr std::uint16_t kProtocolVersion = 1;

// An authenticated connection. The peer has proved that it holds the key in peer_key; whether that
// key belongs to a device the user trusts is for the caller to decide.
struct Session {
  SecureChannel channel;
  DeviceKey peer_key;
  std::string peer_name;
  Digest transcript;  // the same on both sides, and different for every connection
};

// Signed ephemeral key exchange (see docs/protocol.md). The client is the side that connected.
Session client_handshake(Socket socket, const Identity& identity);
Session server_handshake(Socket socket, const Identity& identity);

}  // namespace lft
