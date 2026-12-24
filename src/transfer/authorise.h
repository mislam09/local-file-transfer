#pragma once

#include <chrono>
#include <functional>
#include <string>

#include "base/error.h"
#include "crypto/handshake.h"
#include "crypto/peers.h"
#include "proto/messages.h"

namespace lft {

// Reads and writes messages on a secure channel.
void send_message(SecureChannel& channel, const Message& message);
void send_last_message(SecureChannel& channel, const Message& message);
Message receive_message(SecureChannel& channel);

// Receives the next message, which must be of type T. Keep-alives are skipped.
template <typename T>
T expect_message(SecureChannel& channel) {
  for (;;) {
    Message message = receive_message(channel);
    if (T* expected = std::get_if<T>(&message)) return std::move(*expected);
    if (!std::holds_alternative<KeepAlive>(message)) {
      throw Error(ErrorKind::protocol, "the peer sent a message out of order");
    }
  }
}

struct PairingRequest {
  std::string peer_name;
  DeviceKey peer_key;
  std::string address;
  std::string code;
  std::string warning;  // empty, or a reason for extra care
  // Tells whether the peer has closed the connection, so that the answer no longer matters.
  std::function<bool()> peer_has_left;
};

// Asks the person at this device about devices that are not trusted yet.
class Approver {
 public:
  virtual ~Approver() = default;
  virtual bool can_ask() const = 0;
  // Returns true only when the person confirms that both devices show the same code. Gives up when
  // the peer has left.
  virtual bool approve(const PairingRequest& request) = 0;
  // Called after an approval when the person at the other side has not answered yet.
  virtual void waiting_for_peer(const PairingRequest&) {}
  // Shows the code while only the other side needs approval.
  virtual void show_code(const PairingRequest& request) = 0;
};

inline constexpr auto kApprovalTimeout = std::chrono::seconds(120);

enum class Role { client, server };

// Finishes only when both sides trust each other, running the pairing exchange if either does not.
// Newly approved devices are added to the store. `address` is remembered for later sends when it is
// not empty.
Peer authorise(Session& session, Role role, const Identity& identity, PeerStore& peers,
               Approver& approver, const std::string& address);

}  // namespace lft
