#include "transfer/authorise.h"

#include "base/text.h"
#include "crypto/pairing.h"

namespace lft {
namespace {

constexpr auto kExchangeTimeout = std::chrono::seconds(10);

std::string agree_on_code(Session& session, Role role) {
  SecureChannel& channel = session.channel;
  const PairingNonce own = make_pairing_nonce();
  if (role == Role::client) {
    send_message(channel, PairCommit{commit_to_nonce(session.transcript, own)});
    const auto server = expect_message<PairNonce>(channel);
    send_message(channel, PairNonce{own});
    return pairing_code(session.transcript, own, server.nonce);
  }
  const auto commit = expect_message<PairCommit>(channel);
  send_message(channel, PairNonce{own});
  const auto client = expect_message<PairNonce>(channel);
  if (commit_to_nonce(session.transcript, client.nonce) != commit.commitment) {
    throw Error(ErrorKind::untrusted, "the peer cheated in the pairing exchange");
  }
  return pairing_code(session.transcript, client.nonce, own);
}

std::string name_warning(const Session& session, const PeerStore& peers,
                         const std::string& address) {
  if (peers.find(session.peer_name)) {
    return "A different device named '" + session.peer_name + "' is already trusted.";
  }
  if (!address.empty()) {
    if (const auto known = peers.find_address(address)) {
      return "This address last belonged to '" + known->name + "', which has another ID.";
    }
  }
  return {};
}

}  // namespace

void send_message(SecureChannel& channel, const Message& message) {
  std::vector<std::uint8_t> record;
  encode(message, record);
  channel.send(record);
}

void send_last_message(SecureChannel& channel, const Message& message) {
  std::vector<std::uint8_t> record;
  encode(message, record);
  channel.send_last(record);
}

Message receive_message(SecureChannel& channel) { return decode(channel.receive()); }

Peer authorise(Session& session, Role role, const Identity& identity, PeerStore& peers,
               Approver& approver, const std::string& address) {
  SecureChannel& channel = session.channel;
  // Up to the question everything is automatic, so a slow peer has no excuse.
  channel.socket().set_deadline(Socket::Clock::now() + kExchangeTimeout);
  const auto known = peers.find(session.peer_key);
  const TrustState ours = known                ? TrustState::trusted
                          : approver.can_ask() ? TrustState::ask
                                               : TrustState::refuse;
  send_message(channel, Trust{ours});
  const TrustState theirs = expect_message<Trust>(channel).state;

  if (ours == TrustState::refuse) {
    throw Error(ErrorKind::untrusted,
                "'" + session.peer_name + "' at " + channel.socket().peer_address() +
                    " is not a trusted device. To trust it, compare its ID and run: lft peers "
                    "add NAME " +
                    format_device_id(session.peer_key));
  }
  if (theirs == TrustState::refuse) {
    throw Error(ErrorKind::untrusted,
                "'" + session.peer_name +
                    "' does not trust this device and nobody there can approve it now. On that "
                    "device run: lft peers add NAME " +
                    format_device_id(identity.key()));
  }
  if (ours == TrustState::trusted && theirs == TrustState::trusted) {
    channel.socket().set_deadline({});
    return *known;
  }

  PairingRequest request{session.peer_name, session.peer_key, channel.socket().peer_address(),
                         agree_on_code(session, role), name_warning(session, peers, address),
                         [&channel] { return channel.socket().peer_has_left(); }};
  channel.socket().set_deadline({});
  bool approved = ours == TrustState::trusted;
  if (approved) {
    approver.show_code(request);
  } else {
    approved = approver.approve(request);
    if (!approved && request.peer_has_left()) {
      // Reports a lost connection, unless the peer has answered before it left.
      if (!expect_message<PairAnswer>(channel).approved) {
        throw Error(ErrorKind::untrusted, "'" + session.peer_name + "' refused the connection");
      }
      throw Error(ErrorKind::untrusted, "'" + session.peer_name + "' left before it was approved");
    }
  }
  send_message(channel, PairAnswer{approved});
  if (!approved) {
    throw Error(ErrorKind::untrusted, "'" + session.peer_name + "' was not approved");
  }
  channel.socket().set_deadline(Socket::Clock::now() + kApprovalTimeout + std::chrono::seconds(30));
  channel.socket().set_idle_timeout(kApprovalTimeout + std::chrono::seconds(30));
  if (theirs == TrustState::ask && !channel.socket().readable_now()) {
    approver.waiting_for_peer(request);
  }
  if (!expect_message<PairAnswer>(channel).approved) {
    throw Error(ErrorKind::untrusted, "'" + session.peer_name + "' refused the connection");
  }
  channel.socket().set_deadline({});
  return known ? *known : peers.add(session.peer_key, session.peer_name, address);
}

}  // namespace lft
