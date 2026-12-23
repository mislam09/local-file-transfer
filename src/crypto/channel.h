#pragma once

#include <vector>

#include "crypto/primitives.h"
#include "net/socket.h"

namespace lft {

using ChannelKey = Secret<crypto_secretstream_xchacha20poly1305_KEYBYTES>;

// An encrypted, authenticated, ordered record stream over a socket. Each direction is one libsodium
// secretstream with its own key, so records cannot be dropped, repeated, reordered or reflected
// without the receiver noticing.
//
// Wire format: a 24-byte secretstream header once per direction, then records made of a 4-byte
// big-endian ciphertext length and the ciphertext.
class SecureChannel {
 public:
  static constexpr std::size_t kMaxPlaintext = 256 * 1024 + 64;
  static constexpr std::size_t kOverhead = crypto_secretstream_xchacha20poly1305_ABYTES;

  SecureChannel(Socket socket, const ChannelKey& send_key, const ChannelKey& receive_key);

  void send(Bytes plaintext);
  // Ends the outgoing direction. The peer can then tell an orderly end from a cut connection.
  void send_last(Bytes plaintext);

  // The view stays valid until the next call. Throws when the stream has already been ended.
  Bytes receive();
  bool received_last() const { return received_last_; }

  Socket& socket() { return socket_; }
  // Hands the socket over, for switching to new keys.
  Socket release_socket() { return std::move(socket_); }

 private:
  void send_record(Bytes plaintext, unsigned char tag);

  Socket socket_;
  crypto_secretstream_xchacha20poly1305_state send_state_;
  crypto_secretstream_xchacha20poly1305_state receive_state_;
  Secret<crypto_secretstream_xchacha20poly1305_KEYBYTES> receive_key_;
  bool receive_started_ = false;
  bool received_last_ = false;
  std::vector<std::uint8_t> outgoing_;
  std::size_t outgoing_prefix_ = 0;
  std::vector<std::uint8_t> ciphertext_;
  std::vector<std::uint8_t> plaintext_;
};

// Decodes and checks a record's length field. Throws Error{protocol} for lengths outside the
// limits.
std::size_t parse_record_length(std::span<const std::uint8_t, 4> field);

}  // namespace lft
