#include "crypto/channel.h"

#include <cstring>

#include "base/error.h"

namespace lft {
namespace {
constexpr std::size_t kLengthField = 4;
constexpr std::size_t kHeader = crypto_secretstream_xchacha20poly1305_HEADERBYTES;
}  // namespace

std::size_t parse_record_length(std::span<const std::uint8_t, 4> field) {
  const std::size_t length = std::size_t{field[0]} << 24 | std::size_t{field[1]} << 16 |
                             std::size_t{field[2]} << 8 | std::size_t{field[3]};
  // An empty record carries no message, so the smallest legal one holds a type byte.
  if (length <= SecureChannel::kOverhead ||
      length > SecureChannel::kMaxPlaintext + SecureChannel::kOverhead) {
    throw Error(ErrorKind::protocol, "the peer sent a record with an invalid length");
  }
  return length;
}

SecureChannel::SecureChannel(Socket socket, const ChannelKey& send_key,
                             const ChannelKey& receive_key)
    : socket_(std::move(socket)),
      outgoing_(kHeader + kLengthField + kMaxPlaintext + kOverhead),
      ciphertext_(kMaxPlaintext + kOverhead),
      plaintext_(kMaxPlaintext) {
  std::memcpy(receive_key_.data(), receive_key.data(), receive_key.size());
  // The stream header travels in front of the first record.
  crypto_secretstream_xchacha20poly1305_init_push(&send_state_, outgoing_.data(), send_key.data());
  outgoing_prefix_ = kHeader;
}

void SecureChannel::send(Bytes plaintext) {
  send_record(plaintext, crypto_secretstream_xchacha20poly1305_TAG_MESSAGE);
}

void SecureChannel::send_last(Bytes plaintext) {
  send_record(plaintext, crypto_secretstream_xchacha20poly1305_TAG_FINAL);
}

void SecureChannel::send_record(Bytes plaintext, unsigned char tag) {
  if (plaintext.empty() || plaintext.size() > kMaxPlaintext) {
    throw std::logic_error("record size out of range");
  }
  std::uint8_t* field = outgoing_.data() + outgoing_prefix_;
  const std::size_t length = plaintext.size() + kOverhead;
  for (std::size_t i = 0; i < kLengthField; ++i) {
    field[i] = static_cast<std::uint8_t>(length >> (8 * (kLengthField - 1 - i)));
  }
  crypto_secretstream_xchacha20poly1305_push(&send_state_, field + kLengthField, nullptr,
                                             plaintext.data(), plaintext.size(), nullptr, 0, tag);
  socket_.write_all(Bytes(outgoing_).first(outgoing_prefix_ + kLengthField + length));
  outgoing_prefix_ = 0;
}

Bytes SecureChannel::receive() {
  if (received_last_) throw Error(ErrorKind::protocol, "the peer has already ended the stream");
  if (!receive_started_) {
    std::array<std::uint8_t, kHeader> header;
    socket_.read_exact(header);
    if (crypto_secretstream_xchacha20poly1305_init_pull(&receive_state_, header.data(),
                                                        receive_key_.data()) != 0) {
      throw Error(ErrorKind::network, "the connection was corrupted or tampered with");
    }
    receive_started_ = true;
  }
  std::array<std::uint8_t, kLengthField> field;
  socket_.read_exact(field);
  const std::size_t length = parse_record_length(field);
  const MutableBytes record = MutableBytes(ciphertext_).first(length);
  socket_.read_exact(record);
  unsigned char tag = 0;
  unsigned long long plaintext_length = 0;
  if (crypto_secretstream_xchacha20poly1305_pull(&receive_state_, plaintext_.data(),
                                                 &plaintext_length, &tag, record.data(),
                                                 record.size(), nullptr, 0) != 0) {
    throw Error(ErrorKind::network, "the connection was corrupted or tampered with");
  }
  received_last_ = tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL;
  return Bytes(plaintext_).first(plaintext_length);
}

}  // namespace lft
