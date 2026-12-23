#include "crypto/pairing.h"

#include <cstdio>

namespace lft {

PairingNonce make_pairing_nonce() {
  PairingNonce nonce;
  randombytes_buf(nonce.data(), nonce.size());
  return nonce;
}

Digest commit_to_nonce(const Digest& transcript, const PairingNonce& client_nonce) {
  return hash_parts("lft v1 pairing commitment", {transcript, client_nonce});
}

std::string pairing_code(const Digest& transcript, const PairingNonce& client_nonce,
                         const PairingNonce& server_nonce) {
  const Digest digest =
      hash_parts("lft v1 pairing code", {transcript, client_nonce, server_nonce});
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < sizeof value; ++i) value = value << 8 | digest[i];
  const auto code = static_cast<unsigned>(value % 1'000'000);
  std::array<char, 8> text{};
  std::snprintf(text.data(), text.size(), "%03u %03u", code / 1000, code % 1000);
  return text.data();
}

}  // namespace lft
