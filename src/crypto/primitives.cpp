#include "crypto/primitives.h"

#include <tuple>

#include "base/error.h"

namespace lft {

void initialise_crypto() {
  if (sodium_init() < 0) throw Error(ErrorKind::io, "libsodium could not be initialised");
}

Hasher::Hasher() { crypto_generichash_init(&state_, nullptr, 0, std::tuple_size_v<Digest>); }

void Hasher::update(Bytes data) { crypto_generichash_update(&state_, data.data(), data.size()); }

Digest Hasher::digest() const {
  crypto_generichash_state copy = state_;
  Digest out;
  crypto_generichash_final(&copy, out.data(), out.size());
  return out;
}

void hash_parts(MutableBytes out, std::string_view context, std::initializer_list<Bytes> parts,
                Bytes key) {
  crypto_generichash_state state;
  crypto_generichash_init(&state, key.data(), key.size(), out.size());
  auto absorb = [&](Bytes part) {
    std::array<std::uint8_t, 8> length;
    for (std::size_t i = 0; i < length.size(); ++i) {
      length[i] = static_cast<std::uint8_t>(static_cast<std::uint64_t>(part.size()) >> (8 * i));
    }
    crypto_generichash_update(&state, length.data(), length.size());
    crypto_generichash_update(&state, part.data(), part.size());
  };
  absorb(as_bytes(context));
  for (const Bytes part : parts) absorb(part);
  crypto_generichash_final(&state, out.data(), out.size());
  sodium_memzero(&state, sizeof state);
}

Digest hash_parts(std::string_view context, std::initializer_list<Bytes> parts) {
  Digest out;
  hash_parts(out, context, parts);
  return out;
}

std::string to_hex(Bytes data) {
  std::string out(data.size() * 2 + 1, '\0');
  sodium_bin2hex(out.data(), out.size(), data.data(), data.size());
  out.pop_back();
  return out;
}

}  // namespace lft
