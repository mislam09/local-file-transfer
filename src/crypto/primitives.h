#pragma once

#include <sodium.h>

#include <array>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>

#include "base/bytes.h"

namespace lft {

// Must be called once before anything else in this directory. Throws if libsodium cannot start.
void initialise_crypto();

// Key material that is wiped when it goes out of scope.
template <std::size_t N>
class Secret {
 public:
  Secret() = default;
  Secret(Secret&& other) noexcept : bytes_(other.bytes_) { sodium_memzero(other.data(), N); }
  Secret(const Secret&) = delete;
  Secret& operator=(const Secret&) = delete;
  ~Secret() { sodium_memzero(bytes_.data(), N); }

  std::uint8_t* data() { return bytes_.data(); }
  const std::uint8_t* data() const { return bytes_.data(); }
  static constexpr std::size_t size() { return N; }
  operator Bytes() const { return bytes_; }

 private:
  std::array<std::uint8_t, N> bytes_{};
};

using Digest = std::array<std::uint8_t, 32>;

// Incremental BLAKE2b-256. Copies are independent, which is how a prefix digest is taken without
// disturbing the running hash.
class Hasher {
 public:
  Hasher();
  void update(Bytes data);
  Digest digest() const;

 private:
  crypto_generichash_state state_;
};

// BLAKE2b-256 over a context label and a list of parts. Each part is preceded by its length, so
// different splits of the same bytes give different digests. The key is optional.
void hash_parts(MutableBytes out, std::string_view context, std::initializer_list<Bytes> parts,
                Bytes key = {});
Digest hash_parts(std::string_view context, std::initializer_list<Bytes> parts);

std::string to_hex(Bytes data);

}  // namespace lft
