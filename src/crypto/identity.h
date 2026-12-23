#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

#include "crypto/primitives.h"

namespace lft {

inline constexpr std::size_t kMaxDeviceName = 64;

// The device's Ed25519 public key. It is short enough to show in full, so it is its own
// fingerprint.
using DeviceKey = std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES>;
using Signature = std::array<std::uint8_t, crypto_sign_BYTES>;

// Thirteen dash-separated groups of four lower-case base32 characters.
std::string format_device_id(const DeviceKey& key);
// Accepts any case, with or without dashes and spaces. Rejects text that is not a valid public key.
std::optional<DeviceKey> parse_device_id(std::string_view text);

// A name identifies a device to its user, so it must not hide anything: control characters,
// invisible characters and invalid UTF-8 are rejected.
bool is_valid_device_name(std::string_view name);
inline constexpr std::string_view kDeviceNameRule =
    "a device name needs 1 to 64 bytes of visible text";

class Identity {
 public:
  // A throwaway identity that is never written to disk.
  static Identity generate(std::string name);

  // Reads the key kept in the directory, creating both on first use. Refuses a key file that other
  // users can read.
  static Identity load_or_create(const std::filesystem::path& directory);

  const DeviceKey& key() const { return public_key_; }
  const std::string& name() const { return name_; }
  Signature sign(Bytes message) const;

 private:
  Identity() = default;
  explicit Identity(Bytes seed);

  DeviceKey public_key_{};
  Secret<crypto_sign_SECRETKEYBYTES> secret_key_;
  std::string name_;
};

void set_device_name(const std::filesystem::path& directory, std::string_view name);

bool verify_signature(const DeviceKey& key, Bytes message, const Signature& signature);

}  // namespace lft
