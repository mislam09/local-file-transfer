#include "crypto/identity.h"

#include <fcntl.h>
#include <sys/stat.h>

#include <algorithm>

#include "base/error.h"
#include "base/files.h"
#include "base/text.h"

namespace lft {
namespace {

constexpr std::string_view kKeyFileHeader = "lft-secret-key-v1 ";
constexpr std::string_view kBase32 = "abcdefghijklmnopqrstuvwxyz234567";
constexpr std::size_t kIdCharacters = 52;  // 256 bits, 5 per character, rounded up

std::string default_device_name() {
  std::array<char, 256> host{};
  if (::gethostname(host.data(), host.size() - 1) != 0) return "device";
  const std::string_view full = host.data();
  const std::string name(full.substr(0, std::min(full.find('.'), kMaxDeviceName)));
  return is_valid_device_name(name) ? name : "device";
}

}  // namespace

std::string format_device_id(const DeviceKey& key) {
  std::string out;
  unsigned buffer = 0;
  int bits = 0;
  auto emit = [&](unsigned value) {
    if (out.size() % 5 == 4) out += '-';
    out += kBase32[value & 31];
  };
  for (const std::uint8_t byte : key) {
    buffer = (buffer << 8 | byte) & 0xFFF;
    for (bits += 8; bits >= 5; bits -= 5) emit(buffer >> (bits - 5));
  }
  emit(buffer << (5 - bits));
  return out;
}

std::optional<DeviceKey> parse_device_id(std::string_view text) {
  DeviceKey key{};
  std::size_t characters = 0;
  std::size_t written = 0;
  unsigned buffer = 0;
  int bits = 0;
  for (const char c : text) {
    if (c == '-' || c == ' ') continue;
    const auto value = kBase32.find(c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c);
    if (value == std::string_view::npos || ++characters > kIdCharacters) return {};
    buffer = (buffer << 5 | static_cast<unsigned>(value)) & 0xFFF;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      key[written++] = static_cast<std::uint8_t>(buffer >> bits);
    }
  }
  // The last character carries one key bit and four padding bits, which must be zero.
  if (characters != kIdCharacters || (buffer & 0xF) != 0) return {};
  if (crypto_core_ed25519_is_valid_point(key.data()) != 1) return {};
  return key;
}

bool is_valid_device_name(std::string_view name) {
  return !name.empty() && name.size() <= kMaxDeviceName && printable(name) == name &&
         name.front() != ' ' && name.back() != ' ';
}

Identity::Identity(Bytes seed) {
  crypto_sign_seed_keypair(public_key_.data(), secret_key_.data(), seed.data());
}

Identity Identity::generate(std::string name) {
  Secret<crypto_sign_SEEDBYTES> seed;
  randombytes_buf(seed.data(), seed.size());
  Identity identity{Bytes(seed)};
  identity.name_ = std::move(name);
  return identity;
}

Identity Identity::load_or_create(const std::filesystem::path& directory) {
  std::error_code ignored;
  std::filesystem::create_directories(directory.parent_path(), ignored);
  if (::mkdir(directory.c_str(), 0700) != 0 && errno != EEXIST) {
    throw_errno(ErrorKind::io, "cannot create " + directory.string());
  }
  const auto path = directory / "secret-key";
  // The lock makes two programs started for the first time at once agree on one key.
  const FileLock lock = FileLock::wait(directory / "lock");

  Secret<crypto_sign_SEEDBYTES> seed;
  if (auto content = read_small_file(path, 256)) {
    struct stat info{};
    if (::stat(path.c_str(), &info) == 0 && (info.st_mode & 077) != 0) {
      throw Error(ErrorKind::io, path.string() +
                                     " can be read by other users. Run: chmod 600 " +
                                     path.string());
    }
    std::size_t length = 0;
    const char* end = nullptr;
    const bool valid =
        content->starts_with(kKeyFileHeader) &&
        sodium_hex2bin(seed.data(), seed.size(), content->data() + kKeyFileHeader.size(),
                       content->size() - kKeyFileHeader.size(), "\n", &length, &end) == 0 &&
        length == seed.size() && end == content->data() + content->size();
    sodium_memzero(content->data(), content->size());
    if (!valid) throw Error(ErrorKind::io, path.string() + " is damaged");
  } else {
    randombytes_buf(seed.data(), seed.size());
    std::string text = std::string(kKeyFileHeader) + to_hex(seed) + "\n";
    write_file_atomically(path, text, 0600);
    sodium_memzero(text.data(), text.size());
  }

  Identity identity{Bytes(seed)};
  std::string name = read_small_file(directory / "name", 256).value_or("");
  if (name.ends_with('\n')) name.pop_back();
  identity.name_ = is_valid_device_name(name) ? name : default_device_name();
  return identity;
}

Signature Identity::sign(Bytes message) const {
  Signature signature;
  crypto_sign_detached(signature.data(), nullptr, message.data(), message.size(),
                       secret_key_.data());
  return signature;
}

void set_device_name(const std::filesystem::path& directory, std::string_view name) {
  if (!is_valid_device_name(name)) {
    throw Error(ErrorKind::usage, "a device name needs 1 to 64 printable bytes");
  }
  write_file_atomically(directory / "name", std::string(name) + "\n", 0644);
}

bool verify_signature(const DeviceKey& key, Bytes message, const Signature& signature) {
  return crypto_sign_verify_detached(signature.data(), message.data(), message.size(),
                                     key.data()) == 0;
}

}  // namespace lft
