#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "crypto/identity.h"

namespace lft {

struct Peer {
  DeviceKey key;
  std::string name;
  std::string address;  // where a send to this device last succeeded; may be empty
};

// The devices the user has approved, kept in one text file. Every call reads the file again, so
// changes made by another process apply at once.
class PeerStore {
 public:
  explicit PeerStore(std::filesystem::path directory) : directory_(std::move(directory)) {}

  std::vector<Peer> list() const;
  std::optional<Peer> find(const DeviceKey& key) const;
  std::optional<Peer> find(std::string_view name) const;
  std::optional<Peer> find_address(std::string_view address) const;

  // Adds the device, or renames it if it is already known. Names stay unique: when another device
  // holds the name, a number is appended. Returns what was stored.
  Peer add(const DeviceKey& key, const std::string& name, const std::string& address);
  bool remove(const DeviceKey& key);
  void set_address(const DeviceKey& key, const std::string& address);

 private:
  std::filesystem::path file() const { return directory_ / "peers"; }
  void write(const std::vector<Peer>& peers) const;

  std::filesystem::path directory_;
};

}  // namespace lft
