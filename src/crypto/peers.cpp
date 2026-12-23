#include "crypto/peers.h"

#include <algorithm>

#include "base/error.h"
#include "base/files.h"

namespace lft {
namespace {

constexpr std::size_t kMaxPeersFile = 4 * 1024 * 1024;

std::optional<Peer> first_match(const std::vector<Peer>& peers, auto&& matches) {
  const auto found = std::ranges::find_if(peers, matches);
  return found == peers.end() ? std::nullopt : std::optional(*found);
}

}  // namespace

// One device per line: ID, address or "-", name. Only the name may contain spaces.
std::vector<Peer> PeerStore::list() const {
  std::vector<Peer> peers;
  const std::string content = read_small_file(file(), kMaxPeersFile).value_or("");
  std::string_view rest = content;
  while (!rest.empty()) {
    const auto end = std::min(rest.find('\n'), rest.size());
    const std::string_view line = rest.substr(0, end);
    rest.remove_prefix(std::min(end + 1, rest.size()));
    if (line.empty()) continue;
    const auto first = line.find(' ');
    const auto second = first == line.npos ? line.npos : line.find(' ', first + 1);
    const auto key = parse_device_id(line.substr(0, first));
    if (second == line.npos || !key || !is_valid_device_name(line.substr(second + 1))) {
      throw Error(ErrorKind::io, file().string() + " is damaged");
    }
    const std::string_view address = line.substr(first + 1, second - first - 1);
    peers.push_back({*key, std::string(line.substr(second + 1)),
                     address == "-" ? "" : std::string(address)});
  }
  return peers;
}

std::optional<Peer> PeerStore::find(const DeviceKey& key) const {
  return first_match(list(), [&](const Peer& peer) { return peer.key == key; });
}

std::optional<Peer> PeerStore::find(std::string_view name) const {
  return first_match(list(), [&](const Peer& peer) { return peer.name == name; });
}

std::optional<Peer> PeerStore::find_address(std::string_view address) const {
  return first_match(list(), [&](const Peer& peer) { return peer.address == address; });
}

Peer PeerStore::add(const DeviceKey& key, const std::string& name, const std::string& address) {
  const FileLock lock = FileLock::wait(directory_ / "lock");
  std::vector<Peer> peers = list();
  std::string old_address;
  std::erase_if(peers, [&](const Peer& peer) {
    if (peer.key != key) return false;
    old_address = peer.address;
    return true;
  });
  auto taken = [&](const std::string& candidate) {
    return std::ranges::any_of(peers, [&](const Peer& peer) { return peer.name == candidate; });
  };
  std::string unique = name;
  for (int n = 2; taken(unique); ++n) {
    const std::string suffix = "-" + std::to_string(n);
    unique = name.substr(0, kMaxDeviceName - suffix.size()) + suffix;
    // Cutting the name can split a multi-byte character.
    if (!is_valid_device_name(unique)) unique = "device" + suffix;
  }
  peers.push_back({key, unique, address.empty() ? old_address : address});
  write(peers);
  return peers.back();
}

bool PeerStore::remove(const DeviceKey& key) {
  const FileLock lock = FileLock::wait(directory_ / "lock");
  std::vector<Peer> peers = list();
  if (std::erase_if(peers, [&](const Peer& peer) { return peer.key == key; }) == 0) return false;
  write(peers);
  return true;
}

void PeerStore::set_address(const DeviceKey& key, const std::string& address) {
  const FileLock lock = FileLock::wait(directory_ / "lock");
  std::vector<Peer> peers = list();
  const auto peer = std::ranges::find(peers, key, &Peer::key);
  if (peer == peers.end() || peer->address == address) return;
  peer->address = address;
  write(peers);
}

void PeerStore::write(const std::vector<Peer>& peers) const {
  std::string content;
  for (const Peer& peer : peers) {
    content += format_device_id(peer.key) + " " + (peer.address.empty() ? "-" : peer.address) +
               " " + peer.name + "\n";
  }
  write_file_atomically(file(), content, 0600);
}

}  // namespace lft
