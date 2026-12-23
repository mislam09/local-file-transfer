#include "crypto/identity.h"

#include <sys/stat.h>

#include "crypto/peers.h"
#include "support.h"

using namespace lft;
using test::error_kind;

TEST_CASE("a device ID survives formatting, and typing mistakes do not") {
  for (int i = 0; i < 100; ++i) {
    const DeviceKey key = Identity::generate("x").key();
    const std::string id = format_device_id(key);
    REQUIRE(id.size() == 64);
    REQUIRE(parse_device_id(id) == key);
  }
  const DeviceKey key = Identity::generate("x").key();
  std::string id = format_device_id(key);
  std::string shouted = id;
  for (char& c : shouted) c = c == '-' ? ' ' : static_cast<char>(::toupper(c));
  CHECK(parse_device_id(shouted) == key);
  CHECK_FALSE(parse_device_id(""));
  CHECK_FALSE(parse_device_id(id.substr(0, id.size() - 1)));
  CHECK_FALSE(parse_device_id(id + "a"));
  CHECK_FALSE(parse_device_id(std::string(52, 'a')));  // the all-zero key
  // A point outside the main group: the base point plus the point of order two. libsodium 1.0.20
  // and earlier accept it (CVE-2025-69277).
  CHECK_FALSE(parse_device_id("swmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmq"));
  id[0] = '1';
  CHECK_FALSE(parse_device_id(id));
}

TEST_CASE("the identity is created once and then reused") {
  const test::TempDir directory;
  const auto config = directory / "config";
  const DeviceKey key = Identity::load_or_create(config).key();
  CHECK(Identity::load_or_create(config).key() == key);

  struct stat info{};
  REQUIRE(::stat((config / "secret-key").c_str(), &info) == 0);
  CHECK((info.st_mode & 0777) == 0600);

  set_device_name(config, "studio");
  CHECK(Identity::load_or_create(config).name() == "studio");
  CHECK(error_kind([&] { set_device_name(config, "bad\nname"); }) == ErrorKind::usage);
  CHECK(error_kind([&] { set_device_name(config, "studio\xE2\x80\x8B"); }) == ErrorKind::usage);
  CHECK(error_kind([&] { set_device_name(config, std::string(65, 'x')); }) == ErrorKind::usage);
}

TEST_CASE("an exposed or damaged key file is refused") {
  const test::TempDir directory;
  Identity::load_or_create(directory.path());
  const auto file = directory / "secret-key";
  ::chmod(file.c_str(), 0644);
  CHECK(error_kind([&] { Identity::load_or_create(directory.path()); }) == ErrorKind::io);
  ::chmod(file.c_str(), 0600);
  const std::string content = test::read_file(file);
  for (const std::string& damaged :
       {content.substr(0, content.size() - 3), content + "00", std::string("garbage")}) {
    test::write_file(file, damaged);
    CHECK(error_kind([&] { Identity::load_or_create(directory.path()); }) == ErrorKind::io);
  }
}

TEST_CASE("trusted devices are stored and names stay unique") {
  const test::TempDir directory;
  PeerStore peers(directory.path());
  const DeviceKey first = Identity::generate("x").key();
  const DeviceKey second = Identity::generate("x").key();
  CHECK(peers.list().empty());
  CHECK(peers.add(first, "my laptop", "10.0.0.2:18300").name == "my laptop");
  CHECK(peers.add(second, "my laptop", "").name == "my laptop-2");
  CHECK(peers.find(first)->address == "10.0.0.2:18300");
  CHECK(peers.find(std::string_view("my laptop-2"))->key == second);

  CHECK(peers.add(first, "renamed", "").address == "10.0.0.2:18300");
  CHECK(peers.list().size() == 2);
  peers.set_address(second, "10.0.0.3:18300");
  CHECK(peers.find_address("10.0.0.3:18300")->key == second);

  CHECK(peers.remove(first));
  CHECK_FALSE(peers.remove(first));
  CHECK_FALSE(peers.find(first));

  test::write_file(directory / "peers", "not a peer line\n");
  CHECK(error_kind([&] { peers.list(); }) == ErrorKind::io);
}
