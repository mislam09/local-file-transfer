#include "fs/destination.h"

#include <fcntl.h>
#include <sys/stat.h>

#include "support.h"

using namespace lft;
using test::error_kind;
namespace stdfs = std::filesystem;
using Found = Destination::Found;

namespace {
void stage(const Destination& destination, const std::string& name, const std::string& content) {
  const UniqueFd fd(::openat(destination.state_fd(), name.c_str(), O_CREAT | O_WRONLY, 0600));
  REQUIRE(::write(fd.get(), content.data(), content.size()) ==
          static_cast<ssize_t>(content.size()));
}
}  // namespace

TEST_CASE("symbolic links never lead out of the destination") {
  const test::TempDir outside;
  const test::TempDir directory;
  test::write_file(outside / "secret", "secret");
  stdfs::create_directory_symlink(outside.path(), directory / "link");
  stdfs::create_symlink(outside / "secret", directory / "file");
  const Destination destination(directory.path());

  CHECK(error_kind([&] { destination.locate("link/x"); }) == ErrorKind::io);
  CHECK(error_kind([&] { destination.locate("link/deeper/x"); }) == ErrorKind::io);
  CHECK(error_kind([&] { destination.make_directory("link", 0755); }) == ErrorKind::io);
  const auto location = destination.locate("file");
  CHECK(destination.inspect(location).found == Found::other);
  CHECK(error_kind([&] { destination.open_existing(location); }) == ErrorKind::io);

  // Replacing a link replaces the link itself.
  stage(destination, "new.part", "new");
  CHECK(destination.publish("new.part", location, true) == 0);
  CHECK(test::read_file(directory / "file") == "new");
  CHECK_FALSE(stdfs::is_symlink(directory / "file"));
  CHECK(test::read_file(outside / "secret") == "secret");
  CHECK(std::distance(stdfs::directory_iterator(outside.path()), {}) == 1);
}

TEST_CASE("publishing without replacement never overwrites") {
  const test::TempDir directory;
  const Destination destination(directory.path());
  test::write_file(directory / "taken", "old");
  stage(destination, "a.part", "new");
  const auto location = destination.locate("taken");
  CHECK(destination.publish("a.part", location, false) == EEXIST);
  CHECK(test::read_file(directory / "taken") == "old");
  CHECK(destination.publish("a.part", location, true) == 0);
  CHECK(test::read_file(directory / "taken") == "new");
}

TEST_CASE("directories are created on the way and keep owner access") {
  const test::TempDir directory;
  const Destination destination(directory.path());
  destination.make_directory("a/b/c", 0500);
  struct stat info{};
  REQUIRE(::stat((directory / "a/b/c").c_str(), &info) == 0);
  CHECK((info.st_mode & 0700) == 0700);
  CHECK_NOTHROW(destination.make_directory("a/b/c", 0755));
  test::write_file(directory / "plain", "");
  CHECK(error_kind([&] { destination.make_directory("plain", 0755); }) == ErrorKind::io);
  CHECK(error_kind([&] { destination.locate("plain/x"); }) == ErrorKind::io);
}

TEST_CASE("names that the file system cannot tell apart are reported") {
  const test::TempDir directory;
  test::write_file(directory / "Photo.JPG", "x");
  stdfs::create_directory(directory / "Dir");
  const Destination destination(directory.path());
  const bool ignores_case = stdfs::exists(directory / "photo.jpg");
  CHECK(destination.inspect(destination.locate("Photo.JPG")).found == Found::file);
  const auto other_case = destination.inspect(destination.locate("photo.jpg"));
  if (ignores_case) {
    CHECK(other_case.found == Found::alias);
    CHECK(other_case.stored_name == "Photo.JPG");
    CHECK(error_kind([&] { destination.locate("dir/x"); }) == ErrorKind::io);
  } else {
    CHECK(other_case.found == Found::nothing);
    CHECK_NOTHROW(destination.locate("dir/x"));
  }
  CHECK_NOTHROW(destination.locate("Dir/x"));
}

TEST_CASE("one directory has one receiver, and an unused one stays clean") {
  const test::TempDir directory;
  {
    const Destination destination(directory.path());
    CHECK(error_kind([&] { Destination second(directory.path()); }) == ErrorKind::usage);
  }
  CHECK(stdfs::is_empty(directory.path()));
  CHECK_NOTHROW(Destination(directory.path()));
}

TEST_CASE("a file that changed after it was compared keeps its own time") {
  const test::TempDir directory;
  const Destination destination(directory.path());
  const auto path = directory / "f";
  test::write_file(path, "equal");
  const auto location = destination.locate("f");
  const auto compared = destination.inspect(location);
  test::write_file(path, "changed");
  destination.update_metadata(location, compared, 0600, 1'000'000'000);
  CHECK(destination.inspect(location).modified_ns != 1'000'000'000);

  destination.update_metadata(location, destination.inspect(location), 0600, 1'000'000'000);
  CHECK(destination.inspect(location).modified_ns == 1'000'000'000);
  CHECK(destination.inspect(location).mode == 0600);
}

TEST_CASE("the free space is given in bytes") {
  const test::TempDir directory;
  const Destination destination(directory.path());
  const std::uint64_t ours = destination.free_space();
  const std::uint64_t reference = stdfs::space(directory.path()).available;
  // Other programs use the disk meanwhile. The reference wraps on macOS with more than 16 TiB free.
  CHECK(ours > reference / 2);
  if (reference < (std::uint64_t{1} << 43)) CHECK(ours / 2 < reference + (1 << 20));
}
