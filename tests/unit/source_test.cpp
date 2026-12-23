#include "fs/source.h"

#include <sys/stat.h>

#include "support.h"

using namespace lft;
namespace stdfs = std::filesystem;

namespace {
SourceTree scan(const std::vector<stdfs::path>& items) {
  const Cancel cancel;
  return scan_sources(items, cancel);
}

std::vector<std::string> remotes(const std::vector<SourceEntry>& entries) {
  std::vector<std::string> names;
  for (const auto& entry : entries) names.push_back(entry.remote);
  return names;
}
using Names = std::vector<std::string>;
}  // namespace

TEST_CASE("a tree keeps its structure and leaves out links and special files") {
  const test::TempDir directory;
  stdfs::create_directories(directory / "tree/sub/empty");
  stdfs::create_directories(directory / "tree/.lft-partial");
  test::write_file(directory / "tree/small", "1");
  test::write_file(directory / "tree/sub/large", "12345");
  test::write_file(directory / "tree/sub/zero", "");
  test::write_file(directory / "tree/.lft-partial/x.part", "123");
  stdfs::create_symlink("small", directory / "tree/link");
  ::mkfifo((directory / "tree/fifo").c_str(), 0600);

  const SourceTree tree = scan({directory / "tree/"});
  CHECK(remotes(tree.directories) == Names{"tree", "tree/sub", "tree/sub/empty"});
  CHECK(remotes(tree.files) == Names{"tree/sub/large", "tree/small", "tree/sub/zero"});
  CHECK(tree.total_bytes == 6);
  CHECK(tree.skipped.size() == 3);
  CHECK(tree.unreadable.empty());
  CHECK(test::read_file(tree.local_path(tree.files[0])) == "12345");
}

TEST_CASE("items on the command line") {
  const test::TempDir directory;
  stdfs::create_directories(directory / "a");
  stdfs::create_directories(directory / "b");
  test::write_file(directory / "a/x", "ax");
  test::write_file(directory / "b/x", "bx");
  stdfs::create_symlink(directory / "a/x", directory / "alias");
  stdfs::create_directory_symlink(directory / "a", directory / "linked");

  const SourceTree tree = scan({directory / "alias", directory / "linked"});
  CHECK(remotes(tree.files) == Names{"alias", "linked/x"});
  CHECK(test::read_file(tree.local_path(tree.files[0])) == "ax");
  CHECK(test::read_file(tree.local_path(tree.files[1])) == "ax");

  auto kind = [](std::vector<stdfs::path> items) {
    return test::error_kind([&] { scan(items); });
  };
  CHECK(kind({directory / "a/x", directory / "b/x"}) == ErrorKind::usage);
  CHECK(kind({directory / "missing"}) == ErrorKind::usage);
  CHECK(kind({"/"}) == ErrorKind::usage);
}

TEST_CASE("the current directory is sent under its real name") {
  const test::TempDir directory;
  stdfs::create_directories(directory / "project/src");
  const auto old = stdfs::current_path();
  stdfs::current_path(directory / "project/src");
  const SourceTree here = scan({"."});
  const SourceTree parent = scan({".."});
  stdfs::current_path(old);
  CHECK(remotes(here.directories) == Names{"src"});
  CHECK(remotes(parent.directories) == Names{"project", "project/src"});
}

TEST_CASE("an unreadable directory is reported and the rest is kept") {
  if (::geteuid() == 0) return;  // root can read everything
  const test::TempDir directory;
  stdfs::create_directories(directory / "tree/closed");
  test::write_file(directory / "tree/open", "x");
  ::chmod((directory / "tree/closed").c_str(), 0);
  const SourceTree tree = scan({directory / "tree"});
  ::chmod((directory / "tree/closed").c_str(), 0700);
  CHECK(remotes(tree.files) == Names{"tree/open"});
  REQUIRE(tree.unreadable.size() == 1);
  CHECK(tree.unreadable[0].path == "tree/closed");
}
