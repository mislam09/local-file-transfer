#include "fs/partial_file.h"

#include <sys/stat.h>

#include <optional>
#include <random>

#include "support.h"

using namespace lft;
namespace stdfs = std::filesystem;

namespace {

constexpr std::uint64_t kStep = PartialFile::kCheckpointInterval;
const auto kNoTick = [] {};

std::vector<std::uint8_t> make_content(std::size_t size) {
  std::vector<std::uint8_t> content(size);
  std::mt19937_64 random(size);
  for (auto& byte : content) byte = static_cast<std::uint8_t>(random());
  return content;
}

Digest digest_of(Bytes data) {
  Hasher hasher;
  hasher.update(data);
  return hasher.digest();
}

void append_range(PartialFile& file, const std::vector<std::uint8_t>& content, std::size_t from,
                  std::size_t to) {
  constexpr std::size_t kBlock = 256 * 1024;
  for (; from < to; from += kBlock) {
    file.append(Bytes(content).subspan(from, std::min(kBlock, to - from)));
  }
}

// A receiver's directory at the moment it was killed: the files as they were, without any of the
// clean-up that destructors do.
struct Crashed {
  test::TempDir directory;
  stdfs::path data() const { return directory / ".lft-partial/k.part"; }
  stdfs::path journal() const { return directory / ".lft-partial/k.journal"; }

  Crashed(const std::vector<std::uint8_t>& content, std::size_t received,
          const SourceStamp& stamp) {
    const test::TempDir live;
    const Destination destination(live.path());
    HashThread hash_thread;
    PartialFile file(destination, hash_thread, "k", stamp, kNoTick);
    append_range(file, content, 0, received);
    stdfs::copy(live / ".lft-partial", directory / ".lft-partial");
  }
};

}  // namespace

TEST_CASE("a killed receiver resumes from the last checkpoint") {
  const auto content = make_content(3 * kStep + 1000);
  const SourceStamp stamp{content.size(), 42};
  for (const std::size_t received : {std::size_t{100}, std::size_t{kStep - 1}, std::size_t{kStep},
                                     std::size_t{2 * kStep + 5}, content.size()}) {
    CAPTURE(received);
    const Crashed crashed(content, received, stamp);
    const Destination destination(crashed.directory.path());
    HashThread hash_thread;
    PartialFile file(destination, hash_thread, "k", stamp, kNoTick);
    CHECK(file.length() == received / kStep * kStep);
    CHECK(file.digest() == digest_of(Bytes(content).first(file.length())));
    append_range(file, content, file.length(), content.size());
    CHECK(file.digest() == digest_of(content));
  }
}

TEST_CASE("an orderly stop loses nothing") {
  const auto content = make_content(kStep + 700'000);
  const SourceStamp stamp{content.size() + 5, 1};
  const test::TempDir directory;
  const Destination destination(directory.path());
  HashThread hash_thread;
  {
    PartialFile file(destination, hash_thread, "k", stamp, kNoTick);
    append_range(file, content, 0, content.size());
  }
  CHECK(PartialFile::can_resume(destination, "k"));
  const PartialFile file(destination, hash_thread, "k", stamp, kNoTick);
  CHECK(file.length() == content.size());
}

TEST_CASE("data that changed on disk is not trusted") {
  const auto content = make_content(3 * kStep);
  const SourceStamp stamp{content.size(), 42};
  Crashed crashed(content, content.size(), stamp);
  auto resumed_length = [&] {
    const Destination destination(crashed.directory.path());
    HashThread hash_thread;
    return PartialFile(destination, hash_thread, "k", stamp, kNoTick).length();
  };
  SUBCASE("one flipped bit") {
    std::string data = test::read_file(crashed.data());
    data[kStep + 12345] ^= 1;
    test::write_file(crashed.data(), data);
    CHECK(resumed_length() == kStep);
  }
  SUBCASE("blocks that never reached the disk read as zeros") {
    stdfs::resize_file(crashed.data(), 2 * kStep + 10);
    stdfs::resize_file(crashed.data(), 3 * kStep);
    CHECK(resumed_length() == 2 * kStep);
  }
  SUBCASE("a shorter file") {
    stdfs::resize_file(crashed.data(), kStep + 1);
    CHECK(resumed_length() == kStep);
  }
  SUBCASE("a missing data file") {
    stdfs::remove(crashed.data());
    CHECK(resumed_length() == 0);
  }
}

TEST_CASE("a torn journal only costs the torn part") {
  const auto content = make_content(3 * kStep);
  const SourceStamp stamp{content.size(), 42};
  const Crashed crashed(content, content.size(), stamp);
  const std::string journal = test::read_file(crashed.journal());
  constexpr std::size_t kHeader = 32;
  constexpr std::size_t kRecord = 48;
  REQUIRE(journal.size() == kHeader + 3 * kRecord);
  for (std::size_t length = 0; length <= journal.size(); length += 7) {
    CAPTURE(length);
    test::write_file(crashed.journal(), journal.substr(0, length));
    // Work on a copy: opening a partial file repairs it.
    const test::TempDir copy;
    stdfs::copy(crashed.directory / ".lft-partial", copy / ".lft-partial");
    const Destination destination(copy.path());
    HashThread hash_thread;
    const PartialFile file(destination, hash_thread, "k", stamp, kNoTick);
    const std::size_t records = length < kHeader ? 0 : (length - kHeader) / kRecord;
    CHECK(file.length() == records * kStep);
  }
}

TEST_CASE("data from another version of the source is dropped") {
  const auto content = make_content(2 * kStep);
  const Crashed crashed(content, content.size(), {content.size(), 42});
  const Destination destination(crashed.directory.path());
  HashThread hash_thread;
  SUBCASE("other size") {
    const PartialFile file(destination, hash_thread, "k", {content.size() + 1, 42}, kNoTick);
    CHECK(file.length() == 0);
  }
  SUBCASE("other time") {
    const PartialFile file(destination, hash_thread, "k", {content.size(), 43}, kNoTick);
    CHECK(file.length() == 0);
  }
  CHECK_FALSE(PartialFile::can_resume(destination, "k"));
}

TEST_CASE("checkpoints from another journal are not accepted") {
  const auto content = make_content(2 * kStep);
  const Crashed one(content, content.size(), {content.size(), 1});
  const Crashed two(content, content.size(), {content.size(), 2});
  // The header of one with the records of the other, as after an unlucky block write.
  test::write_file(one.journal(), test::read_file(one.journal()).substr(0, 32) +
                                      test::read_file(two.journal()).substr(32));
  const Destination destination(one.directory.path());
  HashThread hash_thread;
  const PartialFile file(destination, hash_thread, "k", {content.size(), 1}, kNoTick);
  CHECK(file.length() == 0);
}

TEST_CASE("publishing applies the metadata") {
  const test::TempDir directory;
  const Destination destination(directory.path());
  HashThread hash_thread;
  const std::int64_t before_1970 = -1'500'000'000;
  PartialFile file(destination, hash_thread, "k", {5, before_1970}, kNoTick);
  file.append(as_bytes("hello"));
  file.seal(0751);
  const auto location = destination.locate("hello.sh");
  REQUIRE(destination.publish(file.data_name(), location, false) == 0);
  file.mark_published();
  struct stat info {};
  REQUIRE(::stat((directory / "hello.sh").c_str(), &info) == 0);
  const mode_t mask = ::umask(0);
  ::umask(mask);
  CHECK((info.st_mode & 07777) == (0751 & ~mask));
  CHECK(modified_ns(info) == before_1970);
  CHECK(test::read_file(directory / "hello.sh") == "hello");
}

TEST_CASE("a sealed read-only file can be reopened after a crash") {
  const auto content = make_content(kStep);
  const SourceStamp stamp{content.size(), 42};
  const Crashed crashed(content, content.size(), stamp);
  ::chmod(crashed.data().c_str(), 0400);
  const Destination destination(crashed.directory.path());
  HashThread hash_thread;
  const PartialFile file(destination, hash_thread, "k", stamp, kNoTick);
  CHECK(file.length() == content.size());
}

TEST_CASE("sweeping keeps only what can be resumed") {
  const auto content = make_content(kStep);
  const Crashed crashed(content, content.size(), {content.size(), 1});
  test::write_file(crashed.directory / ".lft-partial/orphan.part", "x");
  test::write_file(crashed.directory / ".lft-partial/lost.journal", "x");
  const Destination destination(crashed.directory.path());
  const PartialSummary kept = sweep_partial_files(destination);
  CHECK(kept.files == 1);
  CHECK(kept.bytes == kStep);
  CHECK_FALSE(stdfs::exists(crashed.directory / ".lft-partial/orphan.part"));
  CHECK_FALSE(stdfs::exists(crashed.directory / ".lft-partial/lost.journal"));
  CHECK(remove_partial_files(destination).files == 1);
  CHECK_FALSE(stdfs::exists(crashed.data()));
}
