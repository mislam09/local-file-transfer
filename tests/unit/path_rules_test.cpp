#include "fs/path_rules.h"

#include "support.h"

using namespace lft;
using namespace std::string_literals;

TEST_CASE("ordinary relative paths are accepted") {
  for (const auto& path : {"a"s, "a/b/c.txt"s, "..."s, "a/..b/c.."s, ".hidden"s, "with space/x"s,
                           "ab:c"s, "console.log"s, "com10"s, "lpt"s, "nullable"s,
                           "sub/.lft-partial"s, "caf\xC3\xA9"s, std::string(255, 'x')}) {
    CAPTURE(path);
    CHECK_FALSE(reject_path(path, {}));
  }
}

TEST_CASE("paths that could leave the destination or confuse it are rejected") {
  std::string deep = "d";
  for (int i = 0; i < 128; ++i) deep += "/d";
  for (const auto& path : {""s,
                           "/"s,
                           "/etc/passwd"s,
                           ".."s,
                           "../x"s,
                           "a/../../x"s,
                           "a/.."s,
                           "."s,
                           "./a"s,
                           "a/./b"s,
                           "a//b"s,
                           "a/"s,
                           "a\0b"s,
                           "..\\x"s,
                           "a\\b"s,
                           "C:"s,
                           "c:/x"s,
                           "C:evil"s,
                           "a:b"s,
                           ".lft-partial/x.part"s,
                           ".LFT-Partial"s,
                           std::string(256, 'x'),
                           std::string(5000, 'x'),
                           deep}) {
    CAPTURE(path);
    CHECK(reject_path(path, {.allow_windows_reserved = true}));
  }
}

TEST_CASE("names reserved on Windows are rejected unless allowed") {
  for (const auto& path : {"con"s, "CON"s, "dir/aux.c"s, "nul.tar.gz"s, "COM1"s, "lpt9.txt"s,
                           "com\xC2\xB2"s, "prn .txt"s, "CONOUT$"s, "nul/x"s, "aux:stream"s}) {
    CAPTURE(path);
    CHECK(reject_path(path, {}));
    CHECK_FALSE(reject_path(path, {.allow_windows_reserved = true}));
  }
}
