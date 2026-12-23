#include "base/text.h"

#include "support.h"

using namespace lft;

TEST_CASE("printable text cannot control the terminal") {
  CHECK(printable("photo.jpg") == "photo.jpg");
  CHECK(printable("r\xC3\xA9sum\xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC") ==
        "r\xC3\xA9sum\xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC");
  CHECK(printable("a\x1b[2Jb\n") == "a\\x1b[2Jb\\x0a");
  CHECK(printable("\xC2\x9B"
                  "31m") == "\\xc2\\x9b31m");  // C1 control sequence introducer
  CHECK(printable("exe.\xE2\x80\xAEgpj") == "exe.\\xe2\\x80\\xaegpj");  // right-to-left override
  CHECK(printable("\xFF\xC3") == "\\xff\\xc3");                         // invalid and cut-off UTF-8
  CHECK(printable("\xC0\xAF") == "\\xc0\\xaf");                         // overlong slash
}

TEST_CASE("invisible characters are found") {
  CHECK_FALSE(has_invisible_characters("my laptop"));
  CHECK_FALSE(has_invisible_characters("B\xC3\xBCro \xE6\x97\xA5\xE6\x9C\xAC \xF0\x9F\x92\xBB"));
  CHECK_FALSE(has_invisible_characters("\xFF\xE2\x80"));
  CHECK(has_invisible_characters("beta\xE2\x80\x8B"));  // zero-width space
  CHECK(has_invisible_characters("be\xE2\x81\xA0ta"));  // word joiner
  CHECK(has_invisible_characters("beta\xC2\xA0"));      // no-break space
  CHECK(
      has_invisible_characters("\xEF\xBB\xBF"
                               "beta"));                    // byte order mark
  CHECK(has_invisible_characters("beta\xF3\xA0\x81\xA1"));  // tag character
}

TEST_CASE("JSON strings stay valid for any input") {
  CHECK(json_string("a\"b\\c\n") == "\"a\\\"b\\\\c\\u000a\"");
  CHECK(json_string("\xFFz") == "\"\\ufffdz\"");
}

TEST_CASE("sizes and durations") {
  CHECK(format_size(0) == "0 B");
  CHECK(format_size(999) == "999 B");
  CHECK(format_size(1500) == "1.50 kB");
  CHECK(format_size(999'999) == "1.00 MB");
  CHECK(format_size(123'456'789) == "123 MB");
  CHECK(format_duration(std::chrono::seconds(59)) == "0:59");
  CHECK(format_duration(std::chrono::seconds(3725)) == "1:02:05");
}

TEST_CASE("parsing sizes") {
  CHECK(parse_size("0") == 0);
  CHECK(parse_size("500k") == 500'000);
  CHECK(parse_size("1.5G") == 1'500'000'000);
  CHECK(parse_size("20M") == 20'000'000);
  for (const char* bad : {"", "k", "-1", "1..5", "1.", "5x", "1e9", "99999999999G", " 1"}) {
    CAPTURE(bad);
    CHECK_FALSE(parse_size(bad));
  }
}
