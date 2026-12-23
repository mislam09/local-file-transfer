#include "cli/arguments.h"

#include <array>

#include "support.h"

using namespace lft;

namespace {
constexpr auto kKnown = std::to_array<OptionSpec>({{"--to", true}, {"--json", false}});

Arguments parse(std::vector<std::string> words) {
  std::vector<char*> pointers;
  for (std::string& word : words) pointers.push_back(word.data());
  return Arguments(pointers, kKnown);
}
}  // namespace

TEST_CASE("options and positional arguments mix") {
  const Arguments a = parse({"one", "--to", "host", "two", "--json", "--", "--to"});
  CHECK(a.positional() == std::vector<std::string>{"one", "two", "--to"});
  CHECK(a.value("--to") == "host");
  CHECK(a.has("--json"));
  CHECK(parse({"--to=a=b"}).value("--to") == "a=b");
  CHECK(parse({"-"}).positional().size() == 1);
}

TEST_CASE("bad options are usage errors") {
  for (const auto& words : std::vector<std::vector<std::string>>{
           {"--unknown"}, {"--to"}, {"--json=1"}, {"--json", "--json"}, {"-x"}}) {
    CHECK(test::error_kind([&] { parse(words); }) == ErrorKind::usage);
  }
}
