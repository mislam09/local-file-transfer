#include "cli/arguments.h"

#include <algorithm>

#include "base/error.h"
#include "base/text.h"

namespace lft {

Arguments::Arguments(std::span<char* const> words, std::span<const OptionSpec> known) {
  bool options_ended = false;
  for (std::size_t i = 0; i < words.size(); ++i) {
    const std::string_view word = words[i];
    if (options_ended || !word.starts_with('-') || word == "-") {
      positional_.emplace_back(word);
      continue;
    }
    if (word == "--") {
      options_ended = true;
      continue;
    }
    const auto equals = word.find('=');
    const std::string name(word.substr(0, equals));
    const auto spec = std::ranges::find(known, name, &OptionSpec::name);
    if (spec == known.end()) {
      throw Error(ErrorKind::usage, "unknown option " + printable(name));
    }
    std::string value;
    if (spec->takes_value) {
      if (equals != word.npos) {
        value = word.substr(equals + 1);
      } else if (i + 1 < words.size()) {
        value = words[++i];
      } else {
        throw Error(ErrorKind::usage, name + " needs a value");
      }
    } else if (equals != word.npos) {
      throw Error(ErrorKind::usage, name + " does not take a value");
    }
    if (!options_.emplace(name, value).second) {
      throw Error(ErrorKind::usage, name + " was given twice");
    }
  }
}

std::optional<std::string> Arguments::value(std::string_view option) const {
  const auto found = options_.find(option);
  return found == options_.end() ? std::nullopt : std::optional(found->second);
}

}  // namespace lft
