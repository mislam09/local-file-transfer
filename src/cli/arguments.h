#pragma once

#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace lft {

struct OptionSpec {
  std::string_view name;  // including the dashes
  bool takes_value;
};

// Options may appear before or after positional arguments, as "--name value" or "--name=value".
// "--" ends the options. Anything unexpected throws Error{usage}.
class Arguments {
 public:
  Arguments(std::span<char* const> words, std::span<const OptionSpec> known);

  bool has(std::string_view option) const { return options_.contains(option); }
  std::optional<std::string> value(std::string_view option) const;
  const std::vector<std::string>& positional() const { return positional_; }

 private:
  std::map<std::string, std::string, std::less<>> options_;
  std::vector<std::string> positional_;
};

}  // namespace lft
