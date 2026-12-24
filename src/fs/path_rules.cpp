#include "fs/path_rules.h"

#include <algorithm>
#include <array>

#include "proto/messages.h"

namespace lft {
namespace {

constexpr std::size_t kMaxComponent = 255;
constexpr std::size_t kMaxDepth = 128;

char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; }

bool equals_ignoring_case(std::string_view a, std::string_view b) {
  return std::ranges::equal(a, b, {}, lower, lower);
}

bool is_letter(char c) { return lower(c) >= 'a' && lower(c) <= 'z'; }

// Windows reserves these names in every directory, with any extension and any trailing spaces.
bool is_windows_device(std::string_view component) {
  std::string_view stem = component.substr(0, component.find_first_of(".:"));
  while (stem.ends_with(' ')) stem.remove_suffix(1);
  static constexpr std::array<std::string_view, 6> kNames = {"con", "prn",    "aux",
                                                             "nul", "conin$", "conout$"};
  if (std::ranges::any_of(kNames, [&](auto name) { return equals_ignoring_case(stem, name); })) {
    return true;
  }
  if (stem.size() < 4) return false;
  const std::string_view prefix = stem.substr(0, 3);
  const std::string_view digit = stem.substr(3);
  if (!equals_ignoring_case(prefix, "com") && !equals_ignoring_case(prefix, "lpt")) return false;
  // COM1 to COM9 and LPT1 to LPT9, including the superscript digits one to three.
  return (digit.size() == 1 && digit[0] >= '1' && digit[0] <= '9') || digit == "\xC2\xB9" ||
         digit == "\xC2\xB2" || digit == "\xC2\xB3";
}

}  // namespace

std::optional<std::string> reject_path(std::string_view path, const PathRules& rules) {
  if (path.empty()) return "the path is empty";
  if (path.size() > kMaxPath) return "the path is too long";
  if (path.find('\0') != path.npos) return "the path contains a NUL byte";
  if (path.front() == '/') return "the path is absolute";
  if (path.find('\\') != path.npos) return "the path contains a backslash";
  if (path.size() >= 2 && is_letter(path[0]) && path[1] == ':') {
    return "the path starts with a drive letter";
  }

  std::size_t depth = 0;
  for (std::size_t begin = 0; begin <= path.size();) {
    const std::size_t end = std::min(path.find('/', begin), path.size());
    const std::string_view component = path.substr(begin, end - begin);
    begin = end + 1;
    if (component.empty()) return "the path has an empty component";
    if (component == "." || component == "..") return "the path has a '.' or '..' component";
    if (component.size() > kMaxComponent) return "a name in the path is too long";
    if (++depth > kMaxDepth) return "the path is nested too deeply";
    if (depth == 1 && equals_ignoring_case(component, kStateDirectory)) {
      return "the path is reserved for partial transfers";
    }
    if (!rules.allow_windows_reserved && is_windows_device(component)) {
      return "the name is reserved on Windows; lft receive --allow-reserved-names accepts it";
    }
  }
  return {};
}

}  // namespace lft
