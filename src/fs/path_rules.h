#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace lft {

// Directory inside the destination that holds partial files and journals. Peers may not name it.
inline constexpr std::string_view kStateDirectory = ".lft-partial";

struct PathRules {
  // Accept names such as "aux.c" that Windows, and drives shared with it, cannot store.
  bool allow_windows_reserved = false;
};

// Decides whether a path from a peer may be created below the destination. Returns the reason for
// rejecting it, or nothing when it is acceptable. Paths are relative and use '/'.
std::optional<std::string> reject_path(std::string_view path, const PathRules& rules);

}  // namespace lft
