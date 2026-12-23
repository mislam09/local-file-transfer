// Checks the path rules against an independent definition of "stays below the destination".

#include <cstdlib>
#include <filesystem>
#include <string_view>

#include "base/text.h"
#include "fs/path_rules.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::string_view text(reinterpret_cast<const char*>(data), size);
  if (lft::printable(lft::printable(text)) != lft::printable(text)) std::abort();
  if (lft::reject_path(text, {.allow_windows_reserved = true})) return 0;

  const std::filesystem::path path(text);
  if (path.empty() || path.is_absolute() || text.find('\0') != text.npos) std::abort();
  int depth = 0;
  for (const auto& part : path) {
    if (part.empty() || part == "." || part == "..") std::abort();
    ++depth;
  }
  if (depth == 0 || path.lexically_normal() != path) std::abort();
  return 0;
}
