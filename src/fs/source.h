#pragma once

#include <sys/types.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "base/cancel.h"

namespace lft {

struct SourceEntry {
  std::uint32_t root;  // index into SourceTree::roots
  mode_t mode;
  std::uint64_t size;
  std::string remote;  // path at the destination, relative, '/'-separated
};

struct SkippedEntry {
  std::string path;
  std::string reason;
};

// Everything one send command covers. Each item named on the command line keeps its own name at the
// destination; directories keep their structure below it.
struct SourceTree {
  struct Root {
    std::filesystem::path local;
    std::string remote;
  };
  std::vector<Root> roots;
  std::vector<SourceEntry> directories;  // parents before children
  std::vector<SourceEntry> files;        // largest first, so that parallel streams finish together
  std::vector<SkippedEntry> skipped;     // links and special files, which are never sent
  std::vector<SkippedEntry> unreadable;
  std::uint64_t total_bytes = 0;

  std::filesystem::path local_path(const SourceEntry& entry) const;
};

// Symbolic links named directly are followed. Links found inside directories are skipped. Throws
// Error{usage} when an item does not exist or two items would get the same name.
SourceTree scan_sources(const std::vector<std::filesystem::path>& items, const Cancel& cancel);

}  // namespace lft
