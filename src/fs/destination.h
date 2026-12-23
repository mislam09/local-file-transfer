#pragma once

#include <sys/stat.h>

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include "base/fd.h"
#include "base/files.h"

namespace lft {

std::int64_t modified_ns(const struct stat& info);

// Marks short-lived empty files in the state directory that show how the file system spells a name.
inline constexpr std::string_view kProbeSuffix = ".probe";

// The directory that receives files. All access goes through descriptors opened one path component
// at a time without following symbolic links, so nothing a peer sends can reach outside it, even if
// another process swaps a directory for a link in the meantime.
class Destination {
 public:
  // Creates the directory if needed, and takes a lock so that only one receiver uses it.
  explicit Destination(const std::filesystem::path& root);
  ~Destination();
  Destination(const Destination&) = delete;
  Destination& operator=(const Destination&) = delete;

  // What is currently stored under a name.
  enum class Found { nothing, file, other, alias };
  struct Existing {
    Found found = Found::nothing;
    std::uint64_t size = 0;
    std::int64_t modified_ns = 0;
    mode_t mode = 0;          // permission bits only
    std::string stored_name;  // for alias: the existing name that this file system treats as equal
  };

  // An open parent directory together with the last component of the path.
  struct Location {
    UniqueFd parent;
    std::string name;
  };

  // Opens the parent of a path that has passed reject_path(), creating missing directories. Throws
  // Error{io} with a readable reason when something is in the way.
  Location locate(std::string_view path) const;

  // Creates the directory, or accepts an existing one. The owner always keeps full access.
  void make_directory(std::string_view path, mode_t mode) const;

  Existing inspect(const Location& location) const;

  // Identifies the directory entry that a location stands for, whether it exists or not. Returns
  // nothing if the file system keeps names as they are, because the path is enough then. Otherwise
  // two paths can stand for the same entry, and inspect() cannot tell which of them it belongs to.
  std::optional<std::string> entry_id(const Location& location) const;

  // Opens an existing regular file for reading.
  UniqueFd open_existing(const Location& location) const;

  // Sets the permissions, reduced by the umask, and the modification time of an open file.
  void set_metadata(int fd, mode_t mode, std::int64_t modified_ns) const;
  // Does the same for an existing file, unless that has changed since it was inspected.
  void update_metadata(const Location& location, const Existing& inspected, mode_t mode,
                       std::int64_t modified_ns) const;

  // Moves a finished file from the state directory to its final name. With `replace` unset it fails
  // with EEXIST instead of overwriting. Returns 0 or an errno value.
  int publish(const std::string& state_name, const Location& location, bool replace) const;

  std::uint64_t free_space() const;
  int state_fd() const { return state_.get(); }

  // Makes completed renames durable.
  void flush() const { flush_file_system(root_.get()); }

 private:
  void try_names();
  UniqueFd step_into(int parent, const std::string& name, mode_t mode) const;
  std::string stored_name(int parent, const std::string& name) const;
  std::string spelling_of(const std::string& name) const;
  std::optional<std::string> alias_of(int parent, const std::string& name) const;

  UniqueFd root_;
  UniqueFd state_;
  std::optional<FileLock> lock_;
  mode_t umask_ = 022;
  bool folds_names_ = false;     // treats some different names as equal
  bool respells_names_ = false;  // stores another form of a name than it was given
  mutable std::mutex probe_mutex_;
};

}  // namespace lft
