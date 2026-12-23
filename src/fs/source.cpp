#include "fs/source.h"

#include <sys/stat.h>

#include <algorithm>
#include <set>

#include "base/error.h"
#include "base/text.h"
#include "fs/path_rules.h"

namespace lft {
namespace {

class Scanner {
 public:
  Scanner(SourceTree& tree, const Cancel& cancel) : tree_(tree), cancel_(cancel) {}

  void add_item(const std::filesystem::path& item) {
    std::error_code error;
    const std::filesystem::path local = std::filesystem::canonical(item, error);
    struct stat info {};
    if (error || ::stat(local.c_str(), &info) != 0) {
      throw Error(ErrorKind::usage, "cannot read '" + printable(item.string()) +
                                        "': " + (error ? error.message() : errno_text(errno)));
    }
    if (!S_ISREG(info.st_mode) && !S_ISDIR(info.st_mode)) {
      throw Error(ErrorKind::usage,
                  "'" + printable(item.string()) + "' is not a regular file or a directory");
    }
    // A link sends its target's contents under the link's own name.
    const std::filesystem::path given = std::filesystem::absolute(item).lexically_normal();
    std::string name = (given.has_filename() ? given : given.parent_path()).filename().string();
    if (name.empty() || name == "/") {
      throw Error(ErrorKind::usage, "the file system root has no name to send it under");
    }
    if (!names_.insert(name).second) {
      throw Error(ErrorKind::usage,
                  "two items would both be received as '" + printable(name) + "'");
    }
    tree_.roots.push_back({local, name});
    root_ = static_cast<std::uint32_t>(tree_.roots.size() - 1);
    visit(local, name, info);
  }

 private:
  void visit(const std::filesystem::path& local, const std::string& remote,
             const struct stat& info) {
    // The receiver applies its own rules to reserved names, so they are let through here.
    if (const auto reason = reject_path(remote, {.allow_windows_reserved = true})) {
      tree_.unreadable.push_back({remote, *reason});
      return;
    }
    const auto mode = static_cast<mode_t>(info.st_mode & 0777);
    if (S_ISREG(info.st_mode)) {
      const auto size = static_cast<std::uint64_t>(info.st_size);
      tree_.files.push_back({root_, mode, size, remote});
      tree_.total_bytes += size;
    } else if (S_ISDIR(info.st_mode)) {
      tree_.directories.push_back({root_, mode, 0, remote});
      visit_children(local, remote);
    } else {
      tree_.skipped.push_back({remote, S_ISLNK(info.st_mode) ? "symbolic link" : "special file"});
    }
  }

  void visit_children(const std::filesystem::path& local, const std::string& remote) {
    cancel_.check();
    std::error_code error;
    std::vector<std::string> names;
    std::filesystem::directory_iterator it(local, error);
    for (; !error && it != std::filesystem::directory_iterator(); it.increment(error)) {
      names.push_back(it->path().filename().string());
    }
    if (error) {
      tree_.unreadable.push_back({remote, error.message()});
      return;
    }
    std::ranges::sort(names);
    for (const std::string& name : names) {
      const std::string child = remote + "/" + name;
      if (name == kStateDirectory) {
        tree_.skipped.push_back({child, "partial transfers of a receiver"});
        continue;
      }
      struct stat info {};
      const std::filesystem::path path = local / name;
      if (::lstat(path.c_str(), &info) != 0) {
        tree_.unreadable.push_back({child, errno_text(errno)});
        continue;
      }
      visit(path, child, info);
    }
  }

  SourceTree& tree_;
  const Cancel& cancel_;
  std::set<std::string> names_;
  std::uint32_t root_ = 0;
};

}  // namespace

std::filesystem::path SourceTree::local_path(const SourceEntry& entry) const {
  const Root& root = roots[entry.root];
  if (entry.remote.size() == root.remote.size()) return root.local;
  return root.local / entry.remote.substr(root.remote.size() + 1);
}

SourceTree scan_sources(const std::vector<std::filesystem::path>& items, const Cancel& cancel) {
  SourceTree tree;
  Scanner scanner(tree, cancel);
  for (const auto& item : items) scanner.add_item(item);
  std::ranges::stable_sort(tree.files, std::ranges::greater{}, &SourceEntry::size);
  return tree;
}

}  // namespace lft
