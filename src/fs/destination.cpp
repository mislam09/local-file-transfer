#include "fs/destination.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/statvfs.h>

#include <cstring>
#include <memory>

#ifdef __APPLE__
#include <sys/attr.h>
#include <sys/stdio.h>
#else
#include <linux/fs.h>
#include <sys/syscall.h>
#endif

#include "base/error.h"
#include "base/text.h"
#include "fs/path_rules.h"

namespace lft {
namespace {

constexpr int kOpenDirectory = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;

mode_t current_umask() {
  const mode_t value = ::umask(0);
  ::umask(value);
  return value;
}

bool is_unsupported(int error) {
  return error == ENOTSUP || error == EOPNOTSUPP || error == EINVAL || error == ENOSYS ||
         error == EPERM;
}

int rename_no_replace(int from_dir, const char* from, int to_dir, const char* to) {
#ifdef __APPLE__
  const long status = ::renameatx_np(from_dir, from, to_dir, to, RENAME_EXCL);
#else
  const long status = ::syscall(SYS_renameat2, from_dir, from, to_dir, to, RENAME_NOREPLACE);
#endif
  if (status == 0) return 0;
  if (!is_unsupported(errno)) return errno;

  // Some network and FUSE file systems lack an exclusive rename, but link() does not overwrite.
  if (::linkat(from_dir, from, to_dir, to, 0) == 0) {
    ::unlinkat(from_dir, from, 0);
    return 0;
  }
  if (!is_unsupported(errno)) return errno;

  // FAT and exFAT have neither. The caller serialises renames of this program, so only another
  // program that creates the same name at this very moment could still be overwritten.
  struct stat info{};
  if (::fstatat(to_dir, to, &info, AT_SYMLINK_NOFOLLOW) == 0) return EEXIST;
  return ::renameat(from_dir, from, to_dir, to) == 0 ? 0 : errno;
}

}  // namespace

std::int64_t modified_ns(const struct stat& info) {
#ifdef __APPLE__
  const timespec& time = info.st_mtimespec;
#else
  const timespec& time = info.st_mtim;
#endif
  return static_cast<std::int64_t>(time.tv_sec) * 1'000'000'000 + time.tv_nsec;
}

Destination::Destination(const std::filesystem::path& root) : umask_(current_umask()) {
  std::error_code error;
  std::filesystem::create_directories(root, error);
  // The user chose the root, so a symbolic link to it is fine. Everything below is not followed.
  root_ = UniqueFd(::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  if (!root_) throw_errno(ErrorKind::io, "cannot open the destination " + root.string());

  const std::string state(kStateDirectory);
  if (::mkdirat(root_.get(), state.c_str(), 0700) != 0 && errno != EEXIST) {
    throw_errno(ErrorKind::io, "cannot write to the destination " + root.string());
  }
  state_ = UniqueFd(::openat(root_.get(), state.c_str(), kOpenDirectory));
  if (!state_) throw_errno(ErrorKind::io, "cannot open " + (root / state).string());
  lock_ = FileLock::try_lock(state_.get(), "lock");
  if (!lock_) {
    throw Error(ErrorKind::usage, "another lft process is using " + root.string());
  }
  // The previous owner removes the state directory when it exits. A lock on a file that is already
  // unlinked protects nothing.
  struct stat info{};
  if (::fstatat(state_.get(), "lock", &info, AT_SYMLINK_NOFOLLOW) != 0) {
    throw Error(ErrorKind::usage, "another lft process was still closing " + root.string() +
                                      ". Try again.");
  }
  ignores_case_ = ::fstatat(state_.get(), "LOCK", &info, AT_SYMLINK_NOFOLLOW) == 0;
}

Destination::~Destination() {
  // Leaves the directory behind when it still holds partial files.
  ::unlinkat(state_.get(), "lock", 0);
  ::unlinkat(root_.get(), std::string(kStateDirectory).c_str(), AT_REMOVEDIR);
}

// The name under which an entry is really stored. It differs from the requested name when the file
// system treats the two as equal, by letter case or by Unicode normalisation.
std::string Destination::stored_name(int parent, const std::string& name) const {
#ifdef __APPLE__
  attrlist request{};
  request.bitmapcount = ATTR_BIT_MAP_COUNT;
  request.commonattr = ATTR_CMN_NAME;
  struct {
    std::uint32_t length;
    attrreference_t reference;
    char text[NAME_MAX * 3 + 1];
  } __attribute__((packed, aligned(4))) reply{};
  if (::getattrlistat(parent, name.c_str(), &request, &reply, sizeof reply, FSOPT_NOFOLLOW) != 0) {
    return name;
  }
  return reinterpret_cast<const char*>(&reply.reference) + reply.reference.attr_dataoffset;
#else
  // There is no call that returns the stored name, so look for an exact match in the directory. The
  // caller knows that the entry exists; if no name matches exactly, it is stored differently.
  UniqueFd copy(::openat(parent, ".", kOpenDirectory));
  const std::unique_ptr<DIR, int (*)(DIR*)> directory(::fdopendir(copy.get()), &::closedir);
  if (!directory) return name;
  copy.release();  // closedir() closes it
  std::string alias = "another name";
  while (const dirent* entry = ::readdir(directory.get())) {
    if (name == entry->d_name) return name;
    if (::strcasecmp(name.c_str(), entry->d_name) == 0) alias = entry->d_name;
  }
  return alias;
#endif
}

UniqueFd Destination::step_into(int parent, const std::string& name, mode_t mode) const {
  if (::mkdirat(parent, name.c_str(), mode) != 0) {
    if (errno != EEXIST) {
      throw_errno(ErrorKind::io, "cannot create the directory '" + printable(name) + "'");
    }
    if (ignores_case_) {
      const std::string stored = stored_name(parent, name);
      if (stored != name) {
        throw Error(ErrorKind::io, "'" + printable(name) + "' collides with the existing '" +
                                       printable(stored) + "'");
      }
    }
  }
  UniqueFd fd(::openat(parent, name.c_str(), kOpenDirectory));
  if (!fd) {
    if (errno == ELOOP || errno == ENOTDIR || errno == EMLINK) {
      throw Error(ErrorKind::io, "'" + printable(name) + "' exists and is not a directory");
    }
    throw_errno(ErrorKind::io, "cannot open the directory '" + printable(name) + "'");
  }
  return fd;
}

Destination::Location Destination::locate(std::string_view path) const {
  Location location;
  location.parent = UniqueFd(::openat(root_.get(), ".", kOpenDirectory));
  if (!location.parent) throw_errno(ErrorKind::io, "cannot open the destination");
  for (auto slash = path.find('/'); slash != path.npos; slash = path.find('/')) {
    location.parent = step_into(location.parent.get(), std::string(path.substr(0, slash)), 0777);
    path.remove_prefix(slash + 1);
  }
  location.name = path;
  return location;
}

void Destination::make_directory(std::string_view path, mode_t mode) const {
  const Location location = locate(path);
  const mode_t wanted = ((mode & 0777) | 0700) & ~umask_;
  const UniqueFd directory = step_into(location.parent.get(), location.name, wanted);
}

Destination::Existing Destination::inspect(const Location& location) const {
  Existing existing;
  struct stat info{};
  if (::fstatat(location.parent.get(), location.name.c_str(), &info, AT_SYMLINK_NOFOLLOW) != 0) {
    if (errno == ENOENT) return existing;
    throw_errno(ErrorKind::io, "cannot inspect '" + printable(location.name) + "'");
  }
  if (ignores_case_) {
    existing.stored_name = stored_name(location.parent.get(), location.name);
    if (existing.stored_name != location.name) {
      existing.found = Found::alias;
      return existing;
    }
  }
  existing.found = S_ISREG(info.st_mode) ? Found::file : Found::other;
  existing.size = static_cast<std::uint64_t>(info.st_size);
  existing.modified_ns = modified_ns(info);
  return existing;
}

UniqueFd Destination::open_existing(const Location& location) const {
  UniqueFd fd(::openat(location.parent.get(), location.name.c_str(),
                       O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
  if (!fd) throw_errno(ErrorKind::io, "cannot open '" + printable(location.name) + "'");
  return fd;
}

int Destination::publish(const std::string& state_name, const Location& location,
                         bool replace) const {
  if (!replace) {
    return rename_no_replace(state_.get(), state_name.c_str(), location.parent.get(),
                             location.name.c_str());
  }
  const int status = ::renameat(state_.get(), state_name.c_str(), location.parent.get(),
                                location.name.c_str());
  return status == 0 ? 0 : errno;
}

std::uint64_t Destination::free_space() const {
  struct statvfs info{};
  if (::fstatvfs(root_.get(), &info) != 0) return UINT64_MAX;
  return static_cast<std::uint64_t>(info.f_bavail) * info.f_frsize;
}

void Destination::flush() const {
#ifdef __APPLE__
  // One full flush makes everything written before it durable.
  if (::fcntl(root_.get(), F_FULLFSYNC) == 0) return;
  ::fsync(root_.get());
#else
  ::syncfs(root_.get());
#endif
}

}  // namespace lft
