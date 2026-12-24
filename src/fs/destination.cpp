#include "fs/destination.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/statvfs.h>

#include <array>
#include <cstring>
#include <memory>

#ifdef __APPLE__
#include <sys/attr.h>
#include <sys/mount.h>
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
    throw Error(ErrorKind::usage,
                "another lft process was still closing " + root.string() + ". Try again.");
  }
  try_names();
}

// Finds out what the file system does with letter case and with accents.
void Destination::try_names() {
  struct stat info{};
  folds_names_ = ::fstatat(state_.get(), "LOCK", &info, AT_SYMLINK_NOFOLLOW) == 0;

  const std::string composed = "\xC3\xA9" + std::string(kProbeSuffix);     // one character
  const std::string decomposed = "e\xCC\x81" + std::string(kProbeSuffix);  // a letter and an accent
  const UniqueFd fd(
      ::openat(state_.get(), composed.c_str(), O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600));
  if (!fd) return;  // the file system does not take such names
  if (::fstatat(state_.get(), decomposed.c_str(), &info, AT_SYMLINK_NOFOLLOW) == 0) {
    folds_names_ = true;
  }
  respells_names_ = stored_name(state_.get(), composed) != composed;
  ::unlinkat(state_.get(), composed.c_str(), 0);
}

Destination::~Destination() {
  // Leaves the directory behind when it still holds partial files.
  ::unlinkat(state_.get(), "lock", 0);
  ::unlinkat(root_.get(), std::string(kStateDirectory).c_str(), AT_REMOVEDIR);
}

// The name under which an entry is really stored.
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

// The spelling that this file system gives to a new entry with this name. HFS+ decomposes accented
// letters; the others keep what they get.
std::string Destination::spelling_of(const std::string& name) const {
  const std::string probe = name + std::string(kProbeSuffix);
  const std::lock_guard lock(probe_mutex_);
  ::unlinkat(state_.get(), probe.c_str(), 0);  // left by a crash, perhaps in other letter case
  const UniqueFd fd(::openat(state_.get(), probe.c_str(),
                             O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
  if (!fd) return name;
  std::string spelling = stored_name(state_.get(), probe);
  ::unlinkat(state_.get(), probe.c_str(), 0);
  if (!spelling.ends_with(kProbeSuffix)) return name;  // could not be determined
  spelling.resize(spelling.size() - kProbeSuffix.size());
  return spelling;
}

// The caller knows that the file system finds an entry under this name. Returns the entry's real
// name if it was created under another one that the file system treats as equal.
std::optional<std::string> Destination::alias_of(int parent, const std::string& name) const {
  if (!folds_names_) return {};
  std::string stored = stored_name(parent, name);
  if (stored == name || stored == spelling_of(name)) return {};
  return stored;
}

UniqueFd Destination::step_into(int parent, const std::string& name, mode_t mode) const {
  if (::mkdirat(parent, name.c_str(), mode) != 0) {
    if (errno != EEXIST) {
      throw_errno(ErrorKind::io, "cannot create the directory '" + printable(name) + "'");
    }
    if (const auto alias = alias_of(parent, name)) {
      throw Error(ErrorKind::io, "'" + printable(name) + "' collides with the existing '" +
                                     printable(*alias) + "'");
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
  if (const auto alias = alias_of(location.parent.get(), location.name)) {
    existing.found = Found::alias;
    existing.stored_name = *alias;
    return existing;
  }
  existing.found = S_ISREG(info.st_mode) ? Found::file : Found::other;
  existing.size = static_cast<std::uint64_t>(info.st_size);
  existing.modified_ns = modified_ns(info);
  existing.mode = info.st_mode & 0777;
  return existing;
}

std::optional<std::string> Destination::entry_id(const Location& location) const {
  struct stat info{};
  if (!respells_names_ || ::fstat(location.parent.get(), &info) != 0) return {};
  return std::to_string(info.st_ino) + "/" + spelling_of(location.name);
}

UniqueFd Destination::open_existing(const Location& location) const {
  UniqueFd fd(::openat(location.parent.get(), location.name.c_str(),
                       O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
  if (!fd) throw_errno(ErrorKind::io, "cannot open '" + printable(location.name) + "'");
  return fd;
}

void Destination::set_metadata(int fd, mode_t mode, std::int64_t modified_ns) const {
  // Floor division, so that times before 1970 keep a non-negative nanosecond part.
  constexpr std::int64_t kSecond = 1'000'000'000;
  std::int64_t seconds = modified_ns / kSecond;
  std::int64_t nanoseconds = modified_ns % kSecond;
  if (nanoseconds < 0) {
    nanoseconds += kSecond;
    --seconds;
  }
  std::array<timespec, 2> times{};
  times[0].tv_nsec = UTIME_OMIT;
  times[1].tv_sec = static_cast<time_t>(seconds);
  times[1].tv_nsec = static_cast<long>(nanoseconds);
  // A refusal means that the file system (FAT, for example) cannot store the value, or that an
  // existing file belongs to another user. The contents matter more.
  auto applied = [](int status) { return status == 0 || errno == EPERM || errno == ENOTSUP; };
  if (!applied(::fchmod(fd, (mode & 0777) & ~umask_))) {
    throw_errno(ErrorKind::io, "cannot set permissions");
  }
  if (!applied(::futimens(fd, times.data()))) {
    throw_errno(ErrorKind::io, "cannot set the modification time");
  }
}

void Destination::update_metadata(const Location& location, const Existing& inspected, mode_t mode,
                                  std::int64_t modified_ns) const {
  if (inspected.mode == (mode & ~umask_) && inspected.modified_ns == modified_ns) return;
  const UniqueFd fd = open_existing(location);
  struct stat info{};
  // Giving the source's time to other contents would hide the difference from every later transfer.
  if (::fstat(fd.get(), &info) != 0 || !S_ISREG(info.st_mode) ||
      static_cast<std::uint64_t>(info.st_size) != inspected.size ||
      lft::modified_ns(info) != inspected.modified_ns) {
    return;
  }
  set_metadata(fd.get(), mode, modified_ns);
}

int Destination::publish(const std::string& state_name, const Location& location,
                         bool replace) const {
  if (!replace) {
    return rename_no_replace(state_.get(), state_name.c_str(), location.parent.get(),
                             location.name.c_str());
  }
  const int status =
      ::renameat(state_.get(), state_name.c_str(), location.parent.get(), location.name.c_str());
  return status == 0 ? 0 : errno;
}

std::uint64_t Destination::free_space() const {
#ifdef __APPLE__
  // The block counts of statvfs have only 32 bits there and wrap at 16 TiB.
  struct statfs info{};
  if (::fstatfs(root_.get(), &info) != 0) return UINT64_MAX;
  return static_cast<std::uint64_t>(info.f_bavail) * info.f_bsize;
#else
  struct statvfs info{};
  if (::fstatvfs(root_.get(), &info) != 0) return UINT64_MAX;
  return static_cast<std::uint64_t>(info.f_bavail) * info.f_frsize;
#endif
}

}  // namespace lft
