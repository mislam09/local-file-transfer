#include "base/error.h"

#include <system_error>

namespace lft {

std::string errno_text(int error) { return std::generic_category().message(error); }

void throw_errno(ErrorKind kind, const std::string& what, int error) {
  throw Error(kind, what + ": " + errno_text(error));
}

}  // namespace lft
