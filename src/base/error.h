#pragma once

#include <cerrno>
#include <stdexcept>
#include <string>

namespace lft {

enum class ErrorKind {
  usage,      // the command line or configuration is wrong
  io,         // a local file operation failed
  network,    // the connection failed, stalled or was corrupted; trying again can help
  protocol,   // the peer broke the protocol or speaks another version
  untrusted,  // the peer is unknown, refused, or not the device that was expected
  cancelled,  // the user stopped the program
};

class Error : public std::runtime_error {
 public:
  Error(ErrorKind kind, const std::string& message) : std::runtime_error(message), kind_(kind) {}
  ErrorKind kind() const noexcept { return kind_; }

 private:
  ErrorKind kind_;
};

std::string errno_text(int error);

[[noreturn]] void throw_errno(ErrorKind kind, const std::string& what, int error = errno);

}  // namespace lft
