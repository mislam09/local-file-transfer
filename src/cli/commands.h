#pragma once

#include <span>

#include "base/cancel.h"

namespace lft {

// Exit codes, documented in the help text.
enum ExitCode : int {
  kExitSuccess = 0,
  kExitIncomplete = 1,
  kExitUsage = 2,
  kExitConnection = 3,
  kExitUntrusted = 4,
  kExitLocalError = 5,
  kExitCancelled = 130,
};

// Runs the program with the words that follow its name.
int run_command(std::span<char* const> words, const Cancel& cancel);

}  // namespace lft
