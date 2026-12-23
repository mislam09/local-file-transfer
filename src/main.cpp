#include <sys/resource.h>

#include <algorithm>
#include <csignal>
#include <cstdio>
#include <exception>
#include <span>

#include "base/cancel.h"
#include "cli/commands.h"
#include "crypto/primitives.h"

namespace {

lft::Cancel* stop_signal = nullptr;

void on_signal(int signal) {
  // A second Ctrl-C ends the program at once. Partial files survive that too.
  std::signal(signal, SIG_DFL);
  stop_signal->request();
}

// macOS allows 256 open files by default, which is tight for many simultaneous senders.
void raise_descriptor_limit() {
  rlimit limit{};
  if (::getrlimit(RLIMIT_NOFILE, &limit) != 0) return;
  limit.rlim_cur = std::max<rlim_t>(limit.rlim_cur, std::min<rlim_t>(limit.rlim_max, 8192));
  ::setrlimit(RLIMIT_NOFILE, &limit);
}

}  // namespace

int main(int argc, char** argv) {
  try {
    lft::Cancel cancel;
    stop_signal = &cancel;
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::signal(SIGPIPE, SIG_IGN);
    std::signal(SIGXFSZ, SIG_IGN);  // report a file size limit as a write error instead
    raise_descriptor_limit();
    lft::initialise_crypto();
    return lft::run_command(std::span(argv + std::min(argc, 1), argv + argc), cancel);
  } catch (const std::exception& error) {
    std::fprintf(stderr, "lft: %s\n", error.what());
    return lft::kExitLocalError;
  }
}
