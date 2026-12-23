#define DOCTEST_CONFIG_IMPLEMENT
#include <doctest.h>

#include <csignal>

#include "crypto/primitives.h"

int main(int argc, char** argv) {
  std::signal(SIGPIPE, SIG_IGN);
  lft::initialise_crypto();
  return doctest::Context(argc, argv).run();
}
