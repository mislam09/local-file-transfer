// Feeds arbitrary records to the message decoder. Whatever is accepted must encode to the same
// bytes again, so there is exactly one encoding of every message.

#include <algorithm>
#include <cstdlib>

#include "base/error.h"
#include "crypto/channel.h"
#include "proto/messages.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const lft::Bytes input(data, size);
  try {
    if (size >= 4) {
      const std::size_t length = lft::parse_record_length(input.first<4>());
      if (length > lft::SecureChannel::kMaxPlaintext + lft::SecureChannel::kOverhead) std::abort();
    }
  } catch (const lft::Error&) {
  }
  try {
    const lft::Message message = lft::decode(input);
    std::vector<std::uint8_t> again;
    lft::encode(message, again);
    if (!std::ranges::equal(again, input)) std::abort();
  } catch (const lft::Error&) {
  }
  return 0;
}
