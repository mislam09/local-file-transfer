#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <variant>
#include <vector>

#include "base/bytes.h"
#include "crypto/primitives.h"

namespace lft {

// Limits on fields that come from the peer. They are checked before anything is allocated.
inline constexpr std::size_t kMaxPath = 4096;
inline constexpr std::size_t kMaxReason = 512;
inline constexpr std::size_t kDataChunk = 256 * 1024;
inline constexpr std::size_t kMaxOutstandingOffers = 32;

using TransferId = std::array<std::uint8_t, 16>;
using PairingNonce = std::array<std::uint8_t, 32>;

// --- Authorisation -------------------------------------------------------------------------------

enum class TrustState : std::uint8_t {
  trusted = 0,  // the peer's key is in the store
  ask = 1,      // unknown, and a person is present to approve it
  refuse = 2,   // unknown, and nobody can approve it
};

struct Trust {
  TrustState state;
};
struct PairCommit {
  Digest commitment;
};
struct PairNonce {
  PairingNonce nonce;
};
struct PairAnswer {
  bool approved;
};

// --- Transfer ------------------------------------------------------------------------------------

struct Begin {
  TransferId transfer;
  bool primary;           // true for the connection that announces the end of the transfer
  bool compare_contents;  // compare by content even when size and modification time match
  std::uint64_t files;
  std::uint64_t bytes;
};

struct Ready {};  // the answer to Begin

enum class EntryKind : std::uint8_t { file = 0, directory = 1 };

struct Offer {
  std::uint64_t index;
  EntryKind kind;
  std::uint16_t mode;  // permission bits only
  std::uint64_t size;
  std::int64_t modified_ns;
  std::string path;
};

enum class Action : std::uint8_t {
  send = 0,     // send from `offset`; `digest` covers the bytes before it
  compare = 1,  // a file of this size exists; answer with the digest of the source
};

struct Decision {
  std::uint64_t index;
  Action action;
  std::uint64_t offset;
  Digest digest;
};

// The sender names its digest first. The other way round, a sender could collect digests of files
// that it does not have and test guesses about their contents in its own time.
struct Compared {
  std::uint64_t index;
  Digest digest;  // of the whole source file
};
struct Start {
  std::uint64_t index;
  std::uint64_t offset;
};
struct Data {
  Bytes bytes;  // points into the buffer that was decoded
};
struct End {
  Digest digest;  // of the whole file
};
struct Abort {
  std::string reason;
};

enum class FileStatus : std::uint8_t {
  received = 0,   // complete, verified and under its final name
  unchanged = 1,  // the destination already had it
  conflict = 2,   // something else is in the way and was left alone
  failed = 3,
};

struct Result {
  std::uint64_t index;
  FileStatus status;
  std::string reason;
};

struct KeepAlive {};
struct Finish {};
struct Finished {};

using Message =
    std::variant<Trust, PairCommit, PairNonce, PairAnswer, Begin, Ready, Offer, Decision, Compared,
                 Start, Data, End, Abort, Result, KeepAlive, Finish, Finished>;

// Appends the encoded message. Text that is over its limit is cut (reasons) or rejected (paths).
void encode(const Message& message, std::vector<std::uint8_t>& out);

// Decodes one record. Unknown types, values out of range and trailing bytes throw Error{protocol}.
Message decode(Bytes record);

// The type byte of a Data record, for building one in place around file contents.
extern const std::uint8_t kDataType;

const char* to_string(FileStatus status);

}  // namespace lft
