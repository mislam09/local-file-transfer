#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "crypto/identity.h"
#include "crypto/peers.h"
#include "fs/source.h"
#include "net/socket.h"
#include "proto/messages.h"
#include "transfer/authorise.h"

namespace lft {

struct SendOptions {
  Endpoint target;
  std::optional<DeviceKey> expected_peer;  // refuse any other device, even a trusted one
  unsigned streams = 4;
  bool compare_contents = false;
  std::uint64_t bytes_per_second = 0;  // zero for no limit
  std::chrono::seconds timeout{30};
  std::chrono::seconds retry_for{30};  // how long to try to replace a lost connection
};

struct FileOutcome {
  std::string path;
  FileStatus status;
  std::string reason;
};

struct SendProgress {
  std::uint64_t files_done = 0;
  std::uint64_t files_total = 0;
  std::uint64_t bytes_done = 0;  // includes data the destination already had
  std::uint64_t bytes_total = 0;
  std::uint64_t bytes_transferred = 0;  // file contents that crossed the network
};

struct SendSummary {
  std::uint64_t files_received = 0;
  std::uint64_t files_unchanged = 0;
  std::uint64_t bytes_total = 0;
  std::uint64_t bytes_transferred = 0;
  std::chrono::duration<double> elapsed{};
  std::vector<FileOutcome> problems;  // conflicts and failures
};

// Called from several threads at once, except progress().
class SendEvents {
 public:
  virtual ~SendEvents() = default;
  virtual void connected(const Peer& peer, const std::string& address) = 0;
  // A working connection was lost. Called once when several are lost at the same time.
  virtual void reconnecting(const std::string& reason) = 0;
  virtual void file_finished(const FileOutcome& outcome, std::uint64_t size) = 0;
  // Called about four times a second once connected.
  virtual void progress(const SendProgress& progress) = 0;
};

// Sends everything in the tree. Problems with single files are reported in the summary; losing the
// receiver for good, being refused or being cancelled throws.
SendSummary send_tree(const SourceTree& tree, const SendOptions& options, const Identity& identity,
                      PeerStore& peers, Approver& approver, SendEvents& events,
                      const Cancel& cancel);

}  // namespace lft
