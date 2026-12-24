#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <string>

#include "crypto/identity.h"
#include "crypto/peers.h"
#include "fs/destination.h"
#include "fs/partial_file.h"
#include "fs/path_rules.h"
#include "net/socket.h"
#include "proto/messages.h"
#include "transfer/active_files.h"
#include "transfer/authorise.h"

namespace lft {

struct ReceiveOptions {
  std::filesystem::path directory = ".";
  std::string bind_address;
  std::uint16_t port = kDefaultPort;
  bool replace_existing = false;
  bool once = false;
  PathRules path_rules;
  std::chrono::seconds timeout{30};
};

// Counters of one transfer, shared by its connections.
struct IncomingTransfer {
  std::string peer_name;
  std::uint64_t expected_files = 0;
  std::uint64_t expected_bytes = 0;
  std::chrono::steady_clock::time_point started = std::chrono::steady_clock::now();
  std::atomic<std::uint64_t> files_received = 0;
  std::atomic<std::uint64_t> files_unchanged = 0;
  std::atomic<std::uint64_t> refused = 0;            // conflicts and failures, also of directories
  std::atomic<std::uint64_t> bytes_done = 0;         // includes data that did not need sending
  std::atomic<std::uint64_t> bytes_transferred = 0;  // file contents that crossed the network
  std::atomic<int> connections = 0;
  // The most that `bytes_done` has been. That falls when a connection is lost, until the sender
  // offers the file again and the part that was kept has been checked. For showing the progress;
  // only the thread that calls ReceiveEvents::progress() uses it.
  std::uint64_t bytes_shown = 0;
  // Set when the sender comes back to a transfer that is over, because it missed the last message.
  bool repeated = false;

  // The latest results of each connection. If it breaks, the sender may not have seen them and
  // offers those entries again. They must not count twice.
  struct Counted {
    FileStatus status;
    std::uint64_t size;
  };
  std::mutex recent_mutex;
  std::map<std::pair<EntryKind, std::uint64_t>, Counted> recent;  // by kind and index

  // The path that each directory entry was used for, on file systems that change the form of
  // names. Holds only paths that are not plain ASCII.
  std::mutex entries_mutex;
  std::map<std::string, std::string> entries;  // Destination::entry_id() and path

  // The files that did not arrive, whichever side is the reason. If this program was restarted
  // during the transfer, it also counts the files that arrived before that.
  std::uint64_t files_missing() const {
    const std::uint64_t here = files_received + files_unchanged;
    return expected_files > here ? expected_files - here : 0;
  }
};

// Called from several threads at once.
class ReceiveEvents {
 public:
  virtual ~ReceiveEvents() = default;
  virtual void listening(std::uint16_t port, const PartialSummary& resumable) = 0;
  virtual void transfer_started(const IncomingTransfer& transfer) = 0;
  virtual void transfer_finished(const IncomingTransfer& transfer) = 0;
  virtual void file_finished(const Offer& offer, const Result& result) = 0;
  virtual void connection_failed(const std::string& peer, const std::string& reason) = 0;
  // Called about four times a second with every transfer that has an open connection.
  virtual void progress(const std::vector<std::shared_ptr<const IncomingTransfer>>& active) = 0;
};

class Receiver {
 public:
  Receiver(ReceiveOptions options, const Identity& identity, PeerStore& peers, Approver& approver,
           ReceiveEvents& events, const Cancel& cancel);
  ~Receiver();

  // Serves until cancelled, which is how a permanent receiver normally ends. With `once` it serves
  // until one transfer has finished, and others that were running then, and returns false when
  // something in them was not received; being cancelled before that throws.
  bool run();

 private:
  friend class IncomingSession;
  class Connection;
  using TransferKey = std::pair<DeviceKey, TransferId>;

  void serve(Socket socket, Connection& connection);
  void add_connection(Socket socket);
  void reap_connections(bool wait);
  // Returns nothing when the connection belongs to no open transfer.
  std::shared_ptr<IncomingTransfer> join_transfer(const DeviceKey& peer, const std::string& name,
                                                  const Begin& begin);
  void finish_transfer(const DeviceKey& peer, const TransferId& id);
  // The sender of a finished transfer has closed its connection as intended.
  void sender_left();

  const ReceiveOptions options_;
  const Identity& identity_;
  PeerStore& peers_;
  Approver& approver_;
  ReceiveEvents& events_;
  const Cancel& cancel_;

  Destination destination_;
  Listener listener_;
  Cancel stop_;  // ends every connection, on cancellation or after the last transfer
  ActiveFiles active_files_;
  std::mutex publish_mutex_;    // makes "check what exists, then rename" one step
  std::mutex approval_mutex_;   // one question at a time
  std::mutex transfers_mutex_;  // guards transfers_ and finished_
  std::map<TransferKey, std::shared_ptr<IncomingTransfer>> transfers_;
  std::deque<TransferKey> finished_;  // the latest ones
  std::atomic<bool> once_done_ = false;
  std::atomic<bool> once_failed_ = false;
  std::atomic<Socket::Clock::time_point> once_leave_ = Socket::Clock::time_point::max();
  std::list<Connection> connections_;
};

}  // namespace lft
