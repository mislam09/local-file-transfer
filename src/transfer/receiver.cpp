#include "transfer/receiver.h"

#include <sys/socket.h>

#include <algorithm>
#include <deque>
#include <optional>
#include <system_error>
#include <thread>
#include <vector>

#include "base/error.h"
#include "base/text.h"
#include "fs/hash_file.h"
#include "transfer/outgoing.h"

namespace lft {
namespace {

constexpr std::size_t kMaxConnections = 80;
// Connections that have not proved to be a trusted device yet.
constexpr std::ptrdiff_t kMaxPending = 16;
constexpr std::size_t kMaxRememberedTransfers = 256;
// Lost connections leave their recent results behind. This only limits memory.
constexpr std::size_t kMaxRecentResults = 4096;
// With `once`, a sender that missed the last message can still come back for it. If its connection
// was cut, it does so at once. If the link went silent, it first has to notice that.
constexpr auto kStayAfterClose = std::chrono::seconds(1);
constexpr auto kStayAfterLoss = std::chrono::seconds(70);
constexpr const char* kEntryTaken =
    "the destination stores another file of this transfer under this name";

// Partial files are kept per sender, so one device cannot continue or damage another's data.
std::string partial_key(const DeviceKey& peer, const std::string& path) {
  const Digest digest = hash_parts("lft partial file", {peer, as_bytes(path)});
  return to_hex(Bytes(digest).first(16));
}

bool is_ascii(std::string_view text) {
  return std::ranges::all_of(text, [](char c) { return static_cast<unsigned char>(c) < 0x80; });
}

template <typename... Handlers>
struct Overloaded : Handlers... {
  using Handlers::operator()...;
};

}  // namespace

// The receiving end of one authorised connection.
class IncomingSession {
 public:
  IncomingSession(Receiver& receiver, Session& session, const std::string& peer_name)
      : receiver_(receiver),
        channel_(session.channel),
        peer_key_(session.peer_key),
        peer_name_(peer_name),
        outgoing_(channel_) {}

  ~IncomingSession() {
    while (!incoming_.empty()) drop(incoming_.begin()->first);
  }
  IncomingSession(const IncomingSession&) = delete;
  IncomingSession& operator=(const IncomingSession&) = delete;

  void run() {
    begin_ = expect_message<Begin>(channel_);
    transfer_ = receiver_.join_transfer(peer_key_, peer_name_, begin_);
    if (!transfer_) return;
    const ConnectionCount count(transfer_->connections);
    outgoing_.send(Ready{});
    while (!finished_) {
      outgoing_.set_busy(false);
      const Message message = receive_message(channel_);
      outgoing_.set_busy(true);
      std::visit(Overloaded{
                     [&](const Offer& m) { on_offer(m); },
                     [&](const Compared& m) { on_compared(m); },
                     [&](const Start& m) { on_start(m); },
                     [&](const Data& m) { on_data(m); },
                     [&](const End& m) { on_end(m); },
                     [&](const Abort&) { on_abort(); },
                     [&](const Finish&) { on_finish(); },
                     [&](const KeepAlive&) {},
                     [&](const auto&) { out_of_order(); },
                 },
                 message);
    }
  }

 private:
  struct ConnectionCount {
    explicit ConnectionCount(std::atomic<int>& value) : counter(value) { ++counter; }
    ~ConnectionCount() { --counter; }
    std::atomic<int>& counter;
  };

  // A file that was offered and has no result yet. The claim outlives the partial file.
  struct Incoming {
    Incoming(const Offer& file, std::optional<ActiveFiles::Claim> right_to_write)
        : offer(file), claim(std::move(right_to_write)) {}

    Offer offer;
    std::optional<ActiveFiles::Claim> claim;
    std::unique_ptr<PartialFile> partial;
    std::uint64_t resume_offset = 0;
    bool awaiting_comparison = false;
    Destination::Existing existing;         // what it is compared with
    std::optional<Digest> existing_digest;  // of that file
    std::uint64_t counted = 0;              // this file's share of IncomingTransfer::bytes_done
  };

  [[noreturn]] static void out_of_order() {
    throw Error(ErrorKind::protocol, "the peer sent a message out of order");
  }

  std::function<void()> tick() {
    return [this] {
      receiver_.stop_.check();
      outgoing_.check();
    };
  }

  SourceStamp stamp(const Offer& offer) const { return {offer.size, offer.modified_ns}; }

  void finish_file(const Offer& offer, FileStatus status, std::string reason = {}) {
    const auto key = std::pair(offer.kind, offer.index);
    bool repeated = false;
    {
      const std::lock_guard lock(transfer_->recent_mutex);
      auto& recent = transfer_->recent;
      if (const auto earlier = recent.find(key); earlier != recent.end()) {
        const FileStatus before = earlier->second.status;
        // The file is here because this transfer brought it.
        if (status == FileStatus::unchanged && before == FileStatus::received) status = before;
        repeated = status == before;
        count_result(offer.kind, earlier->second, -1);
        recent.erase(earlier);
      }
      const IncomingTransfer::Counted counted{status, offer.size};
      count_result(offer.kind, counted, +1);
      if (recent.size() < kMaxRecentResults) recent.emplace(key, counted);
      // The sender waits for at most this many results, so it has seen the older ones.
      own_results_.push_back(key);
      if (own_results_.size() > kMaxOutstandingOffers) {
        recent.erase(own_results_.front());
        own_results_.pop_front();
      }
    }
    const Result result{offer.index, status, std::move(reason)};
    if (!repeated) receiver_.events_.file_finished(offer, result);
    outgoing_.send(result);
  }

  void count_result(EntryKind kind, const IncomingTransfer::Counted& result, int change) {
    const auto delta = static_cast<std::uint64_t>(change);
    if (result.status == FileStatus::conflict || result.status == FileStatus::failed) {
      transfer_->refused += delta;
    } else if (kind == EntryKind::file) {
      const bool received = result.status == FileStatus::received;
      (received ? transfer_->files_received : transfer_->files_unchanged) += delta;
      transfer_->bytes_done += delta * result.size;
    }
  }

  void count(Incoming& incoming, std::uint64_t bytes) {
    incoming.counted += bytes;
    transfer_->bytes_done += bytes;
  }

  // Forgets a file that was not received, including its share of the progress.
  void drop(std::uint64_t index) {
    const auto found = incoming_.find(index);
    if (found == incoming_.end()) return;
    transfer_->bytes_done -= found->second.counted;
    incoming_.erase(found);
  }

  // Runs one step for a file. A local problem ends that file and not the connection.
  template <typename Step>
  void guarded(const Offer& offer, Step&& step) {
    try {
      step();
    } catch (const Error& error) {
      if (error.kind() != ErrorKind::io) throw;
      const Offer copy = offer;
      if (current_ && *current_ == copy.index) {
        current_.reset();
        discarding_ = true;
      }
      drop(copy.index);
      finish_file(copy, FileStatus::failed, error.what());
    }
  }

  void on_offer(const Offer& offer) {
    if (transfer_->repeated || incoming_.size() >= kMaxOutstandingOffers ||
        incoming_.contains(offer.index)) {
      out_of_order();
    }
    if (const auto reason = reject_path(offer.path, receiver_.options_.path_rules)) {
      finish_file(offer, FileStatus::failed, *reason);
      return;
    }
    guarded(offer, [&] {
      if (offer.kind == EntryKind::directory) {
        receiver_.destination_.make_directory(offer.path, offer.mode);
        finish_file(offer, FileStatus::received);
      } else {
        consider_file(offer);
      }
    });
  }

  void consider_file(const Offer& offer) {
    auto claim = receiver_.active_files_.claim(partial_key(peer_key_, offer.path), begin_.transfer,
                                               outgoing_, tick());
    if (!claim) throw Error(ErrorKind::io, "another transfer is writing this file");
    Incoming incoming(offer, std::move(claim));

    // Look only while holding the claim: the previous holder may just have finished this file.
    const auto location = receiver_.destination_.locate(offer.path);
    const auto existing = receiver_.destination_.inspect(location);
    if (existing.found == Destination::Found::file && !claim_entry(offer, location)) {
      finish_file(offer, FileStatus::conflict, kEntryTaken);
      return;
    }
    if (existing.found == Destination::Found::file && existing.size == offer.size) {
      if (existing.modified_ns == offer.modified_ns && !begin_.compare_contents) {
        finish_equal(offer, location, existing);
        return;
      }
      // Same size but another time: often the same file copied by other means. Both sides read
      // their copy at the same time.
      const UniqueFd fd = receiver_.destination_.open_existing(location);
      outgoing_.send(Decision{offer.index, Action::compare, 0, {}});
      incoming.awaiting_comparison = true;
      incoming.existing = existing;
      incoming.existing_digest = digest_of(fd.get(), offer.size);
      incoming_.emplace(offer.index, std::move(incoming));
      return;
    }
    if (const auto reason = conflict(existing)) {
      finish_file(offer, FileStatus::conflict, *reason);
      return;
    }
    accept_file(std::move(incoming));
  }

  // The destination already has these contents. With --replace the file also takes over the
  // permissions and the time; without it, existing files are never touched.
  void finish_equal(const Offer& offer, const Destination::Location& location,
                    const Destination::Existing& existing) {
    if (receiver_.options_.replace_existing) {
      receiver_.destination_.update_metadata(location, existing, offer.mode, offer.modified_ns);
    }
    PartialFile::remove(receiver_.destination_, partial_key(peer_key_, offer.path));
    finish_file(offer, FileStatus::unchanged);
  }

  // Returns nothing when the file got shorter or cannot be read to the end.
  std::optional<Digest> digest_of(int fd, std::uint64_t size) {
    try {
      Hasher hasher;
      if (hash_file(fd, 0, size, hasher, tick())) return hasher.digest();
    } catch (const Error& error) {
      if (error.kind() != ErrorKind::io) throw;
    }
    return {};
  }

  // Two paths of one transfer can end up as the same file when the file system changes the form of
  // names. The first one gets it. Returns false for the second one, which must not replace it.
  bool claim_entry(const Offer& offer, const Destination::Location& location) {
    if (is_ascii(offer.path)) return true;
    const auto id = receiver_.destination_.entry_id(location);
    if (!id) return true;
    const std::lock_guard lock(transfer_->entries_mutex);
    return transfer_->entries.try_emplace(*id, offer.path).first->second == offer.path;
  }

  std::optional<std::string> conflict(const Destination::Existing& existing) const {
    switch (existing.found) {
      case Destination::Found::nothing:
        return {};
      case Destination::Found::alias:
        return "the destination cannot tell this name apart from the existing '" +
               printable(existing.stored_name) + "'";
      case Destination::Found::other:
        return "something that is not a regular file has this name";
      case Destination::Found::file:
        if (receiver_.options_.replace_existing) return {};
        return "a different file already exists";
    }
    return {};
  }

  void accept_file(Incoming incoming) {
    const Offer& offer = incoming.offer;
    Decision decision{offer.index, Action::send, 0, {}};
    // New files are created only when their data arrives, which keeps few descriptors open.
    if (PartialFile::can_resume(receiver_.destination_, partial_key(peer_key_, offer.path))) {
      open_partial(incoming);
      decision.offset = incoming.resume_offset = incoming.partial->length();
    }
    decision.digest = incoming.partial ? incoming.partial->digest() : Hasher().digest();

    const std::uint64_t needed = offer.size - decision.offset;
    const std::uint64_t available = receiver_.destination_.free_space();
    if (needed > available) {
      throw Error(ErrorKind::io, "not enough disk space: " + format_size(needed) + " needed, " +
                                     format_size(available) + " free");
    }
    incoming_.emplace(decision.index, std::move(incoming));
    outgoing_.send(decision);
  }

  void open_partial(Incoming& incoming) {
    incoming.partial = std::make_unique<PartialFile>(receiver_.destination_, hash_thread_,
                                                     partial_key(peer_key_, incoming.offer.path),
                                                     stamp(incoming.offer), tick());
  }

  void on_compared(const Compared& compared) {
    const auto found = incoming_.find(compared.index);
    if (found == incoming_.end() || !found->second.awaiting_comparison) out_of_order();
    Incoming incoming = std::move(found->second);
    incoming_.erase(found);
    incoming.awaiting_comparison = false;
    const Offer offer = incoming.offer;
    guarded(offer, [&] {
      if (incoming.existing_digest == compared.digest) {
        finish_equal(offer, receiver_.destination_.locate(offer.path), incoming.existing);
      } else if (!receiver_.options_.replace_existing) {
        finish_file(offer, FileStatus::conflict, "a different file already exists");
      } else {
        accept_file(std::move(incoming));
      }
    });
  }

  void on_start(const Start& start) {
    const auto found = incoming_.find(start.index);
    if (current_ || discarding_ || found == incoming_.end() || found->second.awaiting_comparison) {
      out_of_order();
    }
    Incoming& incoming = found->second;
    if (start.offset != 0 && start.offset != incoming.resume_offset) out_of_order();
    current_ = start.index;
    guarded(incoming.offer, [&] {
      if (!incoming.partial) open_partial(incoming);
      if (start.offset == 0 && incoming.partial->length() != 0) incoming.partial->restart();
      count(incoming, start.offset);
    });
  }

  void on_data(const Data& data) {
    if (discarding_) return;
    if (!current_) out_of_order();
    Incoming& incoming = incoming_.at(*current_);
    if (data.bytes.size() > incoming.offer.size - incoming.partial->length()) {
      throw Error(ErrorKind::protocol, "the peer sent more data than it announced");
    }
    guarded(incoming.offer, [&] {
      incoming.partial->append(data.bytes);
      count(incoming, data.bytes.size());
      transfer_->bytes_transferred += data.bytes.size();
    });
  }

  void on_end(const End& end) {
    if (std::exchange(discarding_, false)) return;
    if (!current_) out_of_order();
    Incoming& incoming = incoming_.at(*current_);
    if (incoming.partial->length() != incoming.offer.size) {
      throw Error(ErrorKind::protocol, "the peer ended a file early");
    }
    guarded(incoming.offer, [&] {
      if (incoming.partial->digest() != end.digest) {
        incoming.partial->discard();
        throw Error(ErrorKind::io, "the received data does not match the source");
      }
      incoming.partial->seal(incoming.offer.mode);
      const auto refusal = publish(incoming);
      const Offer offer = incoming.offer;
      current_.reset();
      drop(offer.index);
      finish_file(offer, refusal ? FileStatus::conflict : FileStatus::received,
                  refusal.value_or(""));
    });
    discarding_ = false;
  }

  // Gives the finished file its final name. Returns the reason if something is in the way; that can
  // have appeared since the offer, for example from another sender.
  std::optional<std::string> publish(Incoming& incoming) {
    const std::lock_guard lock(receiver_.publish_mutex_);
    const auto location = receiver_.destination_.locate(incoming.offer.path);
    const auto existing = receiver_.destination_.inspect(location);
    auto refusal = conflict(existing);
    if (!refusal && !claim_entry(incoming.offer, location)) refusal = kEntryTaken;
    if (!refusal) {
      const bool replace = existing.found == Destination::Found::file;
      const int error =
          receiver_.destination_.publish(incoming.partial->data_name(), location, replace);
      if (error == 0) {
        incoming.partial->mark_published();
        return {};
      }
      if (error == EXDEV) {
        throw Error(ErrorKind::io, "the target directory is on another file system");
      }
      if (error != EEXIST) throw_errno(ErrorKind::io, "cannot move the file into place", error);
      refusal = "a different file already exists";
    }
    incoming.partial->discard();
    return refusal;
  }

  // The sender gave up on the current file, usually because the source changed under it.
  void on_abort() {
    if (std::exchange(discarding_, false)) return;
    if (!current_) out_of_order();
    incoming_.at(*current_).partial->discard();
    drop(*current_);
    current_.reset();
  }

  void on_finish() {
    if (!channel_.received_last() || current_ || !incoming_.empty()) out_of_order();
    if (begin_.primary && !transfer_->repeated) {
      receiver_.destination_.flush();
      receiver_.finish_transfer(peer_key_, begin_.transfer);
    }
    outgoing_.send_last(Finished{});
    finished_ = true;
    if (begin_.primary && receiver_.options_.once) {
      channel_.socket().wait_for_close();
      receiver_.sender_left();
    }
  }

  Receiver& receiver_;
  SecureChannel& channel_;
  const DeviceKey peer_key_;
  const std::string peer_name_;
  Outgoing outgoing_;
  Begin begin_{};
  std::shared_ptr<IncomingTransfer> transfer_;
  HashThread hash_thread_;  // shared by the partial files, so it has to outlive them
  std::map<std::uint64_t, Incoming> incoming_;
  std::deque<std::pair<EntryKind, std::uint64_t>> own_results_;  // keys in transfer_->recent
  std::optional<std::uint64_t> current_;                         // the file whose data is arriving
  bool discarding_ = false;  // the current file failed; its remaining data is ignored
  bool finished_ = false;
};

// Stands in while the person is busy with a question about another device.
class NobodyToAsk : public Approver {
 public:
  bool can_ask() const override { return false; }
  bool approve(const PairingRequest&) override { return false; }
  void show_code(const PairingRequest&) override {}
};

// A connection is pending until it belongs to a trusted device or to the one device that the user
// is being asked about. Pending ones may be evicted to make room.
class Receiver::Connection {
 public:
  explicit Connection(UniqueFd control) : control_(std::move(control)) {}

  void settle() {
    const std::lock_guard lock(mutex_);
    control_.reset();
  }
  void evict() {
    const std::lock_guard lock(mutex_);
    if (control_) ::shutdown(control_.get(), SHUT_RDWR);
    control_.reset();
  }
  bool pending() {
    const std::lock_guard lock(mutex_);
    return static_cast<bool>(control_);
  }

  std::thread thread;
  std::atomic<bool> done = false;

 private:
  std::mutex mutex_;
  UniqueFd control_;
};

Receiver::Receiver(ReceiveOptions options, const Identity& identity, PeerStore& peers,
                   Approver& approver, ReceiveEvents& events, const Cancel& cancel)
    : options_(std::move(options)),
      identity_(identity),
      peers_(peers),
      approver_(approver),
      events_(events),
      cancel_(cancel),
      destination_(options_.directory),
      listener_(options_.bind_address, options_.port) {}

Receiver::~Receiver() {
  stop_.request();
  reap_connections(true);
}

bool Receiver::run() {
  events_.listening(listener_.port(), sweep_partial_files(destination_));
  bool unfinished = false;  // some transfer has a connection
  while (!cancel_.requested() && Socket::Clock::now() < once_leave_.load()) {
    auto socket = listener_.accept(std::chrono::milliseconds(250), stop_);
    reap_connections(false);
    if (socket) add_connection(std::move(*socket));
    std::vector<std::shared_ptr<const IncomingTransfer>> active;
    {
      const std::lock_guard lock(transfers_mutex_);
      for (const auto& [key, transfer] : transfers_) {
        const std::uint64_t done = std::min(transfer->bytes_done.load(), transfer->expected_bytes);
        transfer->bytes_shown = std::max(transfer->bytes_shown, done);
        if (transfer->connections > 0) active.push_back(transfer);
      }
      unfinished = !active.empty();
      // Transfers that are still running may finish too, also after losing their connection. Under
      // the lock, so that this cannot undo what finish_transfer() and sender_left() set.
      if (once_done_ && unfinished) once_leave_ = Socket::Clock::now() + kStayAfterLoss;
    }
    events_.progress(active);
  }
  if (cancel_.requested()) stop_.request();
  reap_connections(true);
  if (options_.once && (!once_done_ || unfinished)) cancel_.check();
  return !once_failed_;
}

void Receiver::add_connection(Socket socket) {
  auto pending = [](Connection& connection) { return connection.pending(); };
  // A handshake takes milliseconds on a local network, so the oldest pending connection is the one
  // least likely to be honest. Refusing new ones instead would let a few idle ones block everybody.
  if (std::ranges::count_if(connections_, pending) >= kMaxPending) {
    std::ranges::find_if(connections_, pending)->evict();
  }
  if (connections_.size() >= kMaxConnections) return;
  Connection& connection = connections_.emplace_back(socket.duplicate());
  try {
    connection.thread = std::thread([this, &connection, s = std::move(socket)]() mutable {
      serve(std::move(s), connection);
      connection.settle();
      connection.done = true;
    });
  } catch (const std::system_error& error) {
    connections_.pop_back();
    events_.connection_failed("a new client", error.what());
  }
}

void Receiver::reap_connections(bool wait) {
  for (auto it = connections_.begin(); it != connections_.end();) {
    if (wait || it->done) {
      it->evict();  // no reason to wait for a stranger
      it->thread.join();
      it = connections_.erase(it);
    } else {
      ++it;
    }
  }
}

void Receiver::serve(Socket socket, Connection& connection) {
  std::string peer = socket.peer_address();
  try {
    Session session = server_handshake(std::move(socket), identity_);
    peer = "'" + session.peer_name + "' (" + peer + ")";
    Peer known;
    {
      // Trusted devices never wait behind an open question.
      std::unique_lock lock(approval_mutex_, std::defer_lock);
      if (!peers_.find(session.peer_key) && !lock.try_lock()) {
        NobodyToAsk nobody;
        known = authorise(session, Role::server, identity_, peers_, nobody, "");
      } else {
        connection.settle();
        known = authorise(session, Role::server, identity_, peers_, approver_, "");
      }
    }
    session.channel.socket().set_idle_timeout(options_.timeout);
    IncomingSession(*this, session, known.name).run();
  } catch (const Error& error) {
    if (error.kind() != ErrorKind::cancelled) events_.connection_failed(peer, error.what());
  } catch (const std::exception& error) {
    events_.connection_failed(peer, error.what());
  }
}

std::shared_ptr<IncomingTransfer> Receiver::join_transfer(const DeviceKey& peer,
                                                          const std::string& name,
                                                          const Begin& begin) {
  const std::lock_guard lock(transfers_mutex_);
  const TransferKey key{peer, begin.transfer};
  // Only the primary connection opens a transfer. Another one can arrive late, when the transfer is
  // over, or early, when this program was restarted; the sender then tries again if it needs to.
  if (!begin.primary && !transfers_.contains(key)) return nullptr;
  if (std::ranges::find(finished_, key) != finished_.end()) {
    auto again = std::make_shared<IncomingTransfer>();
    again->repeated = true;
    return again;
  }
  if (once_done_ && !transfers_.contains(key)) return nullptr;
  auto& transfer = transfers_[key];
  if (!transfer) {
    transfer = std::make_shared<IncomingTransfer>();
    transfer->peer_name = name;
    transfer->expected_files = begin.files;
    transfer->expected_bytes = begin.bytes;
    events_.transfer_started(*transfer);
    if (transfers_.size() > kMaxRememberedTransfers) {
      // Interrupted transfers that never came back.
      const auto kept = transfer;
      std::erase_if(transfers_, [](const auto& entry) { return entry.second.use_count() == 1; });
      return kept;
    }
  }
  return transfer;
}

void Receiver::finish_transfer(const DeviceKey& peer, const TransferId& id) {
  std::shared_ptr<IncomingTransfer> transfer;
  {
    const std::lock_guard lock(transfers_mutex_);
    auto node = transfers_.extract({peer, id});
    if (node.empty()) return;  // the sender came back during the final flush, and that was faster
    transfer = std::move(node.mapped());
    finished_.push_back(node.key());
    if (finished_.size() > kMaxRememberedTransfers) finished_.pop_front();
  }
  events_.transfer_finished(*transfer);
  if (options_.once) {
    // Another transfer that is already running may still finish after this one.
    if (transfer->refused > 0 || transfer->files_missing() > 0) once_failed_ = true;
    once_done_ = true;
    once_leave_ = Socket::Clock::now() + kStayAfterLoss;
  }
}

void Receiver::sender_left() { once_leave_ = Socket::Clock::now() + kStayAfterClose; }

}  // namespace lft
