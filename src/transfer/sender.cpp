#include "transfer/sender.h"

#include <fcntl.h>
#include <sys/stat.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <exception>
#include <map>
#include <mutex>
#include <thread>
#include <utility>

#include "base/error.h"
#include "base/text.h"
#include "crypto/hash_thread.h"
#include "fs/hash_file.h"
#include "fs/partial_file.h"
#include "transfer/heartbeat.h"
#include "transfer/rate_limiter.h"

namespace lft {
namespace {

constexpr auto kConnectTimeout = std::chrono::seconds(10);
constexpr auto kFirstBackoff = std::chrono::milliseconds(250);
constexpr auto kMaxBackoff = std::chrono::milliseconds(4000);
// Small files are offered ahead of time so that each one does not cost a round trip. Large ones are
// taken one by one, which leaves the rest to the other streams.
constexpr std::uint64_t kMaxBytesOffered = 4 * 1024 * 1024;
constexpr int kMaxAttemptsOnChange = 3;

// The files that still need sending, shared by all streams.
class FileQueue {
 public:
  explicit FileQueue(const std::vector<SourceEntry>& files)
      : files_(files), unresolved_(files.size()) {}

  // The next file, if there is one and it is no larger than the limit.
  std::optional<std::size_t> take(std::uint64_t max_size) {
    const std::lock_guard lock(mutex_);
    if (!returned_.empty()) {
      const std::size_t index = returned_.back();
      if (files_[index].size > max_size) return {};
      returned_.pop_back();
      return index;
    }
    if (next_ == files_.size() || files_[next_].size > max_size) return {};
    return next_++;
  }

  void give_back(std::size_t index) {
    const std::lock_guard lock(mutex_);
    returned_.push_back(index);
    changed_.notify_all();
  }

  // The files may be offered from now on, because the directories are there.
  void open() {
    const std::lock_guard lock(mutex_);
    open_ = true;
    changed_.notify_all();
  }

  void wait_until_open() {
    std::unique_lock lock(mutex_);
    changed_.wait(lock, [&] { return open_; });
  }

  void resolve() {
    const std::lock_guard lock(mutex_);
    --unresolved_;
    changed_.notify_all();
  }

  // Waits until every file has a result, a file comes back, or the time is up. Returns true in the
  // first case.
  bool wait(std::chrono::milliseconds timeout) {
    std::unique_lock lock(mutex_);
    changed_.wait_for(lock, timeout, [&] { return unresolved_ == 0 || !returned_.empty(); });
    return unresolved_ == 0;
  }

 private:
  const std::vector<SourceEntry>& files_;
  std::mutex mutex_;
  std::condition_variable changed_;
  std::size_t next_ = 0;
  std::vector<std::size_t> returned_;
  std::size_t unresolved_;
  bool open_ = false;
};

// Marks one stream as disconnected. An outage usually hits all streams, and only the first one to
// notice should report it.
class Outage {
 public:
  explicit Outage(std::atomic<int>& streams) : streams_(streams), first_(streams++ == 0) {}
  ~Outage() { --streams_; }
  Outage(const Outage&) = delete;
  Outage& operator=(const Outage&) = delete;
  bool first() const { return first_; }

 private:
  std::atomic<int>& streams_;
  bool first_;
};

// State shared by the streams of one transfer.
struct Job {
  Job(const SourceTree& source, const SendOptions& send_options, const Identity& own_identity,
      PeerStore& peer_store, Approver& person, SendEvents& listener)
      : tree(source),
        options(send_options),
        identity(own_identity),
        peers(peer_store),
        approver(person),
        events(listener),
        queue(source.files),
        limiter(send_options.bytes_per_second),
        expected_peer(send_options.expected_peer),
        bytes_total(source.total_bytes) {
    randombytes_buf(id.data(), id.size());
  }

  void report(const std::string& path, FileStatus status, const std::string& reason,
              std::uint64_t size) {
    const FileOutcome outcome{path, status, reason};
    if (status == FileStatus::conflict || status == FileStatus::failed) {
      const std::lock_guard lock(problems_mutex);
      problems.push_back(outcome);
    }
    events.file_finished(outcome, size);
  }

  const SourceTree& tree;
  const SendOptions& options;
  const Identity& identity;
  PeerStore& peers;
  Approver& approver;
  SendEvents& events;

  TransferId id;
  FileQueue queue;
  RateLimiter limiter;
  Cancel stop;                             // ends all streams
  std::optional<DeviceKey> expected_peer;  // set before the second stream starts

  // Goes up when a file is finished or gets further than before, on any stream. While it stands
  // still, the streams may only spend SendOptions::retry_for without a connection.
  std::atomic<std::uint64_t> progress = 0;
  std::atomic<int> streams_disconnected = 0;

  std::uint64_t bytes_total;
  std::atomic<std::uint64_t> files_received = 0;
  std::atomic<std::uint64_t> files_unchanged = 0;
  std::atomic<std::uint64_t> files_done = 0;
  std::atomic<std::uint64_t> bytes_done = 0;
  std::atomic<std::uint64_t> bytes_transferred = 0;
  std::mutex problems_mutex;
  std::vector<FileOutcome> problems;
};

// One connection to the receiver, re-established when it breaks. The primary stream also sends the
// directories and announces the end of the transfer.
class Stream {
 public:
  Stream(Job& job, bool primary)
      : job_(job), primary_(primary), buffer_(1 + job.limiter.block_size(kDataChunk)) {
    buffer_[0] = kDataType;
  }

  void connect() {
    Socket socket = Socket::connect(job_.options.target, kConnectTimeout, job_.stop);
    Session session = client_handshake(std::move(socket), job_.identity);
    if (job_.expected_peer && session.peer_key != *job_.expected_peer) {
      throw Error(ErrorKind::untrusted,
                  "expected another device at " + job_.options.target.to_string() + ", found '" +
                      session.peer_name + "' with ID " + format_device_id(session.peer_key));
    }
    peer_ = authorise(session, Role::client, job_.identity, job_.peers, job_.approver,
                      job_.options.target.to_string());
    session.channel.socket().set_idle_timeout(job_.options.timeout);
    send_message(session.channel, Begin{job_.id, primary_, job_.options.compare_contents,
                                        job_.tree.files.size(), job_.tree.total_bytes});
    expect_message<Ready>(session.channel);
    session_.emplace(std::move(session));
  }

  const Peer& peer() const { return peer_; }
  std::string address() { return channel().socket().peer_address(); }

  // Sends files until none are left. A lost connection is replaced until the time spent without one
  // reaches the limit. Only that time counts, because a working connection can go for minutes
  // without visible progress while both sides hash the data they already have.
  void run() {
    using Clock = Socket::Clock;
    auto disconnected_since = Clock::now();
    Clock::duration disconnected{};
    std::uint64_t progress = job_.progress;
    std::optional<Outage> outage;
    auto backoff = kFirstBackoff;
    for (;;) {
      try {
        if (!session_) {
          if (!primary_ && job_.queue.wait({})) return;
          connect();
          disconnected += Clock::now() - disconnected_since;
          outage.reset();
        }
        run_session();
        return;
      } catch (const Error& error) {
        const auto now = Clock::now();
        const bool was_connected = session_.has_value();
        if (!was_connected) disconnected += now - disconnected_since;
        disconnected_since = now;
        if (const std::uint64_t latest = job_.progress; latest != progress) {
          progress = latest;
          disconnected = {};
          backoff = kFirstBackoff;
        }
        return_unfinished();
        session_.reset();
        if (error.kind() != ErrorKind::network || disconnected >= job_.options.retry_for) throw;
        if (was_connected && outage.emplace(job_.streams_disconnected).first()) {
          job_.events.reconnecting(error.what());
        }
        sleep_for(backoff, job_.stop);
        backoff = std::min(backoff * 2, kMaxBackoff);
      } catch (...) {
        return_unfinished();
        throw;
      }
    }
  }

 private:
  struct InFlight {
    UniqueFd fd;
    SourceStamp stamp;
    std::uint64_t counted = 0;  // this file's share of Job::bytes_done
    // What the receiver asked for. Each at most once, or it could keep this side busy for ever.
    bool compared = false;
    bool requested = false;
  };

  SecureChannel& channel() { return session_->channel; }

  void run_session() {
    if (primary_) {
      send_directories();
      job_.queue.open();
    }
    for (;;) {
      offer_files();
      if (!ready_.empty()) {
        const Decision decision = ready_.front();
        ready_.pop_front();
        send_file(decision);
      } else if (!in_flight_.empty()) {
        handle(receive_message(channel()));
      } else if (!primary_ || job_.queue.wait(Heartbeat::kInterval)) {
        break;
      } else {
        job_.stop.check();
        send_message(channel(), KeepAlive{});
      }
    }
    send_last_message(channel(), Finish{});
    expect_message<Finished>(channel());
    if (!channel().received_last()) {
      throw Error(ErrorKind::protocol, "the peer did not end the stream");
    }
  }

  void send_directories() {
    const auto& directories = job_.tree.directories;
    std::size_t& confirmed = directories_confirmed_;
    for (std::size_t sent = confirmed; confirmed < directories.size();) {
      if (sent < directories.size() && sent - confirmed < kMaxOutstandingOffers) {
        const SourceEntry& entry = directories[sent];
        send_message(channel(), Offer{sent, EntryKind::directory,
                                      static_cast<std::uint16_t>(entry.mode), 0, 0, entry.remote});
        ++sent;
        continue;
      }
      const auto result = expect_message<Result>(channel());
      if (result.index != confirmed) throw Error(ErrorKind::protocol, "unexpected result");
      if (result.status != FileStatus::received) {
        job_.report(directories[confirmed].remote, FileStatus::failed, result.reason, 0);
      }
      ++confirmed;
      ++job_.progress;
    }
  }

  void offer_files() {
    while (in_flight_.size() < kMaxOutstandingOffers) {
      const std::uint64_t room = kMaxBytesOffered - std::min(kMaxBytesOffered, offered_bytes_);
      const auto index = job_.queue.take(in_flight_.empty() ? UINT64_MAX : room);
      if (!index) return;
      offer(*index);
    }
  }

  void offer(std::size_t index) {
    const SourceEntry& entry = job_.tree.files[index];
    InFlight file;
    // O_NONBLOCK: do not hang if the file was replaced by a FIFO after the scan.
    file.fd = UniqueFd(::open(job_.tree.local_path(entry).c_str(),
                              O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat info{};
    if (!file.fd || ::fstat(file.fd.get(), &info) != 0) {
      resolve(index, FileStatus::failed, errno_text(errno));
      return;
    }
    if (!S_ISREG(info.st_mode)) {
      resolve(index, FileStatus::failed, "no longer a regular file");
      return;
    }
    file.stamp = {static_cast<std::uint64_t>(info.st_size), modified_ns(info)};
    const Offer offer{
        index,           EntryKind::file,        static_cast<std::uint16_t>(info.st_mode & 0777),
        file.stamp.size, file.stamp.modified_ns, entry.remote};
    offered_bytes_ += file.stamp.size;
    in_flight_.emplace(index, std::move(file));
    send_message(channel(), offer);
  }

  void handle(const Message& message) {
    if (const auto* decision = std::get_if<Decision>(&message)) {
      on_decision(*decision);
    } else if (const auto* result = std::get_if<Result>(&message)) {
      if (!in_flight_.contains(result->index)) {
        throw Error(ErrorKind::protocol, "the peer reported on an unknown file");
      }
      resolve(result->index, result->status, result->reason);
    } else if (!std::holds_alternative<KeepAlive>(message)) {
      throw Error(ErrorKind::protocol, "the peer sent a message out of order");
    }
  }

  void on_decision(const Decision& decision) {
    const auto found = in_flight_.find(decision.index);
    if (found == in_flight_.end() || decision.offset > found->second.stamp.size) {
      throw Error(ErrorKind::protocol, "the peer sent an invalid decision");
    }
    InFlight& file = found->second;
    bool& already = decision.action == Action::send ? file.requested : file.compared;
    if (file.requested || std::exchange(already, true)) {
      throw Error(ErrorKind::protocol, "the peer decided twice about one file");
    }
    if (decision.action == Action::send) {
      ready_.push_back(decision);
      return;
    }
    // If the file can no longer be read to the end, the digests differ and sending it fails later.
    Hasher hasher;
    hash_source(file, file.stamp.size, hasher);
    send_message(channel(), Compared{decision.index, hasher.digest()});
  }

  // Returns false when the file got shorter or cannot be read any more.
  bool hash_source(const InFlight& file, std::uint64_t end, Hasher& hasher) {
    try {
      return hash_file(file.fd.get(), 0, end, hasher, tick());
    } catch (const Error& error) {
      if (error.kind() != ErrorKind::io) throw;
      return false;
    }
  }

  std::function<void()> tick() {
    return [this, heartbeat = Heartbeat(channel())]() mutable {
      job_.stop.check();
      heartbeat.tick();
    };
  }

  void send_file(const Decision& decision) {
    const auto found = in_flight_.find(decision.index);
    if (found == in_flight_.end()) {
      throw Error(ErrorKind::protocol, "the peer reported on a file before it was sent");
    }
    InFlight& file = found->second;
    std::uint64_t position = decision.offset;
    hash_thread_.wait();
    hasher_ = Hasher();
    if (position > 0) {
      const bool complete = hash_source(file, position, hasher_);
      if (!complete || hasher_.digest() != decision.digest) {
        // The source has the same size and time but other contents. Start over.
        hasher_ = Hasher();
        position = 0;
      }
    }
    note_position(decision.index, position);
    count(file, position);
    send_message(channel(), Start{decision.index, position});

    while (position < file.stamp.size) {
      const auto want = static_cast<std::size_t>(
          std::min<std::uint64_t>(buffer_.size() - 1, file.stamp.size - position));
      const std::size_t length =
          read_source(file, MutableBytes(buffer_).subspan(1, want), position);
      if (length < want) {
        abort_changed(decision.index);
        return;
      }
      const Bytes block = Bytes(buffer_).first(1 + length);
      hash_thread_.update(hasher_, block.subspan(1));
      job_.limiter.wait(length, job_.stop);
      channel().send(block);
      position += length;
      note_position(decision.index, position);
      count(file, length);
      job_.bytes_transferred += length;
      // The receiver only writes now if something went wrong or an earlier file finished.
      while (channel().socket().readable_now()) {
        handle(receive_message(channel()));
        if (!in_flight_.contains(decision.index)) {
          send_message(channel(), Abort{"stopped by the receiver"});
          return;
        }
      }
    }
    struct stat info{};
    if (::fstat(file.fd.get(), &info) != 0 ||
        SourceStamp{static_cast<std::uint64_t>(info.st_size), modified_ns(info)} != file.stamp) {
      abort_changed(decision.index);
      return;
    }
    hash_thread_.wait();
    send_message(channel(), End{hasher_.digest()});
  }

  // Returns less than asked for when the file got shorter or cannot be read any more.
  static std::size_t read_source(const InFlight& file, MutableBytes out, std::uint64_t position) {
    try {
      return read_at(file.fd.get(), out, position);
    } catch (const Error&) {
      return 0;
    }
  }

  void abort_changed(std::uint64_t index) {
    send_message(channel(), Abort{"the source changed"});
    if (++attempts_[index] >= kMaxAttemptsOnChange) {
      resolve(index, FileStatus::failed, "the file kept changing or could not be read");
      return;
    }
    forget(index);
    job_.queue.give_back(index);
  }

  // Sending the same part again after each loss is not progress, or a link that always breaks at
  // the same point would be tried for ever.
  void note_position(std::uint64_t index, std::uint64_t position) {
    std::uint64_t& furthest = furthest_[index];
    if (position > furthest) {
      furthest = position;
      ++job_.progress;
    }
  }

  void count(InFlight& file, std::uint64_t bytes) {
    file.counted += bytes;
    job_.bytes_done += bytes;
  }

  // Drops a file from this stream and takes its bytes out of the progress figures.
  void forget(std::uint64_t index) {
    const auto found = in_flight_.find(index);
    offered_bytes_ -= found->second.stamp.size;
    job_.bytes_done -= found->second.counted;
    in_flight_.erase(found);
  }

  void resolve(std::uint64_t index, FileStatus status, const std::string& reason) {
    const SourceEntry& entry = job_.tree.files[index];
    if (in_flight_.contains(index)) forget(index);
    job_.bytes_done += entry.size;
    ++job_.files_done;
    if (status == FileStatus::received) ++job_.files_received;
    if (status == FileStatus::unchanged) ++job_.files_unchanged;
    furthest_.erase(index);
    ++job_.progress;
    job_.report(entry.remote, status, reason, entry.size);
    job_.queue.resolve();
  }

  void return_unfinished() {
    ready_.clear();
    while (!in_flight_.empty()) {
      const std::uint64_t index = in_flight_.begin()->first;
      forget(index);
      job_.queue.give_back(index);
    }
  }

  Job& job_;
  const bool primary_;
  Peer peer_;
  std::optional<Session> session_;
  std::size_t directories_confirmed_ = 0;
  std::map<std::uint64_t, InFlight> in_flight_;  // offered, without a result yet
  std::uint64_t offered_bytes_ = 0;
  std::deque<Decision> ready_;  // files the receiver is waiting for
  std::map<std::uint64_t, int> attempts_;
  std::map<std::uint64_t, std::uint64_t> furthest_;  // the most that was sent of a file
  std::vector<std::uint8_t> buffer_;  // one Data record: type byte, then file contents
  Hasher hasher_;                     // of the file being sent; may be in use by hash_thread_
  HashThread hash_thread_;
};

}  // namespace

SendSummary send_tree(const SourceTree& tree, const SendOptions& options, const Identity& identity,
                      PeerStore& peers, Approver& approver, SendEvents& events,
                      const Cancel& cancel) {
  Job job(tree, options, identity, peers, approver, events);
  for (const SkippedEntry& entry : tree.unreadable) {
    job.report(entry.path, FileStatus::failed, entry.reason, 0);
  }

  auto started = Socket::Clock::now();
  std::mutex mutex;
  std::condition_variable primary_ended;
  bool primary_done = false;
  std::atomic<bool> connected = false;
  std::exception_ptr failure;

  auto run_primary = [&] {
    std::exception_ptr error;
    try {
      Stream primary(job, true);
      primary.connect();
      started = Socket::Clock::now();  // waiting for approval does not count
      job.expected_peer = primary.peer().key;
      peers.set_address(primary.peer().key, options.target.to_string());
      events.connected(primary.peer(), primary.address());
      connected = true;
      const std::size_t count =
          std::min<std::size_t>(options.streams, std::max<std::size_t>(tree.files.size(), 1));
      std::deque<Stream> streams;
      std::vector<std::thread> others;
      try {
        for (std::size_t i = 1; i < count; ++i) {
          Stream& stream = streams.emplace_back(job, false);
          others.emplace_back([&job, &stream] {
            // A file that overtakes its directory would create it with default permissions.
            job.queue.wait_until_open();
            try {
              stream.run();
            } catch (const std::exception&) {
              // Its files are back in the queue, where the primary stream picks them up.
            }
          });
        }
        primary.run();
      } catch (...) {
        error = std::current_exception();
        job.stop.request();
        job.queue.open();  // nobody may keep waiting for that
      }
      for (std::thread& thread : others) thread.join();
    } catch (...) {
      error = std::current_exception();
    }
    const std::lock_guard lock(mutex);
    failure = error;
    primary_done = true;
    primary_ended.notify_all();
  };

  std::thread primary_thread(run_primary);
  {
    std::unique_lock lock(mutex);
    std::uint64_t bytes_shown = 0;
    while (!primary_ended.wait_for(lock, std::chrono::milliseconds(250),
                                   [&] { return primary_done; })) {
      if (cancel.requested()) job.stop.request();
      if (!connected) continue;
      // When a connection is lost, its files fall back to what the receiver has kept, which is not
      // known before the next offer. Showing zero until then would look as if all was lost.
      bytes_shown = std::max(bytes_shown, std::min(job.bytes_done.load(), job.bytes_total));
      events.progress(
          {job.files_done, tree.files.size(), bytes_shown, job.bytes_total, job.bytes_transferred});
    }
  }
  primary_thread.join();
  if (failure) std::rethrow_exception(failure);

  SendSummary summary;
  summary.files_received = job.files_received;
  summary.files_unchanged = job.files_unchanged;
  summary.bytes_total = job.bytes_total;
  summary.bytes_transferred = job.bytes_transferred;
  summary.elapsed = Socket::Clock::now() - started;
  summary.problems = std::move(job.problems);
  return summary;
}

}  // namespace lft
