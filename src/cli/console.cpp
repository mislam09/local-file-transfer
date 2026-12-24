#include "cli/console.h"

#include <poll.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>

#include "base/text.h"

namespace lft {
namespace {

constexpr auto kPlainInterval = std::chrono::seconds(5);
// How often an open question looks whether the other device is still there.
constexpr auto kPeerCheckInterval = std::chrono::milliseconds(100);

std::size_t terminal_width() {
  winsize size{};
  if (::ioctl(STDERR_FILENO, TIOCGWINSZ, &size) != 0 || size.ws_col == 0) return 80;
  return size.ws_col;
}

std::string count_of(std::uint64_t count, const std::string& singular) {
  return std::to_string(count) + " " + singular + (count == 1 ? "" : "s");
}

std::string rate_text(double bytes_per_second) {
  return format_size(static_cast<std::uint64_t>(bytes_per_second)) + "/s";
}

std::string progress_text(std::uint64_t done, std::uint64_t total, double rate) {
  const unsigned percent =
      total == 0
          ? 100
          : static_cast<unsigned>(static_cast<double>(done) / static_cast<double>(total) * 100);
  char prefix[8];
  std::snprintf(prefix, sizeof prefix, "%3u%%", std::min(percent, 100u));
  std::string line = std::string(prefix) + "  " + format_size(done) + " of " + format_size(total) +
                     "  " + rate_text(rate);
  if (rate > 0 && done < total) {
    const double seconds = static_cast<double>(total - done) / rate;
    if (seconds < 100 * 3600) {
      line += "  " + format_duration(std::chrono::seconds(static_cast<long long>(seconds + 1))) +
              " left";
    }
  }
  return line;
}

// Data volume, time and average rate of a finished transfer.
std::string volume_text(std::uint64_t total, std::uint64_t transferred, double seconds) {
  std::string text = format_size(total);
  if (transferred < total) text += " (" + format_size(transferred) + " over the network)";
  text += " in ";
  text += seconds < 10 ? std::to_string(static_cast<int>(seconds)) + "." +
                             std::to_string(static_cast<int>(seconds * 10) % 10) + " s"
                       : format_duration(std::chrono::seconds(static_cast<long long>(seconds)));
  if (seconds > 0) text += ", " + rate_text(static_cast<double>(transferred) / seconds);
  return text;
}

double seconds_since(std::chrono::steady_clock::time_point start) {
  return std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
}

}  // namespace

Console::Console(OutputMode mode, bool verbose) : mode_(mode), verbose_(verbose) {}

Console::~Console() {
  const std::lock_guard lock(mutex_);
  clear_status();
}

void Console::message(const std::string& line) {
  if (mode_ == OutputMode::json) return;
  const std::lock_guard lock(mutex_);
  clear_status();
  std::fprintf(stdout, "%s\n", line.c_str());
  std::fflush(stdout);
  draw_status();
}

void Console::problem(const std::string& line) {
  const std::lock_guard lock(mutex_);
  clear_status();
  std::fprintf(stderr, "%s\n", line.c_str());
  draw_status();
}

void Console::status(const std::string& line) {
  if (mode_ != OutputMode::terminal) return;
  const std::lock_guard lock(mutex_);
  clear_status();
  // The line is ASCII, so bytes are columns. A line that wraps could not be erased again.
  status_ = line.substr(0, terminal_width() - 1);
  draw_status();
}

void Console::hold_status(bool hold) {
  const std::lock_guard lock(mutex_);
  clear_status();
  held_ = hold;
  draw_status();
}

void Console::clear_status() {
  if (!drawn_) return;
  std::fputs("\r\x1b[K", stderr);
  drawn_ = false;
}

void Console::draw_status() {
  if (held_ || status_.empty()) return;
  std::fputs(status_.c_str(), stderr);
  std::fflush(stderr);
  drawn_ = true;
}

void Console::event(std::string_view type, std::initializer_list<Field> fields) {
  if (mode_ != OutputMode::json) return;
  std::string line = "{\"event\":" + json_string(type);
  for (const Field& field : fields) {
    line += "," + json_string(field.name) + ":";
    if (const auto* text = std::get_if<std::string>(&field.value)) {
      line += json_string(*text);
    } else if (const auto* number = std::get_if<double>(&field.value)) {
      char buffer[32];
      std::snprintf(buffer, sizeof buffer, "%.3f", *number);
      line += buffer;
    } else {
      line += std::to_string(std::get<std::uint64_t>(field.value));
    }
  }
  line += "}\n";
  const std::lock_guard lock(mutex_);
  std::fputs(line.c_str(), stdout);
  std::fflush(stdout);
}

double RateMeter::update(std::uint64_t total_bytes) {
  constexpr auto kWindow = std::chrono::seconds(4);
  const auto now = Clock::now();
  // A new transfer starts counting from zero again.
  if (!samples_.empty() && total_bytes < samples_.back().second) samples_.clear();
  samples_.emplace_back(now, total_bytes);
  while (samples_.size() > 2 && now - samples_.front().first > kWindow) samples_.pop_front();
  const double seconds = std::chrono::duration<double>(now - samples_.front().first).count();
  if (seconds < 0.1) return 0;
  return static_cast<double>(total_bytes - samples_.front().second) / seconds;
}

ConsoleApprover::ConsoleApprover(Console& console, bool allowed, const Cancel& cancel)
    : console_(console),
      can_ask_(allowed && console.mode() == OutputMode::terminal && ::isatty(STDIN_FILENO) == 1),
      cancel_(cancel) {}

bool ConsoleApprover::approve(const PairingRequest& request) {
  console_.hold_status(true);
  console_.message("\nFirst contact with '" + request.peer_name + "' at " + request.address);
  if (!request.warning.empty()) console_.message("  Warning  " + request.warning);
  console_.message("  ID       " + format_device_id(request.peer_key) + "\n  Code     " +
                   request.code + "\nTrust this device only if it shows the same code right now.");
  // Keys pressed before the question is visible are not an answer to it.
  ::tcflush(STDIN_FILENO, TCIFLUSH);
  std::fputs("Do the codes match? [y/N] ", stdout);
  std::fflush(stdout);

  std::string answer;
  bool left_alone = false;
  const auto deadline = std::chrono::steady_clock::now() + kApprovalTimeout;
  while (!answer.ends_with('\n') && answer.size() < 64) {
    left_alone = request.peer_has_left();
    if (left_alone) break;
    const auto left =
        std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
    std::array<pollfd, 2> fds = {pollfd{STDIN_FILENO, POLLIN, 0}, pollfd{cancel_.fd(), POLLIN, 0}};
    if (left.count() <= 0 || cancel_.requested()) break;
    const auto pause = std::min(left, kPeerCheckInterval);
    if (::poll(fds.data(), fds.size(), static_cast<int>(pause.count())) <= 0) continue;
    char c = 0;
    if (fds[0].revents != 0 && ::read(STDIN_FILENO, &c, 1) != 1) break;
    if (c != 0) answer += c;
  }
  if (!answer.ends_with('\n')) console_.message("");
  if (left_alone) {
    console_.message("'" + request.peer_name + "' has closed the connection. No answer is needed.");
  }
  console_.hold_status(false);
  return answer == "y\n" || answer == "Y\n" || answer == "yes\n";
}

void ConsoleApprover::waiting_for_peer(const PairingRequest& request) {
  console_.message("Waiting for '" + request.peer_name + "' to confirm the code on its side.");
}

void ConsoleApprover::show_code(const PairingRequest& request) {
  console_.message("'" + request.peer_name +
                   "' is asking its user to approve this device. Code: " + request.code);
}

void SendReporter::connected(const Peer& peer, const std::string& address) {
  console_.message("Sending to '" + peer.name + "' at " + address);
  console_.event("connected",
                 {{"peer", peer.name}, {"id", format_device_id(peer.key)}, {"address", address}});
}

void SendReporter::reconnecting(const std::string& reason) {
  if (console_.mode() != OutputMode::json) console_.problem("Reconnecting: " + reason);
  console_.event("reconnecting", {{"reason", reason}});
}

void SendReporter::file_finished(const FileOutcome& outcome, std::uint64_t size) {
  const std::string status = to_string(outcome.status);
  const bool is_problem =
      outcome.status == FileStatus::conflict || outcome.status == FileStatus::failed;
  if (is_problem && console_.mode() != OutputMode::json) {
    console_.problem(status + "  " + printable(outcome.path) + ": " + printable(outcome.reason));
  } else if (console_.verbose()) {
    console_.message(status + "  " + printable(outcome.path));
  }
  console_.event(
      "file",
      {{"path", outcome.path}, {"status", status}, {"size", size}, {"reason", outcome.reason}});
}

void SendReporter::progress(const SendProgress& p) {
  const double rate = rate_.update(p.bytes_transferred);
  const std::string line = progress_text(p.bytes_done, p.bytes_total, rate) + "  " +
                           std::to_string(p.files_done) + " of " + count_of(p.files_total, "file");
  console_.status(line);
  const auto now = std::chrono::steady_clock::now();
  if (console_.mode() == OutputMode::json) {
    console_.event("progress", {{"files_done", p.files_done},
                                {"files_total", p.files_total},
                                {"bytes_done", p.bytes_done},
                                {"bytes_total", p.bytes_total},
                                {"bytes_transferred", p.bytes_transferred},
                                {"bytes_per_second", rate}});
  } else if (console_.mode() == OutputMode::plain && now - last_line_ >= kPlainInterval) {
    last_line_ = now;
    console_.message(line);
  }
}

void SendReporter::finished(const SourceTree& tree, const SendSummary& summary) {
  console_.status("");
  const auto conflicts = static_cast<std::uint64_t>(
      std::ranges::count(summary.problems, FileStatus::conflict, &FileOutcome::status));
  const std::uint64_t failed = summary.problems.size() - conflicts;
  std::string line = "Sent " + count_of(summary.files_received, "file");
  if (summary.files_unchanged > 0) {
    line += ", " + std::to_string(summary.files_unchanged) + " already there";
  }
  if (conflicts > 0) line += ", " + count_of(conflicts, "conflict");
  if (failed > 0) line += ", " + std::to_string(failed) + " failed";
  line +=
      ". " + volume_text(summary.bytes_total, summary.bytes_transferred, summary.elapsed.count());
  console_.message(line);
  for (const SkippedEntry& entry : tree.skipped) {
    if (console_.verbose()) {
      console_.message("skipped  " + printable(entry.path) + ": " + entry.reason);
    }
    console_.event("skipped", {{"path", entry.path}, {"reason", entry.reason}});
  }
  if (!tree.skipped.empty()) {
    console_.message("Skipped " + count_of(tree.skipped.size(), "link") +
                     " or special files, which are never sent" +
                     (console_.verbose() ? "." : " (--verbose lists them)."));
  }
  console_.event("finished", {{"files_received", summary.files_received},
                              {"files_unchanged", summary.files_unchanged},
                              {"conflicts", conflicts},
                              {"failed", failed},
                              {"skipped", std::uint64_t{tree.skipped.size()}},
                              {"bytes_total", summary.bytes_total},
                              {"bytes_transferred", summary.bytes_transferred},
                              {"seconds", summary.elapsed.count()}});
}

void ReceiveReporter::listening(std::uint16_t port, const PartialSummary& resumable) {
  const std::vector<std::string> addresses = local_addresses();
  console_.message("Receiving into " + printable(directory_) + " as '" + identity_.name() +
                   "' on port " + std::to_string(port));
  if (resumable.files > 0) {
    console_.message(count_of(resumable.files, "unfinished file") + " (" +
                     format_size(resumable.bytes) + ") can be resumed by sending again.");
  }
  for (const std::string& address : addresses) {
    const std::string target = port == kDefaultPort ? address : Endpoint{address, port}.to_string();
    console_.message("  lft send FILE --to " + target);
  }
  if (console_.mode() == OutputMode::terminal) console_.message("Press Ctrl-C to stop.");
  console_.event("listening", {{"port", std::uint64_t{port}},
                               {"directory", directory_},
                               {"name", identity_.name()},
                               {"id", format_device_id(identity_.key())},
                               {"resumable_files", std::uint64_t{resumable.files}},
                               {"resumable_bytes", resumable.bytes}});
}

void ReceiveReporter::transfer_started(const IncomingTransfer& transfer) {
  console_.message("'" + transfer.peer_name + "' is sending " +
                   count_of(transfer.expected_files, "file") + ", " +
                   format_size(transfer.expected_bytes));
  console_.event("transfer_started", {{"peer", transfer.peer_name},
                                      {"files", transfer.expected_files},
                                      {"bytes", transfer.expected_bytes}});
}

void ReceiveReporter::transfer_finished(const IncomingTransfer& transfer) {
  console_.status("");  // drawn again soon if other transfers are still running
  const double seconds = seconds_since(transfer.started);
  std::string line = "Received ";
  if (transfer.files_missing() > 0) line += std::to_string(transfer.files_received) + " of ";
  line += count_of(transfer.files_missing() > 0 ? transfer.expected_files
                                                : transfer.files_received.load(),
                   "file") +
          " from '" + transfer.peer_name + "'";
  if (transfer.files_unchanged > 0) {
    line += ", " + std::to_string(transfer.files_unchanged) + " already here";
  }
  if (transfer.refused > 0) {
    line += ", " + std::to_string(transfer.refused) + " not received";
  }
  line += ". " + volume_text(transfer.bytes_done, transfer.bytes_transferred, seconds);
  console_.message(line);
  console_.event("transfer_finished", {{"peer", transfer.peer_name},
                                       {"files_received", transfer.files_received.load()},
                                       {"files_unchanged", transfer.files_unchanged.load()},
                                       {"files_missing", transfer.files_missing()},
                                       {"refused", transfer.refused.load()},
                                       {"bytes_transferred", transfer.bytes_transferred.load()},
                                       {"seconds", seconds}});
}

void ReceiveReporter::file_finished(const Offer& offer, const Result& result) {
  const std::string status = to_string(result.status);
  const bool is_problem =
      result.status == FileStatus::conflict || result.status == FileStatus::failed;
  if (is_problem && console_.mode() != OutputMode::json) {
    console_.problem(status + "  " + printable(offer.path) + ": " + result.reason);
  } else if (console_.verbose() && offer.kind == EntryKind::file) {
    console_.message(status + "  " + printable(offer.path));
  }
  if (is_problem || offer.kind == EntryKind::file) {
    console_.event("file", {{"path", offer.path},
                            {"status", status},
                            {"size", offer.size},
                            {"reason", result.reason}});
  }
}

void ReceiveReporter::connection_failed(const std::string& peer, const std::string& reason) {
  if (console_.mode() != OutputMode::json) {
    console_.problem("Connection from " + peer + " ended: " + reason);
  }
  console_.event("connection_failed", {{"peer", peer}, {"reason", reason}});
}

void ReceiveReporter::progress(const std::vector<std::shared_ptr<const IncomingTransfer>>& active) {
  if (active.empty()) {
    console_.status("");
    return;
  }
  std::uint64_t done = 0;
  std::uint64_t total = 0;
  std::uint64_t transferred = 0;
  for (const auto& transfer : active) {
    done += transfer->bytes_shown;
    total += transfer->expected_bytes;
    transferred += transfer->bytes_transferred;
  }
  const double rate = rate_.update(transferred);
  std::string line = progress_text(done, total, rate);
  if (active.size() > 1) line += "  " + count_of(active.size(), "sender");
  console_.status(line);
  const auto now = std::chrono::steady_clock::now();
  if (console_.mode() == OutputMode::json) {
    console_.event("progress", {{"transfers", std::uint64_t{active.size()}},
                                {"bytes_done", done},
                                {"bytes_total", total},
                                {"bytes_transferred", transferred},
                                {"bytes_per_second", rate}});
  } else if (console_.mode() == OutputMode::plain && now - last_line_ >= kPlainInterval) {
    last_line_ = now;
    console_.message(line);
  }
}

}  // namespace lft
