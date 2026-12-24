#pragma once

#include <chrono>
#include <cstdint>
#include <deque>
#include <initializer_list>
#include <mutex>
#include <string>
#include <string_view>
#include <variant>

#include "transfer/authorise.h"
#include "transfer/receiver.h"
#include "transfer/sender.h"

namespace lft {

enum class OutputMode {
  terminal,  // messages plus a status line that is redrawn in place
  plain,     // messages, and progress as occasional lines
  json,      // one JSON object per line on standard output
};

// Serialises output from all threads. Messages go to standard output, the status line and problems
// to standard error.
class Console {
 public:
  Console(OutputMode mode, bool verbose);
  ~Console();

  OutputMode mode() const { return mode_; }
  bool verbose() const { return verbose_; }

  void message(const std::string& line);
  void problem(const std::string& line);
  void status(const std::string& line);

  // Writes an event object. Does nothing outside JSON mode.
  struct Field {
    std::string_view name;
    std::variant<std::uint64_t, double, std::string> value;
  };
  void event(std::string_view type, std::initializer_list<Field> fields);

  // Hides the status line while a question is on screen.
  void hold_status(bool hold);

 private:
  void clear_status();
  void draw_status();

  const OutputMode mode_;
  const bool verbose_;
  std::mutex mutex_;
  std::string status_;
  bool drawn_ = false;
  bool held_ = false;
};

// Transfer rate over the last few seconds.
class RateMeter {
 public:
  double update(std::uint64_t total_bytes);

 private:
  using Clock = std::chrono::steady_clock;
  std::deque<std::pair<Clock::time_point, std::uint64_t>> samples_;
};

class ConsoleApprover : public Approver {
 public:
  ConsoleApprover(Console& console, bool allowed, const Cancel& cancel);
  bool can_ask() const override { return can_ask_; }
  bool approve(const PairingRequest& request) override;
  void waiting_for_peer(const PairingRequest& request) override;
  void show_code(const PairingRequest& request) override;

 private:
  Console& console_;
  const bool can_ask_;
  const Cancel& cancel_;
};

class SendReporter : public SendEvents {
 public:
  explicit SendReporter(Console& console) : console_(console) {}
  void connected(const Peer& peer, const std::string& address) override;
  void reconnecting(const std::string& reason) override;
  void file_finished(const FileOutcome& outcome, std::uint64_t size) override;
  void progress(const SendProgress& progress) override;
  void finished(const SourceTree& tree, const SendSummary& summary);

 private:
  Console& console_;
  RateMeter rate_;
  std::chrono::steady_clock::time_point last_line_ = std::chrono::steady_clock::now();
};

class ReceiveReporter : public ReceiveEvents {
 public:
  ReceiveReporter(Console& console, std::string directory, const Identity& identity)
      : console_(console), directory_(std::move(directory)), identity_(identity) {}
  void listening(std::uint16_t port, const PartialSummary& resumable) override;
  void transfer_started(const IncomingTransfer& transfer) override;
  void transfer_finished(const IncomingTransfer& transfer) override;
  void file_finished(const Offer& offer, const Result& result) override;
  void connection_failed(const std::string& peer, const std::string& reason) override;
  void progress(const std::vector<std::shared_ptr<const IncomingTransfer>>& active) override;

 private:
  Console& console_;
  const std::string directory_;
  const Identity& identity_;
  RateMeter rate_;
  std::chrono::steady_clock::time_point last_line_ = std::chrono::steady_clock::now();
};

}  // namespace lft
