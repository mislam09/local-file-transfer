#include "cli/commands.h"

#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <string>

#include "base/error.h"
#include "base/text.h"
#include "cli/arguments.h"
#include "cli/console.h"
#include "crypto/identity.h"
#include "crypto/peers.h"
#include "fs/partial_file.h"
#include "transfer/receiver.h"
#include "transfer/sender.h"

namespace lft {
namespace {

constexpr const char* kOverview =
    R"(lft sends files and directories directly to another computer on the local network.

Usage:
  lft receive [DIR]             wait for files and store them in DIR
  lft send PATH... --to DEVICE  send files and directories
  lft id [--name NAME]          show this device's ID, or change its name
  lft peers                     list trusted devices; also "add" and "remove"
  lft clean [DIR]               delete data kept for resuming interrupted transfers

Run "lft COMMAND --help" for the options of a command.

The first time two devices meet, both show the same code and both users confirm
it. After that the devices trust each other until "lft peers remove".

Exit status:
  0    everything was transferred or already there
  1    some files were not transferred
  2    wrong usage
  3    the connection failed
  4    the other device is not trusted, or refused
  5    a local error, such as an unwritable directory
  130  interrupted; stopping a receiver without --once is not an error and gives 0
)";

constexpr const char* kReceiveHelp = R"(Usage: lft receive [DIR] [options]

Waits for trusted devices and stores what they send in DIR (default: the current
directory). Files appear under their final name only when they are complete and
verified. Unfinished files stay in DIR/.lft-partial and resume when they are sent
again.

  --port PORT             port to listen on (default 18300)
  --bind ADDRESS          listen on one local address instead of all
  --replace               replace existing files that differ, and give equal ones the
                          permissions and time of the source; without it existing
                          files are never changed, and differences are reported
  --once                  stop after one transfer
  --known-only            refuse unknown devices without asking
  --allow-reserved-names  accept names that Windows reserves, such as aux.c
  --timeout SECONDS       give up on a silent connection (default 30)
  --verbose               list every file
  --json                  write events as JSON lines
)";

constexpr const char* kSendHelp = R"(Usage: lft send PATH... --to DEVICE [options]

Sends files and directories. DEVICE is HOST, HOST:PORT, [IPV6]:PORT or the name of
a trusted device that was reached before. With a name, only that device is accepted.
Running the same command again skips finished files and resumes unfinished ones.
Symbolic links inside directories and special files are skipped.

  --to DEVICE             where to send
  --streams N             files to send at the same time, 1 to 16 (default 4)
  --checksum              compare contents even if size and time are the same
  --limit RATE            bytes per second at most, for example 500k or 20M
  --retry SECONDS         after losing the connection, keep trying this long (default 30)
  --timeout SECONDS       give up on a silent connection (default 30)
  --verbose               list every file
  --json                  write events as JSON lines
)";

constexpr const char* kIdHelp = R"(Usage: lft id [--name NAME]

Shows the name and ID of this device. The ID is its public key. --name changes the
name that other devices see when they meet this one for the first time.
)";

constexpr const char* kPeersHelp = R"(Usage:
  lft peers                                          list trusted devices
  lft peers add NAME ID [--address HOST[:PORT]]      trust a device by its full ID
  lft peers remove NAME|ID                           stop trusting a device

"add" is for devices where nobody can answer the first-contact question. Run "lft id"
on each device and add its ID on the other one.
)";

constexpr const char* kCleanHelp = R"(Usage: lft clean [DIR]

Deletes the data that "lft receive" keeps in DIR for resuming interrupted transfers.
Finished files are not touched.
)";

std::filesystem::path config_directory() {
  auto variable = [](const char* name) {
    const char* value = std::getenv(name);
    return value == nullptr ? std::string() : std::string(value);
  };
  if (const auto direct = variable("LFT_CONFIG_DIR"); !direct.empty()) return direct;
  if (const auto xdg = variable("XDG_CONFIG_HOME"); !xdg.empty()) {
    return std::filesystem::path(xdg) / "lft";
  }
  if (const auto home = variable("HOME"); !home.empty()) {
    return std::filesystem::path(home) / ".config" / "lft";
  }
  throw Error(ErrorKind::usage, "HOME is not set; set LFT_CONFIG_DIR");
}

template <typename Integer>
std::optional<Integer> number_option(const Arguments& arguments, std::string_view name,
                                     Integer smallest, Integer largest) {
  const auto text = arguments.value(name);
  if (!text) return {};
  const auto number = parse_integer<Integer>(*text);
  if (!number || *number < smallest || *number > largest) {
    throw Error(ErrorKind::usage, std::string(name) + " needs a number from " +
                                      std::to_string(smallest) + " to " + std::to_string(largest));
  }
  return number;
}

OutputMode output_mode(const Arguments& arguments) {
  if (arguments.has("--json")) return OutputMode::json;
  return ::isatty(STDOUT_FILENO) == 1 && ::isatty(STDERR_FILENO) == 1 ? OutputMode::terminal
                                                                      : OutputMode::plain;
}

std::string at_most_one(const Arguments& arguments, const std::string& fallback) {
  if (arguments.positional().size() > 1) {
    throw Error(ErrorKind::usage, "too many arguments");
  }
  return arguments.positional().empty() ? fallback : arguments.positional().front();
}

int receive(std::span<char* const> words, const Cancel& cancel) {
  static constexpr auto kOptions = std::to_array<OptionSpec>({{"--port", true},
                                                              {"--bind", true},
                                                              {"--replace", false},
                                                              {"--once", false},
                                                              {"--known-only", false},
                                                              {"--allow-reserved-names", false},
                                                              {"--timeout", true},
                                                              {"--verbose", false},
                                                              {"--json", false}});
  const Arguments arguments(words, kOptions);
  ReceiveOptions options;
  options.directory = at_most_one(arguments, ".");
  options.bind_address = arguments.value("--bind").value_or("");
  options.port = number_option<std::uint16_t>(arguments, "--port", 1, 65535).value_or(kDefaultPort);
  options.replace_existing = arguments.has("--replace");
  options.once = arguments.has("--once");
  options.path_rules.allow_windows_reserved = arguments.has("--allow-reserved-names");
  options.timeout =
      std::chrono::seconds(number_option<unsigned>(arguments, "--timeout", 5, 3600).value_or(30));

  const auto config = config_directory();
  const Identity identity = Identity::load_or_create(config);
  PeerStore peers(config);
  Console console(output_mode(arguments), arguments.has("--verbose"));
  ConsoleApprover approver(console, !arguments.has("--known-only"), cancel);
  ReceiveReporter reporter(
      console, std::filesystem::absolute(options.directory).lexically_normal().string(), identity);
  Receiver receiver(options, identity, peers, approver, reporter, cancel);
  return receiver.run() ? kExitSuccess : kExitIncomplete;
}

int send(std::span<char* const> words, const Cancel& cancel) {
  static constexpr auto kOptions = std::to_array<OptionSpec>({{"--to", true},
                                                              {"--streams", true},
                                                              {"--checksum", false},
                                                              {"--limit", true},
                                                              {"--retry", true},
                                                              {"--timeout", true},
                                                              {"--verbose", false},
                                                              {"--json", false}});
  const Arguments arguments(words, kOptions);
  if (arguments.positional().empty()) throw Error(ErrorKind::usage, "nothing to send");
  const auto target = arguments.value("--to");
  if (!target) throw Error(ErrorKind::usage, "--to is missing");

  SendOptions options;
  options.streams = number_option<unsigned>(arguments, "--streams", 1, 16).value_or(4);
  options.compare_contents = arguments.has("--checksum");
  options.retry_for =
      std::chrono::seconds(number_option<unsigned>(arguments, "--retry", 0, 86400).value_or(30));
  options.timeout =
      std::chrono::seconds(number_option<unsigned>(arguments, "--timeout", 5, 3600).value_or(30));
  if (const auto limit = arguments.value("--limit")) {
    const auto rate = parse_size(*limit);
    if (!rate || *rate < 1000) {
      throw Error(ErrorKind::usage, "--limit needs a rate such as 500k or 20M");
    }
    options.bytes_per_second = *rate;
  }

  const auto config = config_directory();
  const Identity identity = Identity::load_or_create(config);
  PeerStore peers(config);
  std::string address = *target;
  if (const auto peer = peers.find(*target)) {
    if (peer->address.empty()) {
      throw Error(ErrorKind::usage,
                  "no address is known for '" + peer->name + "' yet. Send to its address once.");
    }
    options.expected_peer = peer->key;
    address = peer->address;
  }
  const auto endpoint = parse_endpoint(address);
  if (!endpoint) {
    throw Error(ErrorKind::usage, "'" + printable(address) + "' is not a valid address");
  }
  options.target = *endpoint;

  const std::vector<std::filesystem::path> items(arguments.positional().begin(),
                                                 arguments.positional().end());
  const SourceTree tree = scan_sources(items, cancel);
  Console console(output_mode(arguments), arguments.has("--verbose"));
  ConsoleApprover approver(console, true, cancel);
  SendReporter reporter(console);
  const SendSummary summary = send_tree(tree, options, identity, peers, approver, reporter, cancel);
  reporter.finished(tree, summary);
  return summary.problems.empty() ? kExitSuccess : kExitIncomplete;
}

int show_id(std::span<char* const> words, const Cancel&) {
  static constexpr auto kOptions = std::to_array<OptionSpec>({{"--name", true}});
  const Arguments arguments(words, kOptions);
  if (!arguments.positional().empty()) throw Error(ErrorKind::usage, "too many arguments");
  const auto config = config_directory();
  Identity::load_or_create(config);
  if (const auto name = arguments.value("--name")) set_device_name(config, *name);
  const Identity identity = Identity::load_or_create(config);
  std::printf("%s\n%s\n", identity.name().c_str(), format_device_id(identity.key()).c_str());
  return kExitSuccess;
}

int manage_peers(std::span<char* const> words, const Cancel&) {
  static constexpr auto kOptions = std::to_array<OptionSpec>({{"--address", true}});
  const Arguments arguments(words, kOptions);
  const auto& words_given = arguments.positional();
  const auto config = config_directory();
  Identity::load_or_create(config);  // makes sure that the directory exists
  PeerStore peers(config);

  if (words_given.empty() && !arguments.has("--address")) {
    const auto all = peers.list();
    if (all.empty()) std::fputs("No trusted devices.\n", stderr);
    for (const Peer& peer : all) {
      std::printf("%s  %s%s%s\n", format_device_id(peer.key).c_str(), peer.name.c_str(),
                  peer.address.empty() ? "" : "  ", peer.address.c_str());
    }
    return kExitSuccess;
  }
  if (words_given.size() == 3 && words_given[0] == "add") {
    const std::string& name = words_given[1];
    if (!is_valid_device_name(name)) {
      throw Error(ErrorKind::usage, "a device name needs 1 to 64 printable bytes");
    }
    const auto key = parse_device_id(words_given[2]);
    if (!key) throw Error(ErrorKind::usage, "that is not a complete device ID");
    std::string address;
    if (const auto given = arguments.value("--address")) {
      const auto endpoint = parse_endpoint(*given);
      if (!endpoint) throw Error(ErrorKind::usage, "--address needs HOST or HOST:PORT");
      address = endpoint->to_string();
    }
    std::printf("Trusted '%s'.\n", peers.add(*key, name, address).name.c_str());
    return kExitSuccess;
  }
  if (words_given.size() == 2 && words_given[0] == "remove" && !arguments.has("--address")) {
    const auto by_name = peers.find(std::string_view(words_given[1]));
    const auto key = by_name ? std::optional(by_name->key) : parse_device_id(words_given[1]);
    if (!key || !peers.remove(*key)) {
      throw Error(ErrorKind::usage,
                  "no trusted device is called '" + printable(words_given[1]) + "'");
    }
    std::printf("Removed '%s'.\n", printable(words_given[1]).c_str());
    return kExitSuccess;
  }
  throw Error(ErrorKind::usage, "expected: lft peers [add NAME ID | remove NAME]");
}

int clean(std::span<char* const> words, const Cancel&) {
  const Arguments arguments(words, {});
  const std::filesystem::path directory = at_most_one(arguments, ".");
  if (!std::filesystem::is_directory(directory)) {
    throw Error(ErrorKind::usage, "'" + printable(directory.string()) + "' is not a directory");
  }
  const Destination destination(directory);
  const PartialSummary removed = remove_partial_files(destination);
  std::printf("Deleted %zu unfinished file%s, %s.\n", removed.files, removed.files == 1 ? "" : "s",
              format_size(removed.bytes).c_str());
  return kExitSuccess;
}

struct Command {
  std::string_view name;
  const char* help;
  int (*run)(std::span<char* const>, const Cancel&);
};

constexpr auto kCommands = std::to_array<Command>({{"receive", kReceiveHelp, receive},
                                                   {"send", kSendHelp, send},
                                                   {"id", kIdHelp, show_id},
                                                   {"peers", kPeersHelp, manage_peers},
                                                   {"clean", kCleanHelp, clean}});

int exit_code(ErrorKind kind) {
  switch (kind) {
    case ErrorKind::usage:
      return kExitUsage;
    case ErrorKind::io:
      return kExitLocalError;
    case ErrorKind::network:
    case ErrorKind::protocol:
      return kExitConnection;
    case ErrorKind::untrusted:
      return kExitUntrusted;
    case ErrorKind::cancelled:
      return kExitCancelled;
  }
  return kExitLocalError;
}

}  // namespace

int run_command(std::span<char* const> words, const Cancel& cancel) {
  const std::string_view name = words.empty() ? "--help" : words.front();
  if (name == "--help" || name == "-h" || name == "help") {
    std::fputs(kOverview, stdout);
    return words.empty() ? kExitUsage : kExitSuccess;
  }
  if (name == "--version") {
    std::puts("lft " LFT_VERSION);
    return kExitSuccess;
  }
  const auto command = std::ranges::find(kCommands, name, &Command::name);
  if (command == kCommands.end()) {
    std::fprintf(stderr, "lft: unknown command '%s'. Run \"lft --help\".\n",
                 printable(name).c_str());
    return kExitUsage;
  }
  words = words.subspan(1);
  for (const std::string_view word : words) {
    if (word == "--") break;
    if (word == "--help" || word == "-h") {
      std::fputs(command->help, stdout);
      return kExitSuccess;
    }
  }
  try {
    return command->run(words, cancel);
  } catch (const Error& error) {
    std::fprintf(stderr, "lft: %s\n", error.what());
    if (error.kind() == ErrorKind::usage) {
      std::fprintf(stderr, "Run \"lft %s --help\" for usage.\n", std::string(name).c_str());
    }
    return exit_code(error.kind());
  }
}

}  // namespace lft
