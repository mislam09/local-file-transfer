#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/bytes.h"
#include "base/cancel.h"
#include "base/fd.h"

namespace lft {

inline constexpr std::uint16_t kDefaultPort = 18300;

struct Endpoint {
  std::string host;
  std::uint16_t port = kDefaultPort;

  std::string to_string() const;
};

// "host", "host:port", "[v6]:port" or a bare IPv6 address.
std::optional<Endpoint> parse_endpoint(std::string_view text);

// A connected, non-blocking stream socket. Every wait is bounded by an idle timeout and by the
// optional deadline, and ends early when the Cancel object fires.
class Socket {
 public:
  using Clock = std::chrono::steady_clock;

  Socket(UniqueFd fd, std::string peer_address, const Cancel& cancel);

  static Socket connect(const Endpoint& endpoint, std::chrono::milliseconds timeout,
                        const Cancel& cancel);

  void read_exact(MutableBytes out);
  void write_all(Bytes data);

  // Returns when the peer has closed the connection in an orderly way. Throws when it breaks, stays
  // open for longer than the idle timeout, or brings more data.
  void wait_for_close();

  // True when a read would not block, including at end of stream.
  bool readable_now();

  // True when the peer has closed the connection or it broke. Data that arrived before that is kept
  // for later reads. Does not wait.
  bool peer_has_left();

  void set_idle_timeout(std::chrono::milliseconds timeout) { idle_timeout_ = timeout; }
  void set_deadline(std::optional<Clock::time_point> deadline) { deadline_ = deadline; }

  // Wakes any thread blocked on this socket. Safe to call from another thread while the object is
  // alive.
  void shutdown() noexcept;
  // A second descriptor for the same connection. Shutting it down has the same effect, and it stays
  // valid when this object moves.
  UniqueFd duplicate() const;

  const std::string& peer_address() const { return peer_address_; }

 private:
  std::size_t read_some(MutableBytes out);
  void wait(short events);
  int unread_bytes() const;

  UniqueFd fd_;
  std::string peer_address_;
  const Cancel* cancel_;
  std::chrono::milliseconds idle_timeout_{30'000};
  std::optional<Clock::time_point> deadline_;
  std::vector<std::uint8_t> buffer_;
  std::size_t buffer_begin_ = 0;
  std::size_t buffer_end_ = 0;
};

class Listener {
 public:
  // An empty bind address listens on every interface, IPv4 and IPv6.
  Listener(const std::string& bind_address, std::uint16_t port);

  std::uint16_t port() const { return port_; }

  // Returns nothing when the timeout passes, a stop is requested or the client is already gone.
  std::optional<Socket> accept(std::chrono::milliseconds timeout, const Cancel& cancel);

 private:
  UniqueFd fd_;
  std::uint16_t port_ = 0;
};

// Non-loopback IPv4 addresses of interfaces that are up, for display only.
std::vector<std::string> local_addresses();

}  // namespace lft
