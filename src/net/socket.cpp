#include "net/socket.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <thread>

#include "base/error.h"
#include "base/text.h"

namespace lft {
namespace {

constexpr std::size_t kReadBuffer = 64 * 1024;
// How often a blocked write looks for signs of life.
constexpr std::chrono::milliseconds kWritePause{1000};

#ifdef MSG_NOSIGNAL
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;  // SO_NOSIGPIPE is set on the socket instead
#endif

using AddrInfo = std::unique_ptr<addrinfo, decltype(&::freeaddrinfo)>;

AddrInfo resolve(const char* host, std::uint16_t port, int flags) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = flags | AI_NUMERICSERV;
  addrinfo* list = nullptr;
  const int status = ::getaddrinfo(host, std::to_string(port).c_str(), &hints, &list);
  if (status != 0) {
    throw Error(ErrorKind::network,
                "cannot resolve '" + printable(host ? host : "") + "': " + ::gai_strerror(status));
  }
  return {list, &::freeaddrinfo};
}

std::string describe_address(const sockaddr* address, socklen_t length) {
  std::array<char, NI_MAXHOST> host{};
  std::array<char, NI_MAXSERV> service{};
  if (::getnameinfo(address, length, host.data(), host.size(), service.data(), service.size(),
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
    return "unknown address";
  }
  std::string_view name = host.data();
  // Dual-stack listeners report IPv4 clients as ::ffff:a.b.c.d.
  if (name.starts_with("::ffff:")) name.remove_prefix(7);
  const auto port = parse_integer<std::uint16_t>(service.data());
  return Endpoint{std::string(name), port.value_or(0)}.to_string();
}

void configure_stream(int fd) {
  ::fcntl(fd, F_SETFD, FD_CLOEXEC);
  ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK);
  const int on = 1;
  // Fails harmlessly on the Unix socket pairs that tests use.
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
#ifdef SO_NOSIGPIPE
  ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
}

}  // namespace

std::string Endpoint::to_string() const {
  const bool is_ipv6 = host.find(':') != std::string::npos;
  return (is_ipv6 ? "[" + host + "]" : host) + ":" + std::to_string(port);
}

std::optional<Endpoint> parse_endpoint(std::string_view text) {
  Endpoint endpoint;
  std::string_view port_text;
  if (text.starts_with('[')) {
    const auto close = text.find(']');
    if (close == std::string_view::npos) return {};
    endpoint.host = text.substr(1, close - 1);
    text.remove_prefix(close + 1);
    if (!text.empty()) {
      if (text.front() != ':') return {};
      port_text = text.substr(1);
      if (port_text.empty()) return {};
    }
  } else if (std::ranges::count(text, ':') == 1) {
    const auto colon = text.find(':');
    endpoint.host = text.substr(0, colon);
    port_text = text.substr(colon + 1);
    if (port_text.empty()) return {};
  } else {
    endpoint.host = text;
  }
  if (!port_text.empty()) {
    const auto port = parse_integer<std::uint16_t>(port_text);
    if (!port || *port == 0) return {};
    endpoint.port = *port;
  }
  const auto is_blank_or_control = [](char c) { return static_cast<unsigned char>(c) <= ' '; };
  if (endpoint.host.empty() || std::ranges::any_of(endpoint.host, is_blank_or_control)) return {};
  return endpoint;
}

Socket::Socket(UniqueFd fd, std::string peer_address, const Cancel& cancel)
    : fd_(std::move(fd)),
      peer_address_(std::move(peer_address)),
      cancel_(&cancel),
      buffer_(kReadBuffer) {
  configure_stream(fd_.get());
}

Socket Socket::connect(const Endpoint& endpoint, std::chrono::milliseconds timeout,
                       const Cancel& cancel) {
  const AddrInfo addresses = resolve(endpoint.host.c_str(), endpoint.port, 0);
  int last_error = 0;
  for (const addrinfo* a = addresses.get(); a != nullptr; a = a->ai_next) {
    UniqueFd fd(::socket(a->ai_family, a->ai_socktype, a->ai_protocol));
    if (!fd) {
      last_error = errno;
      continue;
    }
    Socket socket(std::move(fd), describe_address(a->ai_addr, a->ai_addrlen), cancel);
    if (::connect(socket.fd_.get(), a->ai_addr, a->ai_addrlen) == 0) return socket;
    // An interrupted connect() continues in the background, exactly like a non-blocking one.
    if (errno != EINPROGRESS && errno != EINTR) {
      last_error = errno;
      continue;
    }
    socket.set_deadline(Clock::now() + timeout);
    try {
      socket.wait(POLLOUT);
    } catch (const Error& error) {
      if (error.kind() == ErrorKind::cancelled) throw;
      last_error = ETIMEDOUT;
      continue;
    }
    socklen_t length = sizeof last_error;
    ::getsockopt(socket.fd_.get(), SOL_SOCKET, SO_ERROR, &last_error, &length);
    if (last_error == 0) {
      socket.set_deadline({});
      return socket;
    }
  }
  throw_errno(ErrorKind::network, "cannot connect to " + printable(endpoint.to_string()),
              last_error);
}

void Socket::wait(short events) {
  auto idle_deadline = Clock::now() + idle_timeout_;
  int unread = unread_bytes();
  for (;;) {
    cancel_->check();
    // A peer that is too busy to read can still send keep-alives. They pile up unread while this
    // side waits to write, and more of them shows that the peer is alive.
    if (const int now_unread = unread_bytes(); now_unread > unread) {
      unread = now_unread;
      idle_deadline = Clock::now() + idle_timeout_;
    }
    const auto deadline = deadline_ ? std::min(*deadline_, idle_deadline) : idle_deadline;
    const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
    if (left.count() <= 0) {
      throw Error(ErrorKind::network, "the connection to " + peer_address_ + " timed out");
    }
    std::array<pollfd, 2> fds = {pollfd{fd_.get(), events, 0}, pollfd{cancel_->fd(), POLLIN, 0}};
    const auto pause = events == POLLOUT ? std::min(left, kWritePause) : left;
    const int ready = ::poll(fds.data(), fds.size(), static_cast<int>(pause.count()));
    if (ready < 0 && errno != EINTR) throw_errno(ErrorKind::network, "poll failed");
    // POLLHUP and POLLERR also end the wait: the following read or write reports the cause.
    if (ready > 0 && fds[0].revents != 0) return;
  }
}

int Socket::unread_bytes() const {
  int count = 0;
  return ::ioctl(fd_.get(), FIONREAD, &count) == 0 ? count : 0;
}

std::size_t Socket::read_some(MutableBytes out) {
  for (;;) {
    const ssize_t count = ::recv(fd_.get(), out.data(), out.size(), 0);
    if (count > 0) return static_cast<std::size_t>(count);
    if (count == 0) throw Error(ErrorKind::network, peer_address_ + " closed the connection");
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      wait(POLLIN);
    } else if (errno != EINTR) {
      throw_errno(ErrorKind::network, "lost the connection to " + peer_address_);
    }
  }
}

void Socket::read_exact(MutableBytes out) {
  while (!out.empty()) {
    if (buffer_begin_ == buffer_end_ && out.size() >= buffer_.size()) {
      out = out.subspan(read_some(out));
      continue;
    }
    if (buffer_begin_ == buffer_end_) {
      buffer_end_ = read_some(buffer_);
      buffer_begin_ = 0;
    }
    const std::size_t count = std::min(out.size(), buffer_end_ - buffer_begin_);
    std::memcpy(out.data(), buffer_.data() + buffer_begin_, count);
    buffer_begin_ += count;
    out = out.subspan(count);
  }
}

void Socket::write_all(Bytes data) {
  while (!data.empty()) {
    const ssize_t count = ::send(fd_.get(), data.data(), data.size(), kSendFlags);
    if (count >= 0) {
      data = data.subspan(static_cast<std::size_t>(count));
    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
      wait(POLLOUT);
    } else if (errno != EINTR) {
      throw_errno(ErrorKind::network, "lost the connection to " + peer_address_);
    }
  }
}

void Socket::wait_for_close() {
  std::uint8_t byte = 0;
  while (buffer_begin_ == buffer_end_) {
    const ssize_t count = ::recv(fd_.get(), &byte, 1, 0);
    if (count == 0) return;
    if (count > 0) break;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      wait(POLLIN);
    } else if (errno != EINTR) {
      throw_errno(ErrorKind::network, "lost the connection to " + peer_address_);
    }
  }
  throw Error(ErrorKind::protocol, "the peer sent data after the end");
}

bool Socket::readable_now() {
  if (buffer_begin_ != buffer_end_) return true;
  pollfd fd{fd_.get(), POLLIN, 0};
  return ::poll(&fd, 1, 0) > 0;
}

bool Socket::peer_has_left() {
  if (buffer_begin_ == buffer_end_) buffer_begin_ = buffer_end_ = 0;
  while (buffer_end_ < buffer_.size()) {
    const ssize_t count =
        ::recv(fd_.get(), buffer_.data() + buffer_end_, buffer_.size() - buffer_end_, 0);
    if (count > 0) {
      buffer_end_ += static_cast<std::size_t>(count);
    } else if (count == 0) {
      return true;
    } else if (errno != EINTR) {
      return errno != EAGAIN && errno != EWOULDBLOCK;
    }
  }
  return false;
}

void Socket::shutdown() noexcept { ::shutdown(fd_.get(), SHUT_RDWR); }

UniqueFd Socket::duplicate() const { return UniqueFd(::fcntl(fd_.get(), F_DUPFD_CLOEXEC, 0)); }

Listener::Listener(const std::string& bind_address, std::uint16_t port) {
  const bool any = bind_address.empty();
  const AddrInfo addresses = resolve(any ? "::" : bind_address.c_str(), port, AI_PASSIVE);
  auto open = [&](const sockaddr* address, socklen_t length) {
    UniqueFd fd(::socket(address->sa_family, SOCK_STREAM, 0));
    if (!fd) return false;
    ::fcntl(fd.get(), F_SETFD, FD_CLOEXEC);
    ::fcntl(fd.get(), F_SETFL, O_NONBLOCK);
    const int on = 1;
    const int off = 0;
    ::setsockopt(fd.get(), SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    if (any && address->sa_family == AF_INET6) {
      ::setsockopt(fd.get(), IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off);
    }
    if (::bind(fd.get(), address, length) != 0 || ::listen(fd.get(), 64) != 0) return false;
    fd_ = std::move(fd);
    return true;
  };

  bool opened = open(addresses->ai_addr, addresses->ai_addrlen);
  if (!opened && any && errno != EADDRINUSE && errno != EACCES) {
    // The host has IPv6 disabled.
    sockaddr_in ipv4{};
    ipv4.sin_family = AF_INET;
    ipv4.sin_port = htons(port);
    ipv4.sin_addr.s_addr = htonl(INADDR_ANY);
    opened = open(reinterpret_cast<const sockaddr*>(&ipv4), sizeof ipv4);
  }
  if (!opened) {
    throw_errno(ErrorKind::network, "cannot listen on port " + std::to_string(port));
  }

  sockaddr_storage bound{};
  socklen_t length = sizeof bound;
  if (::getsockname(fd_.get(), reinterpret_cast<sockaddr*>(&bound), &length) != 0) {
    throw_errno(ErrorKind::network, "getsockname failed");
  }
  port_ = ntohs(bound.ss_family == AF_INET6 ? reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port
                                            : reinterpret_cast<sockaddr_in*>(&bound)->sin_port);
}

std::optional<Socket> Listener::accept(std::chrono::milliseconds timeout, const Cancel& cancel) {
  std::array<pollfd, 2> fds = {pollfd{fd_.get(), POLLIN, 0}, pollfd{cancel.fd(), POLLIN, 0}};
  if (::poll(fds.data(), fds.size(), static_cast<int>(timeout.count())) <= 0) return {};
  if (fds[0].revents == 0 || cancel.requested()) return {};

  sockaddr_storage address{};
  socklen_t length = sizeof address;
  UniqueFd fd(::accept(fd_.get(), reinterpret_cast<sockaddr*>(&address), &length));
  if (fd) {
    return Socket(std::move(fd), describe_address(reinterpret_cast<sockaddr*>(&address), length),
                  cancel);
  }
  switch (errno) {
    case EMFILE:
    case ENFILE:
    case ENOBUFS:
    case ENOMEM:
      // The pending connection stays in the queue, so back off instead of spinning on it.
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
      return {};
    case EBADF:
    case EINVAL:
    case ENOTSOCK:
      throw_errno(ErrorKind::network, "accept failed");
    default:
      return {};  // the client went away before it was accepted
  }
}

std::vector<std::string> local_addresses() {
  ifaddrs* list = nullptr;
  if (::getifaddrs(&list) != 0) return {};
  const std::unique_ptr<ifaddrs, decltype(&::freeifaddrs)> owner(list, &::freeifaddrs);
  std::vector<std::string> result;
  for (const ifaddrs* i = list; i != nullptr; i = i->ifa_next) {
    if (i->ifa_addr == nullptr || i->ifa_addr->sa_family != AF_INET) continue;
    if ((i->ifa_flags & IFF_UP) == 0 || (i->ifa_flags & IFF_LOOPBACK) != 0) continue;
    std::array<char, INET_ADDRSTRLEN> text{};
    const auto* address = reinterpret_cast<const sockaddr_in*>(i->ifa_addr);
    if (::inet_ntop(AF_INET, &address->sin_addr, text.data(), text.size()) != nullptr) {
      result.emplace_back(text.data());
    }
  }
  return result;
}

}  // namespace lft
