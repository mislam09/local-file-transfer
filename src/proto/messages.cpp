#include "proto/messages.h"

#include <algorithm>
#include <concepts>
#include <limits>
#include <tuple>
#include <type_traits>

#include "base/error.h"

namespace lft {
namespace {

[[noreturn]] void malformed(const char* what) {
  throw Error(ErrorKind::protocol, std::string("the peer sent a malformed message: ") + what);
}

class Writer {
 public:
  explicit Writer(std::vector<std::uint8_t>& out) : out_(out) {}

  template <std::unsigned_integral T>
  void integer(T value) {
    for (int shift = (sizeof(T) - 1) * 8; shift >= 0; shift -= 8) {
      out_.push_back(static_cast<std::uint8_t>(value >> shift));
    }
  }
  void bytes(Bytes data) { out_.insert(out_.end(), data.begin(), data.end()); }
  void text(std::string_view value) {
    integer(static_cast<std::uint16_t>(value.size()));
    bytes(as_bytes(value));
  }

 private:
  std::vector<std::uint8_t>& out_;
};

class Reader {
 public:
  explicit Reader(Bytes data) : rest_(data) {}

  template <std::unsigned_integral T>
  T integer() {
    T value = 0;
    for (const std::uint8_t byte : take(sizeof(T))) {
      value = static_cast<T>(static_cast<std::uint64_t>(value) << 8 | byte);
    }
    return value;
  }
  bool boolean() {
    const auto value = integer<std::uint8_t>();
    if (value > 1) malformed("a flag is neither 0 nor 1");
    return value == 1;
  }
  template <typename Enum>
  Enum enumeration(Enum last) {
    const auto value = integer<std::uint8_t>();
    if (value > static_cast<std::uint8_t>(last)) malformed("a value is out of range");
    return static_cast<Enum>(value);
  }
  // File sizes and offsets have to fit in off_t.
  std::uint64_t file_size() {
    const auto value = integer<std::uint64_t>();
    if (value > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      malformed("a file size is out of range");
    }
    return value;
  }
  template <std::size_t N>
  std::array<std::uint8_t, N> array() {
    std::array<std::uint8_t, N> out;
    std::ranges::copy(take(N), out.begin());
    return out;
  }
  std::string text(std::size_t limit) {
    const auto length = integer<std::uint16_t>();
    if (length > limit) malformed("a text field is too long");
    return std::string(as_text(take(length)));
  }
  Bytes rest() { return take(rest_.size()); }
  void expect_end() const {
    if (!rest_.empty()) malformed("there are extra bytes at the end");
  }

 private:
  Bytes take(std::size_t count) {
    if (count > rest_.size()) malformed("it ends too early");
    const Bytes out = rest_.first(count);
    rest_ = rest_.subspan(count);
    return out;
  }

  Bytes rest_;
};

constexpr std::size_t kDigest = std::tuple_size_v<Digest>;

void write(Writer& w, const Trust& m) { w.integer(static_cast<std::uint8_t>(m.state)); }
void write(Writer& w, const PairCommit& m) { w.bytes(m.commitment); }
void write(Writer& w, const PairNonce& m) { w.bytes(m.nonce); }
void write(Writer& w, const PairAnswer& m) { w.integer<std::uint8_t>(m.approved); }
void write(Writer& w, const Begin& m) {
  w.bytes(m.transfer);
  w.integer<std::uint8_t>(m.primary);
  w.integer<std::uint8_t>(m.compare_contents);
  w.integer(m.files);
  w.integer(m.bytes);
}
void write(Writer& w, const Offer& m) {
  if (m.path.size() > kMaxPath) throw std::length_error("path is over the protocol limit");
  w.integer(m.index);
  w.integer(static_cast<std::uint8_t>(m.kind));
  w.integer(m.mode);
  w.integer(m.size);
  w.integer(static_cast<std::uint64_t>(m.modified_ns));
  w.text(m.path);
}
void write(Writer& w, const Decision& m) {
  w.integer(m.index);
  w.integer(static_cast<std::uint8_t>(m.action));
  w.integer(m.offset);
  w.bytes(m.digest);
}
void write(Writer& w, const Compared& m) {
  w.integer(m.index);
  w.bytes(m.digest);
}
void write(Writer& w, const Start& m) {
  w.integer(m.index);
  w.integer(m.offset);
}
void write(Writer& w, const Data& m) { w.bytes(m.bytes); }
void write(Writer& w, const End& m) { w.bytes(m.digest); }
void write(Writer& w, const Abort& m) { w.text(std::string_view(m.reason).substr(0, kMaxReason)); }
void write(Writer& w, const Result& m) {
  w.integer(m.index);
  w.integer(static_cast<std::uint8_t>(m.status));
  w.text(std::string_view(m.reason).substr(0, kMaxReason));
}
void write(Writer&, const Ready&) {}
void write(Writer&, const KeepAlive&) {}
void write(Writer&, const Finish&) {}
void write(Writer&, const Finished&) {}

// Braced initialisers evaluate left to right, so each list below reads the fields in wire order.
void read(Reader& r, Trust& m) { m = {r.enumeration(TrustState::refuse)}; }
void read(Reader& r, PairCommit& m) { m = {r.array<kDigest>()}; }
void read(Reader& r, PairNonce& m) { m = {r.array<std::tuple_size_v<PairingNonce>>()}; }
void read(Reader& r, PairAnswer& m) { m = {r.boolean()}; }
void read(Reader& r, Begin& m) {
  m = {r.array<std::tuple_size_v<TransferId>>(), r.boolean(), r.boolean(),
       r.integer<std::uint64_t>(), r.integer<std::uint64_t>()};
}
void read(Reader& r, Offer& m) {
  m = {r.integer<std::uint64_t>(),
       r.enumeration(EntryKind::directory),
       r.integer<std::uint16_t>(),
       r.file_size(),
       static_cast<std::int64_t>(r.integer<std::uint64_t>()),
       r.text(kMaxPath)};
  if (m.mode > 0777) malformed("the permission bits are out of range");
}
void read(Reader& r, Decision& m) {
  m = {r.integer<std::uint64_t>(), r.enumeration(Action::compare), r.file_size(),
       r.array<kDigest>()};
}
void read(Reader& r, Compared& m) { m = {r.integer<std::uint64_t>(), r.array<kDigest>()}; }
void read(Reader& r, Start& m) { m = {r.integer<std::uint64_t>(), r.file_size()}; }
void read(Reader& r, Data& m) {
  m = {r.rest()};
  if (m.bytes.empty() || m.bytes.size() > kDataChunk) malformed("a data block has a bad size");
}
void read(Reader& r, End& m) { m = {r.array<kDigest>()}; }
void read(Reader& r, Abort& m) { m = {r.text(kMaxReason)}; }
void read(Reader& r, Result& m) {
  m = {r.integer<std::uint64_t>(), r.enumeration(FileStatus::failed), r.text(kMaxReason)};
}
void read(Reader&, Ready&) {}
void read(Reader&, KeepAlive&) {}
void read(Reader&, Finish&) {}
void read(Reader&, Finished&) {}

// The wire type of a message is its position in the variant, plus one.
template <typename T, std::size_t I = 0>
consteval std::uint8_t type_of() {
  if constexpr (std::is_same_v<std::variant_alternative_t<I, Message>, T>) {
    return I + 1;
  } else {
    return type_of<T, I + 1>();
  }
}

template <std::size_t I = 0>
Message decode_as(std::size_t position, Reader& reader) {
  if constexpr (I == std::variant_size_v<Message>) {
    malformed("the type is unknown");
  } else if (position != I) {
    return decode_as<I + 1>(position, reader);
  } else {
    std::variant_alternative_t<I, Message> message{};
    read(reader, message);
    reader.expect_end();
    return message;
  }
}

}  // namespace

const std::uint8_t kDataType = type_of<Data>();

void encode(const Message& message, std::vector<std::uint8_t>& out) {
  out.push_back(static_cast<std::uint8_t>(message.index() + 1));
  Writer writer(out);
  std::visit([&](const auto& m) { write(writer, m); }, message);
}

Message decode(Bytes record) {
  Reader reader(record);
  const auto type = reader.integer<std::uint8_t>();
  if (type == 0) malformed("the type is unknown");
  return decode_as(type - 1u, reader);
}

const char* to_string(FileStatus status) {
  switch (status) {
    case FileStatus::received:
      return "received";
    case FileStatus::unchanged:
      return "unchanged";
    case FileStatus::conflict:
      return "conflict";
    case FileStatus::failed:
      return "failed";
  }
  return "unknown";
}

}  // namespace lft
