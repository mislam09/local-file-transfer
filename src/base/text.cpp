#include "base/text.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <utility>

namespace lft {
namespace {

struct CodePoint {
  char32_t value = 0;
  std::size_t length = 0;  // 0 when the sequence is not valid UTF-8
};

CodePoint decode_utf8(std::string_view text) {
  auto byte = [&](std::size_t i) { return static_cast<unsigned char>(text[i]); };
  const unsigned char lead = byte(0);
  if (lead < 0x80) return {lead, 1};
  std::size_t length = 0;
  char32_t value = 0;
  char32_t smallest = 0;
  if ((lead & 0xE0) == 0xC0) {
    length = 2, value = lead & 0x1F, smallest = 0x80;
  } else if ((lead & 0xF0) == 0xE0) {
    length = 3, value = lead & 0x0F, smallest = 0x800;
  } else if ((lead & 0xF8) == 0xF0) {
    length = 4, value = lead & 0x07, smallest = 0x10000;
  } else {
    return {};
  }
  if (text.size() < length) return {};
  for (std::size_t i = 1; i < length; ++i) {
    if ((byte(i) & 0xC0) != 0x80) return {};
    value = (value << 6) | (byte(i) & 0x3F);
  }
  if (value < smallest || value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF)) return {};
  return {value, length};
}

bool is_unsafe_to_print(char32_t c) {
  return c < 0x20 || (c >= 0x7F && c < 0xA0) ||  // C0, DEL and C1 controls
         c == 0x200E || c == 0x200F ||           // directional marks
         (c >= 0x2028 && c <= 0x202E) ||         // line separators and bidi overrides
         (c >= 0x2066 && c <= 0x2069);           // bidi isolates
}

// Everything with Unicode's Default_Ignorable_Code_Point or White_Space property except the
// ordinary space. The annotation marks and the empty braille pattern are added.
constexpr auto kInvisible = std::to_array<std::pair<char32_t, char32_t>>(
    {{0x0009, 0x000D},   {0x0085, 0x0085},   {0x00A0, 0x00A0},  {0x00AD, 0x00AD}, {0x034F, 0x034F},
     {0x061C, 0x061C},   {0x115F, 0x1160},   {0x1680, 0x1680},  {0x17B4, 0x17B5}, {0x180B, 0x180F},
     {0x2000, 0x200F},   {0x2028, 0x202F},   {0x205F, 0x206F},  {0x2800, 0x2800}, {0x3000, 0x3000},
     {0x3164, 0x3164},   {0xFE00, 0xFE0F},   {0xFEFF, 0xFEFF},  {0xFFA0, 0xFFA0}, {0xFFF0, 0xFFFB},
     {0x1BCA0, 0x1BCA3}, {0x1D173, 0x1D17A}, {0xE0000, 0xE0FFF}});

bool is_invisible(char32_t c) {
  return std::ranges::any_of(
      kInvisible, [c](const auto& range) { return c >= range.first && c <= range.second; });
}

void append_hex_escape(std::string& out, unsigned char byte) {
  std::array<char, 5> escape{};
  std::snprintf(escape.data(), escape.size(), "\\x%02x", byte);
  out += escape.data();
}

}  // namespace

std::string printable(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  while (!text.empty()) {
    const CodePoint c = decode_utf8(text);
    const std::size_t length = c.length == 0 ? 1 : c.length;
    if (c.length == 0 || is_unsafe_to_print(c.value)) {
      for (std::size_t i = 0; i < length; ++i) {
        append_hex_escape(out, static_cast<unsigned char>(text[i]));
      }
    } else {
      out += text.substr(0, length);
    }
    text.remove_prefix(length);
  }
  return out;
}

bool has_invisible_characters(std::string_view text) {
  while (!text.empty()) {
    const CodePoint c = decode_utf8(text);
    if (c.length != 0 && is_invisible(c.value)) return true;
    text.remove_prefix(std::max<std::size_t>(c.length, 1));
  }
  return false;
}

std::string json_string(std::string_view text) {
  std::string out = "\"";
  while (!text.empty()) {
    const CodePoint c = decode_utf8(text);
    if (c.length == 0) {
      out += "\\ufffd";
      text.remove_prefix(1);
      continue;
    }
    if (c.value == '"' || c.value == '\\') {
      out += '\\';
      out += static_cast<char>(c.value);
    } else if (c.value < 0x20) {
      std::array<char, 7> escape{};
      std::snprintf(escape.data(), escape.size(), "\\u%04x", static_cast<unsigned>(c.value));
      out += escape.data();
    } else {
      out += text.substr(0, c.length);
    }
    text.remove_prefix(c.length);
  }
  out += '"';
  return out;
}

std::string format_size(std::uint64_t bytes) {
  static constexpr std::array<const char*, 6> kUnits = {"B", "kB", "MB", "GB", "TB", "PB"};
  double value = static_cast<double>(bytes);
  std::size_t unit = 0;
  // Compare against 999.5 so that rounding never prints "1000 kB".
  while (value >= 999.5 && unit + 1 < kUnits.size()) {
    value /= 1000;
    ++unit;
  }
  std::array<char, 32> buffer{};
  const int decimals = unit == 0 || value >= 100 ? 0 : value >= 10 ? 1 : 2;
  std::snprintf(buffer.data(), buffer.size(), "%.*f %s", decimals, value, kUnits[unit]);
  return buffer.data();
}

std::string format_duration(std::chrono::seconds duration) {
  const long long total = duration.count();
  std::array<char, 48> buffer{};
  if (total >= 3600) {
    std::snprintf(buffer.data(), buffer.size(), "%lld:%02lld:%02lld", total / 3600, total / 60 % 60,
                  total % 60);
  } else {
    std::snprintf(buffer.data(), buffer.size(), "%lld:%02lld", total / 60, total % 60);
  }
  return buffer.data();
}

template <typename Integer>
std::optional<Integer> parse_integer(std::string_view text) {
  Integer value{};
  const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
  if (error != std::errc{} || end != text.data() + text.size() || text.empty()) return {};
  return value;
}

template std::optional<std::uint16_t> parse_integer(std::string_view);
template std::optional<unsigned> parse_integer(std::string_view);
template std::optional<std::uint64_t> parse_integer(std::string_view);

std::optional<std::uint64_t> parse_size(std::string_view text) {
  double scale = 1;
  if (!text.empty()) {
    switch (text.back()) {
      case 'k':
      case 'K':
        scale = 1e3;
        break;
      case 'm':
      case 'M':
        scale = 1e6;
        break;
      case 'g':
      case 'G':
        scale = 1e9;
        break;
      default:
        break;
    }
    if (scale != 1) text.remove_suffix(1);
  }
  const auto dot = text.find('.');
  const auto whole = parse_integer<std::uint64_t>(text.substr(0, dot));
  if (!whole) return {};
  double value = static_cast<double>(*whole);
  if (dot != std::string_view::npos) {
    const std::string_view digits = text.substr(dot + 1);
    const auto fraction = parse_integer<std::uint64_t>(digits);
    if (!fraction || digits.size() > 9) return {};
    value += static_cast<double>(*fraction) / std::pow(10, digits.size());
  }
  value *= scale;
  if (value >= 9e18) return {};
  return static_cast<std::uint64_t>(value);
}

}  // namespace lft
