#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace lft {

// Escapes control characters, invalid UTF-8 and bidirectional overrides. Everything that came from
// a peer or from a file name goes through this before it reaches a terminal.
std::string printable(std::string_view text);

// True when the text has characters that show nothing or look like an ordinary space. Two names
// that differ only by those cannot be told apart. Invalid UTF-8 counts as visible.
bool has_invisible_characters(std::string_view text);

std::string json_string(std::string_view text);

// Decimal units, matching how network speeds and disk sizes are usually quoted.
std::string format_size(std::uint64_t bytes);
std::string format_duration(std::chrono::seconds duration);

// "500k", "10M", "1.5G" or a plain number of bytes.
std::optional<std::uint64_t> parse_size(std::string_view text);

template <typename Integer>
std::optional<Integer> parse_integer(std::string_view text);

}  // namespace lft
