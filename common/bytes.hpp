#pragma once
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cs {
using Byte = std::uint8_t;
using Word = std::uint32_t;
using Bytes = std::vector<Byte>;
using Block = std::array<Byte, 16>;
using Words = std::array<Word, 4>;
using Input = std::span<const Byte>;

bool valid_key_size(std::size_t size);
Word load_word(Input bytes);
void store_word(Word word, std::span<Byte> bytes);
Words load_block(Input block);
Block store_block(const Words &words);
Bytes from_hex(std::string_view hex);
std::string to_hex(Input bytes);
Bytes random_bytes(std::size_t size);
} // namespace cs
