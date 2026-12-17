#include "common/bytes.hpp"
#include <openssl/rand.h>
#include <limits>
#include <stdexcept>

namespace cs {
bool valid_key_size(std::size_t size) { return size == 16 || size == 24 || size == 32; }

// Собираем слово Little Endian без предположений о выравнивании и порядке байтов CPU.
Word load_word(Input bytes) {
    if (bytes.size() < 4)
        throw std::invalid_argument("Неполное слово");
    Word word = 0;
    for (unsigned i = 0; i < 4; ++i)
        word |= Word{bytes[i]} << (8 * i);
    return word;
}

void store_word(Word word, std::span<Byte> bytes) {
    if (bytes.size() < 4)
        throw std::invalid_argument("Неполное слово");
    for (unsigned i = 0; i < 4; ++i)
        bytes[i] = static_cast<Byte>(word >> (8 * i));
}

Words load_block(Input block) {
    if (block.size() != Block{}.size())
        throw std::invalid_argument("Блок должен содержать 16 байт");
    Words words{};
    for (unsigned i = 0; i < words.size(); ++i)
        words[i] = load_word(block.subspan(4 * i, 4));
    return words;
}

Block store_block(const Words &words) {
    Block bytes{};
    for (unsigned i = 0; i < words.size(); ++i)
        store_word(words[i], std::span{bytes}.subspan(4 * i, 4));
    return bytes;
}

Bytes from_hex(std::string_view hex) {
    if (hex.size() % 2 != 0)
        throw std::invalid_argument("HEX-строка должна иметь чётную длину");
    const auto digit = [](char c) -> unsigned {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        throw std::invalid_argument("Недопустимый символ HEX");
    };
    Bytes bytes(hex.size() / 2);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        bytes[i] = static_cast<Byte>(16 * digit(hex[2 * i]) + digit(hex[2 * i + 1]));
    }
    return bytes;
}

std::string to_hex(Input bytes) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string hex;
    hex.reserve(bytes.size() * 2);
    for (auto byte : bytes) {
        hex += digits[byte >> 4];
        hex += digits[byte & 15];
    }
    return hex;
}

Bytes random_bytes(std::size_t size) {
    if (size > std::numeric_limits<int>::max())
        throw std::invalid_argument("Слишком большой запрос");
    Bytes bytes(size);
    if (RAND_bytes(bytes.data(), static_cast<int>(size)) != 1) {
        throw std::runtime_error("Не удалось получить случайные данные");
    }
    return bytes;
}
} // namespace cs
