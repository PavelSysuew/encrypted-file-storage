#pragma once
#include "common/bytes.hpp"

namespace cs {
enum class Algorithm : Byte { rc6 = 1, twofish = 2 };
constexpr std::size_t header_size = 48;
constexpr std::size_t tag_size = 32;
constexpr std::size_t default_limit = 16 * 1024 * 1024;
constexpr std::size_t maximum_limit = 128 * 1024 * 1024;

struct Header {
    Algorithm algorithm;
    Byte key_size;
    Block salt;
    Block iv;
    std::uint64_t plaintext_size;
};

// Заголовок версии 1 и проверка размера контейнера доступны серверу без ключа.
std::array<Byte, header_size> encode_header(const Header &header);
Header inspect_container(Input container);
std::size_t parse_limit(std::string_view value);
} // namespace cs
