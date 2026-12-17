#include "common/container.hpp"
#include <algorithm>
#include <charconv>
#include <stdexcept>

namespace cs {
namespace {
constexpr std::array<Byte, 5> prefix{'C', 'S', 'T', 'G', 1};
bool valid_algorithm(Algorithm algorithm) {
    return algorithm == Algorithm::rc6 || algorithm == Algorithm::twofish;
}
} // namespace

std::array<Byte, header_size> encode_header(const Header &header) {
    if (!valid_algorithm(header.algorithm) || !valid_key_size(header.key_size)) {
        throw std::invalid_argument("Неверные параметры формата CryptoStorage");
    }
    std::array<Byte, header_size> bytes{};
    std::ranges::copy(prefix, bytes.begin());
    bytes[5] = static_cast<Byte>(header.algorithm);
    bytes[6] = header.key_size;
    std::ranges::copy(header.salt, bytes.begin() + 8);
    std::ranges::copy(header.iv, bytes.begin() + 24);
    for (unsigned i = 0; i < 8; ++i)
        bytes[40 + i] = static_cast<Byte>(header.plaintext_size >> (8 * i));
    return bytes;
}

Header inspect_container(Input container) {
    if (container.size() < header_size + 16 + tag_size ||
        !std::ranges::equal(prefix, container.first(prefix.size())) || container[7] != 0) {
        throw std::invalid_argument("Неверный заголовок CryptoStorage");
    }
    Header header{static_cast<Algorithm>(container[5]), container[6], {}, {}, 0};
    if (!valid_algorithm(header.algorithm) || !valid_key_size(header.key_size)) {
        throw std::invalid_argument("Неизвестный алгоритм или длина ключа");
    }
    std::ranges::copy(container.subspan(8, 16), header.salt.begin());
    std::ranges::copy(container.subspan(24, 16), header.iv.begin());
    for (unsigned i = 0; i < 8; ++i)
        header.plaintext_size |= std::uint64_t{container[40 + i]} << (8 * i);
    const auto ciphertext_size = container.size() - header_size - tag_size;
    // Сравнение числа блоков без сложения с недоверенной 64-битной длиной.
    if (ciphertext_size % 16 != 0 || header.plaintext_size / 16 != ciphertext_size / 16 - 1) {
        throw std::invalid_argument("Размер контейнера расходится с заголовком");
    }
    return header;
}

std::size_t parse_limit(std::string_view value) {
    unsigned mib = 0;
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), mib);
    if (error != std::errc{} || end != value.data() + value.size() || mib == 0 || mib > 128) {
        throw std::invalid_argument("Лимит должен быть целым числом от 1 до 128 МиБ");
    }
    return std::size_t{mib} * 1024 * 1024;
}
} // namespace cs
