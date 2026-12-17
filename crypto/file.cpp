#include "crypto/file.hpp"
#include "crypto/rc6.hpp"
#include "crypto/twofish.hpp"
#include <algorithm>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <memory>
#include <limits>
#include <stdexcept>

namespace cs {
std::array<Byte, tag_size> hmac_sha256(Input key, Input message) {
    std::array<Byte, tag_size> tag{};
    unsigned size = 0;
    if (key.size() > std::numeric_limits<int>::max() ||
        !HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), message.data(), message.size(),
              tag.data(), &size) ||
        size != tag.size()) {
        throw std::runtime_error("Ошибка вычисления HMAC");
    }
    return tag;
}

namespace {
// HKDF-Expand: обе запрашиваемые длины не превышают длину одного SHA-256 блока.
auto expand(Input prk, std::string_view info) {
    Bytes message(info.begin(), info.end());
    message.push_back(1);
    return hmac_sha256(prk, message);
}

struct FileKeys {
    std::array<Byte, tag_size> encryption;
    std::array<Byte, tag_size> authentication;
    ~FileKeys() {
        OPENSSL_cleanse(encryption.data(), encryption.size());
        OPENSSL_cleanse(authentication.data(), authentication.size());
    }
};

FileKeys derive(const Header &header, Input key) {
    if (key.size() != header.key_size)
        throw std::invalid_argument("Неверная длина ключа файла");
    auto prk = hmac_sha256(header.salt, key);
    const FileKeys result{expand(prk, "CryptoStorage/v1/encryption"),
                          expand(prk, "CryptoStorage/v1/authentication")};
    OPENSSL_cleanse(prk.data(), prk.size());
    return result;
}

std::unique_ptr<SymmetricCipher> make_cipher(Algorithm algorithm, Input key) {
    std::unique_ptr<SymmetricCipher> cipher;
    if (algorithm == Algorithm::rc6)
        cipher = std::make_unique<Rc6>();
    else if (algorithm == Algorithm::twofish)
        cipher = std::make_unique<Twofish>();
    else
        throw std::invalid_argument("Неизвестный алгоритм");
    cipher->set_key(key);
    return cipher;
}

void xor_block(Block &block, const Block &mask) {
    for (unsigned i = 0; i < block.size(); ++i)
        block[i] ^= mask[i];
}
} // namespace

Bytes encrypt_file(Input plaintext, Algorithm algorithm, Input key) {
    if (!valid_key_size(key.size()))
        throw std::invalid_argument("Неверная длина ключа файла");
    if (plaintext.size() > maximum_limit)
        throw std::invalid_argument("Файл слишком большой");
    Header header{algorithm, static_cast<Byte>(key.size()), {}, {}, plaintext.size()};
    std::ranges::copy(random_bytes(16), header.salt.begin());
    std::ranges::copy(random_bytes(16), header.iv.begin());
    const auto encoded = encode_header(header);
    const auto keys = derive(header, key);
    const auto cipher = make_cipher(algorithm, Input{keys.encryption}.first(key.size()));
    Bytes result;
    result.reserve(header_size + (plaintext.size() / 16 + 1) * 16 + tag_size);
    result.insert(result.end(), encoded.begin(), encoded.end());

    Block previous = header.iv;
    // Итерация с остатком 0 добавляет отдельный блок из 16 байтов 0x10.
    for (std::size_t offset = 0; offset <= plaintext.size(); offset += 16) {
        const auto count = std::min<std::size_t>(16, plaintext.size() - offset);
        Block block;
        block.fill(static_cast<Byte>(16 - count));
        std::ranges::copy(plaintext.subspan(offset, count), block.begin());
        xor_block(block, previous);
        previous = cipher->encrypt_block(block);
        result.insert(result.end(), previous.begin(), previous.end());
    }
    const auto tag = hmac_sha256(keys.authentication, result);
    result.insert(result.end(), tag.begin(), tag.end());
    return result;
}

Bytes decrypt_file(Input container, Input key) {
    const auto header = inspect_container(container);
    if (header.plaintext_size > maximum_limit)
        throw std::invalid_argument("Файл слишком большой");
    const auto keys = derive(header, key);
    const auto authenticated = container.first(container.size() - tag_size);
    const auto tag = hmac_sha256(keys.authentication, authenticated);
    // Проверяем тег до любого вызова блочного дешифрования и чтения дополнения.
    if (CRYPTO_memcmp(tag.data(), container.last(tag_size).data(), tag_size) != 0) {
        throw std::invalid_argument("Неверный ключ или нарушена целостность файла");
    }
    const auto cipher = make_cipher(header.algorithm, Input{keys.encryption}.first(key.size()));
    Block previous = header.iv;
    Bytes plaintext;
    plaintext.reserve(authenticated.size() - header_size);
    for (std::size_t offset = header_size; offset < authenticated.size(); offset += 16) {
        const auto ciphertext = authenticated.subspan(offset, 16);
        auto block = cipher->decrypt_block(ciphertext);
        xor_block(block, previous);
        plaintext.insert(plaintext.end(), block.begin(), block.end());
        std::ranges::copy(ciphertext, previous.begin());
    }
    const auto pad = plaintext.size() - static_cast<std::size_t>(header.plaintext_size);
    if (!std::ranges::all_of(Input{plaintext}.last(pad), [pad](Byte b) { return b == pad; })) {
        throw std::invalid_argument("Неверное дополнение PKCS#7");
    }
    plaintext.resize(static_cast<std::size_t>(header.plaintext_size));
    return plaintext;
}
} // namespace cs
