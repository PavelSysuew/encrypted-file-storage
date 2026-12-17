#include "crypto/file.hpp"
#include "crypto/rc6.hpp"
#include "crypto/twofish.hpp"
#include <algorithm>
#include <bit>
#include <iostream>
#include <stdexcept>

namespace cs {
struct TwofishTest {
    static const auto &subkeys(const Twofish &cipher) { return cipher.K; }
    static auto g(const Twofish &cipher, Word x) { return cipher.g(x); }
    static auto F(const Twofish &cipher, Word a, Word b, unsigned round) { return cipher.F(a, b, round); }
};
} // namespace cs

namespace {
using namespace cs;
constexpr std::string_view zero = "00000000000000000000000000000000";

void check(bool good, std::string_view description) {
    if (!good)
        throw std::runtime_error(std::string(description));
}
template <class Action> void rejects(Action action) {
    try {
        action();
    } catch (const std::invalid_argument &) {
        return;
    }
    throw std::runtime_error("Ожидалась ошибка валидации");
}

void vector(SymmetricCipher &cipher, Input key, std::string_view plaintext, std::string_view ciphertext) {
    cipher.set_key(key);
    check(cipher.block_size() == 16, "Размер блока");
    const auto actual = to_hex(cipher.encrypt_block(from_hex(plaintext)));
    check(actual == ciphertext, "Ожидалось " + std::string(ciphertext) + ", получено " + actual);
    check(to_hex(cipher.decrypt_block(from_hex(ciphertext))) == plaintext, "Дешифрование контрольного блока");
}

void rc6() {
    // RC6 v1.1, приложение, с. 20: два вектора для каждой длины.
    Rc6 cipher;
    constexpr std::string_view key = "0123456789abcdef0112233445566778899aabbccddeeff01032547698badcfe";
    constexpr auto text = "02132435465768798a9bacbdcedfe0f1";
    vector(cipher, Bytes(16), zero, "8fc3a53656b1f778c129df4e9848a41e");
    vector(cipher, from_hex(key.substr(0, 32)), text, "524e192f4715c6231f51f6367ea43f18");
    vector(cipher, Bytes(24), zero, "6cd61bcb190b30384e8a3f168690ae82");
    vector(cipher, from_hex(key.substr(0, 48)), text, "688329d019e505041e52e92af95291d4");
    vector(cipher, Bytes(32), zero, "8f5fbd0510d15fa893fa3fda6e857ec2");
    vector(cipher, from_hex(key), text, "c8241816f0d7e48920ad16a1674e5d48");
}

void schedule(const Twofish &cipher, const std::array<Word, 40> &expected, Word t0, Word t1, Word third,
              Word fourth) {
    check(TwofishTest::subkeys(cipher) == expected, "40 подключей Twofish");
    check(TwofishTest::g(cipher, expected[0]) == t0, "T0 первого раунда");
    check(TwofishTest::g(cipher, std::rotl(expected[1], 8)) == t1, "T1 первого раунда");
    const auto [F0, F1] = TwofishTest::F(cipher, expected[0], expected[1], 0);
    check(std::rotr(expected[2] ^ F0, 1) == third && (std::rotl(expected[3], 1) ^ F1) == fourth,
          "Первые изменённые слова Twofish");
}

void twofish_vectors() {
    // Twofish, приложение A.1, с. 65–67.
    Twofish cipher;
    vector(cipher, Bytes(16), zero, "9f589f5cf6122c32b6bfec2f2ae8c35a");
    schedule(cipher,
             {0x52C54DDE, 0x11F0626D, 0x7CAC9D4A, 0x4D1B4AAA, 0xB7B83A10, 0x1E7D0BEB, 0xEE9C341F, 0xCFE14BE4,
              0xF98FFEF9, 0x9C5B3C17, 0x15A48310, 0x342A4D81, 0x424D89FE, 0xC14724A7, 0x311B834C, 0xFDE87320,
              0x3302778F, 0x26CD67B4, 0x7A6C6362, 0xC2BAF60E, 0x3411B994, 0xD972C87F, 0x84ADB1EA, 0xA7DEE434,
              0x54D2960F, 0xA2F7CAA8, 0xA6B8FF8C, 0x8014C425, 0x6A748D1C, 0xEDBAF720, 0x928EF78C, 0x0338EE13,
              0x9949D6BE, 0xC8314176, 0x07C07D68, 0xECAE7EA7, 0x1FE71844, 0x85C05C89, 0xF298311E, 0x696EA672},
             0xC06D4949, 0x41B9BFC1, 0xC38DCAA4, 0x7A0A91B6);
    constexpr std::string_view key = "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff";
    vector(cipher, from_hex(key.substr(0, 48)), zero, "cfd1d2e5a9be9cdf501f13b892bd2248");
    schedule(cipher,
             {0x38394A24, 0xC36D1175, 0xE802528F, 0x219BFEB4, 0xB9141AB4, 0xBD3E70CD, 0xAF609383, 0xFD36908A,
              0x03EFB931, 0x1D2EE7EC, 0xA7489D55, 0x6E44B6E8, 0x714AD667, 0x653AD51F, 0xB6315B66, 0xB27C05AF,
              0xA06C8140, 0x9853D419, 0x4016E346, 0x8D1C0DD4, 0xF05480BE, 0xB6AF816F, 0x2D7DC789, 0x45B7BD3A,
              0x57F8A163, 0x2BEFDA69, 0x26AE7271, 0xC2900D79, 0xED323794, 0x3D3FFD80, 0x5DE68E49, 0x9C3D2478,
              0xDF326FE3, 0x5911F70D, 0xC229F13B, 0xB1364772, 0x4235364D, 0x0CEC363A, 0x57C8DD1F, 0x6A1AD61E},
             0x988C8223, 0x33D1ECEC, 0x9C263D67, 0x5E68BE8F);
    vector(cipher, from_hex(key), zero, "37527be0052334b89f0cfccae87cfa20");
    schedule(cipher,
             {0x5EC769BF, 0x44D13C60, 0x76CD39B1, 0x16750474, 0x349C294B, 0xEC21F6D6, 0x4FBD10B4, 0x578DA0ED,
              0xC3479695, 0x9B6958FB, 0x6A7FBC4E, 0x0BF1830B, 0x61B5E0FB, 0xD78D9730, 0x7C6CF0C4, 0x2F9109C8,
              0xE69EA8D1, 0xED99BDFF, 0x35DC0BBD, 0xA03E5018, 0xFB18EA0B, 0x38BD43D3, 0x76191781, 0x37A9A0D3,
              0x72427BEA, 0x911CC0B8, 0xF1689449, 0x71009CA9, 0xB6363E89, 0x494D9855, 0x590BBC63, 0xF95A28B5,
              0xFB72B4E1, 0x2A43505C, 0xBFD34176, 0x5C133D12, 0x3A9247F7, 0x9A3331DD, 0xEE7515E6, 0xF0D54DCD},
             0x29C0736C, 0xE4D3D68D, 0xD38B6C9F, 0xA23B7169);
}

void primitives() {
    check(std::rotl(Word{1}, 0) == 1 && std::rotl(Word{1}, 33) == 2 && std::rotr(Word{1}, 31) == 2,
          "Циклические сдвиги");
    check(load_word(from_hex("78563412")) == 0x12345678, "Чтение Little Endian");
    std::array<Byte, 4> bytes{};
    store_word(0x12345678, bytes);
    check(to_hex(bytes) == "78563412" && to_hex(from_hex("Aa09")) == "aa09", "Little Endian и HEX");
    rejects([] { from_hex("0"); });
    rejects([] { from_hex("0g"); });
    check(twofish::multiply(0x57, 0x83, 0x11B) == 0xC1 && twofish::multiply(0x80, 2, 0x169) == 0x69 &&
              twofish::multiply(0x80, 2, 0x14D) == 0x4D,
          "GF(2^8)");
    check(twofish::mds({1, 0, 0, 0}) == 0xEFEF5B01, "Столбец MDS");
    const auto part = from_hex("0123456789abcdef");
    check(twofish::rs(Input{part}.first<8>()) == 0xB89FF6F2, "RS по приложению A");
    check(twofish::q(0, 0) == 0xa9 && twofish::q(1, 0) == 0x75, "Перестановки q0 и q1");
    for (unsigned q = 0; q < 2; ++q) {
        std::array<bool, 256> seen{};
        for (unsigned i = 0; i < 256; ++i) {
            const auto mapped = twofish::q(q, static_cast<Byte>(i));
            check(!seen[mapped], "Биективность q");
            seen[mapped] = true;
        }
    }
    check(twofish::pht(0xffffffff, 2) == std::pair<Word, Word>{1, 3}, "PHT по модулю 2^32");
    const Words L{};
    check(twofish::h(0, std::span{L}.first<2>()) == 0x6F01A38B, "h для нулевого ключа");
    // RFC 4231, тест 1.
    const auto message = from_hex("4869205468657265");
    check(to_hex(hmac_sha256(Bytes(20, 0x0b), message)) ==
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
          "HMAC-SHA-256");
}

void files() {
    for (auto algorithm : {Algorithm::rc6, Algorithm::twofish}) {
        for (int length : {16, 24, 32}) {
            const auto key = random_bytes(length);
            for (int size : {0, 1, 15, 16, 17, 31, 32, 33, 1024, 1048576, 3145728}) {
                const auto plaintext = random_bytes(size);
                const auto encrypted = encrypt_file(plaintext, algorithm, key);
                const auto header = inspect_container(encrypted);
                check(header.algorithm == algorithm && header.key_size == length &&
                          header.plaintext_size == static_cast<unsigned>(size),
                      "Заголовок файла");
                check(encrypted.size() == header_size + (size / 16 + 1) * 16 + tag_size, "Длина CBC/PKCS#7");
                check(decrypt_file(encrypted, key) == plaintext, "Побайтовое восстановление");
            }
        }
    }
    // Независимое вычисление двух блоков CBC для одного полного блока сообщения.
    const Bytes key(16, 0x37);
    const Bytes plaintext(16, 0x55);
    const auto encrypted = encrypt_file(plaintext, Algorithm::rc6, key);
    const auto header = inspect_container(encrypted);
    const auto prk = hmac_sha256(header.salt, key);
    constexpr std::string_view info = "CryptoStorage/v1/encryption";
    Bytes message(info.begin(), info.end());
    message.push_back(1);
    Rc6 cipher;
    const auto expanded = hmac_sha256(prk, message);
    cipher.set_key(Input{expanded}.first<16>());
    Block mixed = header.iv;
    for (auto &byte : mixed)
        byte ^= 0x55;
    const auto C1 = cipher.encrypt_block(mixed);
    check(std::ranges::equal(C1, Input{encrypted}.subspan(header_size, 16)), "Первый блок CBC");
    mixed = C1;
    for (auto &byte : mixed)
        byte ^= 0x10;
    check(std::ranges::equal(cipher.encrypt_block(mixed), Input{encrypted}.subspan(header_size + 16, 16)),
          "Второй блок CBC с полным дополнением");
    check(encrypted != encrypt_file(plaintext, Algorithm::rc6, key), "Уникальные соль и IV");
}

void invalid() {
    Rc6 rc;
    Twofish tf;
    for (SymmetricCipher *cipher : std::array<SymmetricCipher *, 2>{&rc, &tf}) {
        rejects([&] { cipher->set_key(Bytes(15)); });
        cipher->set_key(Bytes(16));
        rejects([&] { cipher->encrypt_block(Bytes(15)); });
        rejects([&] { cipher->decrypt_block(Bytes(17)); });
    }
    const Bytes key(16, 7);
    rejects([&] { encrypt_file({}, Algorithm::rc6, Bytes(17)); });
    const auto valid = encrypt_file(Bytes(17), Algorithm::twofish, key);
    rejects([&] { decrypt_file(valid, Bytes(16)); });
    rejects([&] { decrypt_file(valid, Bytes(32)); });
    for (const std::size_t offset : {0U, 4U, 5U, 6U, 7U, 8U, 24U, 47U, 48U, 111U}) {
        auto changed = valid;
        changed[offset] ^= 0xff;
        rejects([&] { decrypt_file(changed, key); });
    }
    rejects([&] { decrypt_file(Input{valid}.first(valid.size() - 1), key); });
    rejects([&] { decrypt_file(Input{valid}.first(10), key); });

    // Меняем один байт дополнения пустого файла через IV и пересчитываем тег.
    // Это проверяет именно PKCS#7 после успешной аутентификации тестового контейнера.
    auto bad_padding = encrypt_file({}, Algorithm::rc6, key);
    const auto header = inspect_container(bad_padding);
    bad_padding[24] ^= 1;
    const auto prk = hmac_sha256(header.salt, key);
    constexpr std::string_view info = "CryptoStorage/v1/authentication";
    Bytes message(info.begin(), info.end());
    message.push_back(1);
    const auto auth_key = hmac_sha256(prk, message);
    const auto tag = hmac_sha256(auth_key, Input{bad_padding}.first(bad_padding.size() - tag_size));
    std::ranges::copy(tag, bad_padding.end() - tag_size);
    rejects([&] { decrypt_file(bad_padding, key); });
}
} // namespace

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    const std::string_view test(argv[1]);
    try {
        if (test == "rc6")
            rc6();
        else if (test == "twofish")
            twofish_vectors();
        else if (test == "primitives")
            primitives();
        else if (test == "file")
            files();
        else if (test == "invalid")
            invalid();
        else
            return 2;
    } catch (const std::exception &error) {
        std::cerr << test << ": " << error.what() << '\n';
        return 1;
    }
}
