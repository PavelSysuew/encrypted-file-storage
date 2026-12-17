#include "crypto/twofish.hpp"
#include <bit>
#include <stdexcept>

namespace cs::twofish {
namespace {
constexpr Byte MDS[4][4] = {
    {0x01, 0xEF, 0x5B, 0x5B}, {0x5B, 0xEF, 0xEF, 0x01}, {0xEF, 0x5B, 0x01, 0xEF}, {0xEF, 0x01, 0xEF, 0x5B}};
constexpr Byte RS[4][8] = {{0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E},
                           {0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5},
                           {0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19},
                           {0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03}};
// Четыре таблицы полубайтов для каждой фиксированной перестановки (§ 4.3.5).
constexpr unsigned Q[2][4][16] = {{{8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4},
                                   {14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13},
                                   {11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1},
                                   {13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10}},
                                  {{2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5},
                                   {1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8},
                                   {4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15},
                                   {11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10}}};

Byte byte_at(Word X, unsigned position) { return static_cast<Byte>(X >> (8 * position)); }

// Столбец j таблицы задаёт цепочку q-перестановок для байта j.
// Строка 0 — последняя подстановка перед MDS, строки 1..4 — перед XOR с L[0..3].
Byte substitute(Byte x, unsigned j, std::span<const Word> L) {
    constexpr unsigned layers[5][4] = {{1, 0, 1, 0}, {0, 0, 1, 1}, {0, 1, 0, 1}, {1, 1, 0, 0}, {1, 0, 0, 1}};
    for (auto k = L.size(); k > 0; --k) {
        x = q(layers[k][j], x) ^ byte_at(L[k - 1], j);
    }
    return q(layers[0][j], x);
}
} // namespace

Byte multiply(Byte a, Byte b, unsigned polynomial) {
    unsigned product = 0;
    unsigned term = a;
    // Бит b выбирает слагаемое. При появлении x^8 выполняем редукцию через XOR.
    for (unsigned bit = 0; bit < 8; ++bit) {
        if ((b >> bit) & 1U)
            product ^= term;
        term <<= 1;
        if (term & 0x100U)
            term ^= polynomial;
    }
    return static_cast<Byte>(product);
}

Byte q(unsigned index, Byte value) {
    if (index >= 2)
        throw std::invalid_argument("Допустимы только q0 и q1");
    const auto mix = [](unsigned a, unsigned b) {
        const unsigned rotated = (b >> 1) | ((b & 1U) << 3);
        return a ^ rotated ^ ((a << 3) & 15U);
    };
    const unsigned a0 = value >> 4;
    const unsigned b0 = value & 15U;
    const auto &t = Q[index];
    const unsigned a2 = t[0][a0 ^ b0];
    const unsigned b2 = t[1][mix(a0, b0)];
    return static_cast<Byte>(16 * t[3][mix(a2, b2)] + t[2][a2 ^ b2]);
}

Word mds(const std::array<Byte, 4> &y) {
    std::array<Byte, 4> z{};
    for (unsigned row = 0; row < 4; ++row) {
        for (unsigned j = 0; j < 4; ++j)
            z[row] ^= multiply(MDS[row][j], y[j], 0x169);
    }
    return load_word(z);
}

Word rs(std::span<const Byte, 8> key_part) {
    std::array<Byte, 4> z{};
    for (unsigned row = 0; row < 4; ++row) {
        for (unsigned j = 0; j < 8; ++j)
            z[row] ^= multiply(RS[row][j], key_part[j], 0x14D);
    }
    return load_word(z);
}

Word h(Word X, std::span<const Word> L) {
    if (L.size() < 2 || L.size() > 4)
        throw std::invalid_argument("Для h нужны 2–4 слова");
    std::array<Byte, 4> y{};
    for (unsigned j = 0; j < 4; ++j)
        y[j] = substitute(byte_at(X, j), j, L);
    return mds(y);
}

std::pair<Word, Word> pht(Word a, Word b) { return {a + b, a + 2 * b}; }
} // namespace cs::twofish

namespace cs {
void Twofish::set_key(Input key) {
    if (!valid_key_size(key.size()))
        throw std::invalid_argument("Ключ Twofish должен иметь 16, 24 или 32 байта");
    const auto k = key.size() / 8;
    Words Me{}, Mo{}, S{};
    for (std::size_t i = 0; i < k; ++i) {
        Me[i] = load_word(key.subspan(8 * i, 4));
        Mo[i] = load_word(key.subspan(8 * i + 4, 4));
        // RS даёт слова для независимых от раунда S-блоков, в обратном порядке.
        S[k - 1 - i] = twofish::rs(key.subspan(8 * i).first<8>());
    }
    constexpr Word rho = 0x01010101; // i * rho повторяет байт i во всех позициях.
    for (Word i = 0; i < 20; ++i) {
        const Word Ai = twofish::h(2 * i * rho, std::span{Me}.first(k));
        const Word Bi = std::rotl(twofish::h((2 * i + 1) * rho, std::span{Mo}.first(k)), 8);
        const auto [even, odd] = twofish::pht(Ai, Bi);
        K[2 * i] = even;
        K[2 * i + 1] = std::rotl(odd, 9);
    }
    // Линейность MDS позволяет сложить через XOR вклады отдельных столбцов.
    for (unsigned j = 0; j < 4; ++j) {
        for (unsigned x = 0; x < 256; ++x) {
            std::array<Byte, 4> y{};
            y[j] = twofish::substitute(static_cast<Byte>(x), j, std::span{S}.first(k));
            sbox_columns[j][x] = twofish::mds(y);
        }
    }
    initialized = true;
}

Word Twofish::g(Word X) const {
    Word result = 0;
    for (unsigned j = 0; j < 4; ++j)
        result ^= sbox_columns[j][twofish::byte_at(X, j)];
    return result;
}

std::pair<Word, Word> Twofish::F(Word R0, Word R1, unsigned round) const {
    const auto [F0, F1] = twofish::pht(g(R0), g(std::rotl(R1, 8)));
    return {F0 + K[2 * round + 8], F1 + K[2 * round + 9]};
}

Block Twofish::encrypt_block(Input plaintext) const {
    if (!initialized)
        throw std::logic_error("Ключ Twofish не установлен");
    auto R = load_block(plaintext);
    for (unsigned i = 0; i < 4; ++i)
        R[i] ^= K[i];
    for (unsigned r = 0; r < 16; ++r) {
        const auto [F0, F1] = F(R[0], R[1], r);
        R = {std::rotr(R[2] ^ F0, 1), std::rotl(R[3], 1) ^ F1, R[0], R[1]};
    }
    // Индекс (i + 2) mod 4 отменяет обмен половин последнего раунда.
    Words C{};
    for (unsigned i = 0; i < 4; ++i)
        C[i] = R[(i + 2) % 4] ^ K[i + 4];
    return store_block(C);
}

Block Twofish::decrypt_block(Input ciphertext) const {
    if (!initialized)
        throw std::logic_error("Ключ Twofish не установлен");
    const auto C = load_block(ciphertext);
    Words R{};
    for (unsigned i = 0; i < 4; ++i)
        R[(i + 2) % 4] = C[i] ^ K[i + 4];
    // Левые слова исходного раунда теперь справа. Их достаточно для повторного F.
    for (int r = 15; r >= 0; --r) {
        const auto [F0, F1] = F(R[2], R[3], static_cast<unsigned>(r));
        R = {R[2], R[3], std::rotl(R[0], 1) ^ F0, std::rotr(R[1] ^ F1, 1)};
    }
    for (unsigned i = 0; i < 4; ++i)
        R[i] ^= K[i];
    return store_block(R);
}
} // namespace cs
