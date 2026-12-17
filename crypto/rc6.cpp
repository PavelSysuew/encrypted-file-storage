#include "crypto/rc6.hpp"
#include <bit>
#include <stdexcept>

namespace cs {
namespace {
// Младшие пять битов задают вращение 32-битного слова и безопасно приводятся к int.
int rotation(Word x) { return static_cast<int>(x & 31); }

// В RC6 берут старшие биты квадратичной функции с помощью ROL на lg(32) = 5.
Word mix(Word x) { return std::rotl(x * (2 * x + 1), 5); }
} // namespace

void Rc6::set_key(Input key) {
    if (!valid_key_size(key.size()))
        throw std::invalid_argument("Ключ RC6 должен иметь 16, 24 или 32 байта");
    // Нечётные константы из двоичных разложений e − 2 и золотого сечения − 1.
    constexpr Word P32 = 0xB7E15163;
    constexpr Word Q32 = 0x9E3779B9;
    std::array<Word, 8> L{};
    const auto c = key.size() / 4;
    for (std::size_t i = 0; i < c; ++i)
        L[i] = load_word(key.subspan(4 * i, 4));
    S[0] = P32;
    for (std::size_t i = 1; i < S.size(); ++i)
        S[i] = S[i - 1] + Q32;

    // Для всех поддерживаемых ключей c <= 8 и max(c, 44) = 44.
    Word A = 0;
    Word B = 0;
    std::size_t i = 0;
    std::size_t j = 0;
    for (std::size_t step = 0; step < 3 * S.size(); ++step) {
        A = S[i] = std::rotl(S[i] + A + B, 3);
        B = L[j] = std::rotl(L[j] + A + B, rotation(A + B));
        i = (i + 1) % S.size();
        j = (j + 1) % c;
    }
    initialized = true;
}

Block Rc6::encrypt_block(Input plaintext) const {
    if (!initialized)
        throw std::logic_error("Ключ RC6 не установлен");
    auto [A, B, C, D] = load_block(plaintext);
    B += S[0];
    D += S[1];
    // Сложение и умножение Word естественно выполняются по модулю 2^32.
    for (int i = 1; i <= rounds; ++i) {
        const Word t = mix(B);
        const Word u = mix(D);
        A = std::rotl(A ^ t, rotation(u)) + S[2 * i];
        C = std::rotl(C ^ u, rotation(t)) + S[2 * i + 1];
        const Word previous_A = A;
        A = B;
        B = C;
        C = D;
        D = previous_A;
    }
    return store_block({A + S[42], B, C + S[43], D});
}

Block Rc6::decrypt_block(Input ciphertext) const {
    if (!initialized)
        throw std::logic_error("Ключ RC6 не установлен");
    auto [A, B, C, D] = load_block(ciphertext);
    C -= S[43];
    A -= S[42];
    // Сначала возвращаем слова на позиции, в которых вычислялись t и u.
    for (int i = rounds; i >= 1; --i) {
        const Word previous_D = D;
        D = C;
        C = B;
        B = A;
        A = previous_D;
        const Word u = mix(D);
        const Word t = mix(B);
        C = std::rotr(C - S[2 * i + 1], rotation(t)) ^ u;
        A = std::rotr(A - S[2 * i], rotation(u)) ^ t;
    }
    return store_block({A, B - S[0], C, D - S[1]});
}
} // namespace cs
