#pragma once
#include "crypto/symmetric_cipher.hpp"
#include <utility>

namespace cs::twofish {
// Умножение полиномов над GF(2) с редукцией по заданному многочлену степени 8.
Byte multiply(Byte a, Byte b, unsigned polynomial);
Byte q(unsigned index, Byte value);
Word mds(const std::array<Byte, 4> &y);
Word rs(std::span<const Byte, 8> key_part);
Word h(Word X, std::span<const Word> L);
std::pair<Word, Word> pht(Word a, Word b);
} // namespace cs::twofish

namespace cs {
// Twofish с предвычисленными вкладами четырёх S-блоков в результат MDS.
class Twofish final : public SymmetricCipher {
  public:
    void set_key(Input key) override;
    Block encrypt_block(Input plaintext) const override;
    Block decrypt_block(Input ciphertext) const override;

  private:
    friend struct TwofishTest;
    Word g(Word X) const;
    std::pair<Word, Word> F(Word R0, Word R1, unsigned round) const;
    std::array<Word, 40> K{};
    std::array<std::array<Word, 256>, 4> sbox_columns{};
    bool initialized = false;
};
} // namespace cs
