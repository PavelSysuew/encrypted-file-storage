#pragma once
#include "crypto/symmetric_cipher.hpp"

namespace cs {
// RC6-32/20/b. b — число байтов исходного ключа.
class Rc6 final : public SymmetricCipher {
  public:
    void set_key(Input key) override;
    Block encrypt_block(Input plaintext) const override;
    Block decrypt_block(Input ciphertext) const override;

  private:
    static constexpr int rounds = 20;
    std::array<Word, 2 * rounds + 4> S{};
    bool initialized = false;
};
} // namespace cs
