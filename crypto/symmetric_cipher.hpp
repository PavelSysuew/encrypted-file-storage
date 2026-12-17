#pragma once
#include "common/bytes.hpp"

namespace cs {
// Интерфейс блочного шифра. Перед обработкой блока нужно установить ключ.
class SymmetricCipher {
  public:
    virtual ~SymmetricCipher() = default;
    virtual void set_key(Input key) = 0;
    virtual Block encrypt_block(Input plaintext) const = 0;
    virtual Block decrypt_block(Input ciphertext) const = 0;
    virtual std::size_t block_size() const { return Block{}.size(); }
};
} // namespace cs
