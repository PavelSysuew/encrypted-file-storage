#pragma once
#include "common/container.hpp"

namespace cs {
// Преобразования целого ограниченного по размеру файла. Ключ подаётся в байтах.
Bytes encrypt_file(Input plaintext, Algorithm algorithm, Input key);
Bytes decrypt_file(Input container, Input key);
std::array<Byte, tag_size> hmac_sha256(Input key, Input message);
} // namespace cs
