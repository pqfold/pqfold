#pragma once

#include "hash_internal/sha256.hpp"
#include "hash_internal/sha3.hpp"

#include <initializer_list>
#include <span>
#include <vector>

namespace pqfold_v2 {
using Bytes = std::span<const std::uint8_t>;
using pqfold_v2::sha256;
using pqfold_v2::sha3_256;
using pqfold_v2::sha3_512;
using pqfold_v2::hmac_sha256;
using pqfold_v2::hkdf_sha256;
std::vector<std::uint8_t> frame(std::initializer_list<Bytes> fields);
}
