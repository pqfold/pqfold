#pragma once

#include "pi_labyrinth/sha256.hpp"
#include "pi_labyrinth/sha3.hpp"

#include <initializer_list>
#include <span>
#include <vector>

namespace pqfold_v2 {
using Bytes = std::span<const std::uint8_t>;
using pi_labyrinth::sha256;
using pi_labyrinth::sha3_256;
using pi_labyrinth::sha3_512;
using pi_labyrinth::hmac_sha256;
using pi_labyrinth::hkdf_sha256;
std::vector<std::uint8_t> frame(std::initializer_list<Bytes> fields);
}
