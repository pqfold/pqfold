#pragma once

#include <array>
#include <cstdint>
#include <span>

namespace pqfold_v2 {
using EccKey = std::array<std::uint8_t, 32>;
using EdSignature = std::array<std::uint8_t, 64>;
EccKey x25519_public_from_private(std::span<const std::uint8_t, 32> secret);
bool x25519_dh(std::span<const std::uint8_t, 32> secret,
               std::span<const std::uint8_t, 32> peer, EccKey& shared);
EccKey ed25519_public_from_seed(std::span<const std::uint8_t, 32> seed);
EdSignature ed25519_sign(std::span<const std::uint8_t, 32> seed,
                         std::span<const std::uint8_t> message);
bool ed25519_has_small_order(std::span<const std::uint8_t, 32> point);
bool ed25519_verify(std::span<const std::uint8_t, 32> public_key,
                    std::span<const std::uint8_t> message,
                    std::span<const std::uint8_t> signature);
}
