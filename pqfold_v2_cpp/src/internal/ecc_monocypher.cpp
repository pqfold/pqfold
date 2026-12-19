#include "ecc_monocypher.hpp"
#include "common.hpp"
#include "monocypher.h"
#include "monocypher-ed25519.h"

#include <algorithm>

namespace pqfold_v2 {
namespace {
bool canonical_edwards_encoding(std::span<const std::uint8_t, 32> point) {
    constexpr EccKey field_prime{
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
    };
    EccKey y{};
    std::copy(point.begin(), point.end(), y.begin());
    const bool sign = (y[31] & 0x80) != 0;
    y[31] &= 0x7f;
    if (!std::lexicographical_compare(y.rbegin(), y.rend(),
                                      field_prime.rbegin(), field_prime.rend()))
        return false;
    EccKey one{};
    one[0] = 1;
    auto minus_one = field_prime;
    --minus_one[0];
    return !sign || (y != one && y != minus_one);
}
}
bool ed25519_has_small_order(std::span<const std::uint8_t, 32> point) {
    EccKey montgomery{}, output{};
    constexpr EccKey scalar{};
    crypto_eddsa_to_x25519(montgomery.data(), point.data());
    const bool low_order = !x25519_dh(scalar, montgomery, output);
    secure_zero(output.data(), output.size());
    return low_order;
}
EccKey x25519_public_from_private(std::span<const std::uint8_t, 32> secret) {
    EccKey output{};
    crypto_x25519_public_key(output.data(), secret.data());
    return output;
}
bool x25519_dh(std::span<const std::uint8_t, 32> secret,
               std::span<const std::uint8_t, 32> peer, EccKey& shared) {
    EccKey result{};
    pqfold_v2::detail::WipeGuard guard(result);
    crypto_x25519(result.data(), secret.data(), peer.data());
    std::uint8_t any = 0;
    for (auto byte : result) any |= byte;
    shared = result;
    return any != 0;
}
EccKey ed25519_public_from_seed(std::span<const std::uint8_t, 32> seed) {
    std::array<std::uint8_t, 32> seed_copy{};
    std::array<std::uint8_t, 64> secret{};
    pqfold_v2::detail::WipeGuard seed_guard(seed_copy);
    pqfold_v2::detail::WipeGuard secret_guard(secret);
    std::copy(seed.begin(), seed.end(), seed_copy.begin());
    EccKey public_key{};
    crypto_ed25519_key_pair(secret.data(), public_key.data(), seed_copy.data());
    return public_key;
}
EdSignature ed25519_sign(std::span<const std::uint8_t, 32> seed,
                         std::span<const std::uint8_t> message) {
    std::array<std::uint8_t, 32> seed_copy{};
    std::array<std::uint8_t, 64> secret{};
    pqfold_v2::detail::WipeGuard seed_guard(seed_copy);
    pqfold_v2::detail::WipeGuard secret_guard(secret);
    std::copy(seed.begin(), seed.end(), seed_copy.begin());
    EccKey public_key{};
    crypto_ed25519_key_pair(secret.data(), public_key.data(), seed_copy.data());
    EdSignature signature{};
    crypto_ed25519_sign(signature.data(), secret.data(), message.data(), message.size());
    return signature;
}
bool ed25519_verify(std::span<const std::uint8_t, 32> public_key,
                    std::span<const std::uint8_t> message,
                    std::span<const std::uint8_t> signature) {
    return signature.size() == 64 &&
        canonical_edwards_encoding(public_key) &&
        canonical_edwards_encoding(std::span<const std::uint8_t, 32>(signature.data(), 32)) &&
        !ed25519_has_small_order(public_key) &&
        !ed25519_has_small_order(std::span<const std::uint8_t, 32>(signature.data(), 32)) &&
        crypto_ed25519_check(signature.data(), public_key.data(),
                             message.data(), message.size()) == 0;
}
}
