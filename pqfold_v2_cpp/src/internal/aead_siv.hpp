#pragma once

#include <array>
#include <cstdint>
#include <span>

namespace pqfold_v2 {
enum class AeadStatus { ok, unsupported_cpu, invalid_input, authentication_failed };
bool aes_gcm_siv_supported() noexcept;
namespace detail {
// The dispatcher and portable entry points return the RFC 8452 POLYVAL dot product.
std::array<std::uint8_t, 16> polyval_dot(std::span<const std::uint8_t, 16> a,
                                         std::span<const std::uint8_t, 16> b);
std::array<std::uint8_t, 16> polyval_dot_portable(std::span<const std::uint8_t, 16> a,
                                                  std::span<const std::uint8_t, 16> b);
AeadStatus aes256_gcm_siv_seal_portable(std::span<const std::uint8_t, 32> key,
    std::span<const std::uint8_t, 12> nonce, std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> plaintext, std::span<std::uint8_t> output);
AeadStatus aes256_gcm_siv_open_portable(std::span<const std::uint8_t, 32> key,
    std::span<const std::uint8_t, 12> nonce, std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> ciphertext, std::span<std::uint8_t> output);
// True only for an implemented and runtime-supported backend.
bool aes_gcm_siv_hw_available() noexcept;
}
// Output must have the exact required size. Exact in-place operation is supported;
// partial input/output overlap is rejected. On failure, output is unchanged.
AeadStatus aes256_gcm_siv_seal(std::span<const std::uint8_t, 32> key,
    std::span<const std::uint8_t, 12> nonce, std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> plaintext, std::span<std::uint8_t> output);
AeadStatus aes256_gcm_siv_open(std::span<const std::uint8_t, 32> key,
    std::span<const std::uint8_t, 12> nonce, std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> ciphertext, std::span<std::uint8_t> output);
}
