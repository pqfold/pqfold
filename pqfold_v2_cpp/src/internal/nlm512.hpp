#pragma once

#include <array>
#include <cstdint>
#include <span>

namespace pqfold_v2 {
using NlmState = std::array<std::uint64_t, 8>;
using Bytes = std::span<const std::uint8_t>;
std::uint64_t nlm512_round_constant(unsigned round);
struct NlmDeep {
    std::uint32_t id;
    Bytes public_key;
    Bytes ciphertext;
};
void nlm512_permute(NlmState& state, unsigned rounds = 12);
void nlm512_permute_inv(NlmState& state, unsigned rounds = 12);
NlmState nlm512_init(std::span<const std::uint8_t, 32> h0,
                     std::span<const std::uint8_t, 32> rk0);
std::array<std::uint8_t, 32> nlm512_step(
    NlmState& state, std::span<const std::uint8_t, 32> h0, std::uint32_t generation,
    Bytes ciphertexts, Bytes public_keys, const NlmDeep* deep = nullptr);
void nlm512_clear(NlmState& state) noexcept;
}
