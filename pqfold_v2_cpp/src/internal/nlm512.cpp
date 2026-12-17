#include "nlm512.hpp"
#include "hash_kdf.hpp"
#include "common.hpp"

#include <bit>
#include <stdexcept>
#include <string_view>

namespace pqfold_v2 {
namespace {
constexpr std::array<std::uint64_t, 12> rc{
    0xfed63415008a9bbcULL, 0xb9c25c2be6217f97ULL,
    0xefb921e7583f5372ULL, 0x39d81f1be4d0de36ULL,
    0x9a05dd56e67d1f59ULL, 0x323a2523f601f433ULL,
    0xce8fc84d8270388dULL, 0xe1afacde00f353e7ULL,
    0x0560d1d97dedd464ULL, 0x06c4412bce7e221fULL,
    0x0fc49c2eac185f1fULL, 0xbd209543398e27d7ULL
};
constexpr std::array<int, 4> rho{19, 28, 37, 51};
constexpr std::array<int, 8> sigma{0, 3, 6, 1, 4, 7, 2, 5};
constexpr std::array<int, 8> tau{7, 13, 23, 31, 41, 47, 53, 59};
constexpr std::uint64_t multiplier = 0x9e3779b97f4a7c15ULL;
constexpr std::uint64_t inverse_multiplier = 0xf1de83e19937733dULL;
static_assert(multiplier * inverse_multiplier == 1);

Bytes text(std::string_view value) {
    return {reinterpret_cast<const std::uint8_t*>(value.data()), value.size()};
}
std::uint64_t load_be(Bytes bytes) {
    std::uint64_t v = 0;
    for (auto byte : bytes) v = (v << 8) | byte;
    return v;
}

void chi(NlmState& state, bool inverse) {
    auto in = state;
    pi_labyrinth::detail::WipeGuard guard(in);
    for (unsigned i = 0; i < 8; ++i) {
        const unsigned base = i < 5 ? 0 : 5;
        const unsigned n = i < 5 ? 5 : 3;
        const unsigned j = i - base;
        const auto x0 = in[base + j];
        const auto x1 = in[base + (j + 1) % n];
        const auto x2 = in[base + (j + 2) % n];
        if (!inverse) {
            state[i] = x0 ^ (~x1 & x2);
        } else if (n == 3) {
            state[i] = x0 ^ x2 ^ (x1 & x2);
        } else {
            const auto x3 = in[base + (j + 3) % n];
            const auto x4 = in[base + (j + 4) % n];
            state[i] = x0 ^ x2 ^ (x1 & x2) ^ x4 ^ (x1 & x4) ^
                       (x3 & x4) ^ (x1 & x3 & x4);
        }
    }
}
template<std::uint64_t constant>
void forward_round(NlmState& state) {
    state[0] ^= constant;
    for (unsigned i = 0; i < 4; ++i) {
        state[i] += state[i + 4];
        state[i + 4] = std::rotl(state[i + 4] ^ state[i], rho[i]);
    }
    chi(state, false);
    auto t = state;
    pi_labyrinth::detail::WipeGuard guard(t);
    for (unsigned i = 0; i < 8; ++i)
        state[i] = std::rotl(t[sigma[i]] * multiplier, tau[i]);
}
template<std::uint64_t constant>
void inverse_round(NlmState& state) {
    auto t = state;
    pi_labyrinth::detail::WipeGuard guard(t);
    for (unsigned i = 0; i < 8; ++i)
        state[sigma[i]] = std::rotr(t[i], tau[i]) * inverse_multiplier;
    chi(state, true);
    for (unsigned i = 0; i < 4; ++i) {
        const auto b = std::rotr(state[i + 4], rho[i]) ^ state[i];
        state[i] -= b;
        state[i + 4] = b;
    }
    state[0] ^= constant;
}
template<unsigned i>
void forward_rounds(NlmState& state, unsigned rounds) {
    if (rounds > i) forward_round<rc[i]>(state);
    if constexpr (i + 1 < 12) forward_rounds<i + 1>(state, rounds);
}
template<unsigned i>
void inverse_rounds(NlmState& state, unsigned rounds) {
    if (rounds > i) inverse_round<rc[i]>(state);
    if constexpr (i > 0) inverse_rounds<i - 1>(state, rounds);
}
}

std::uint64_t nlm512_round_constant(unsigned round) {
    if (round >= rc.size()) throw std::invalid_argument("invalid round");
    return rc[round];
}

void nlm512_permute(NlmState& state, unsigned rounds) {
    if (rounds > 12) throw std::invalid_argument("invalid round count");
    forward_rounds<0>(state, rounds);
}

void nlm512_permute_inv(NlmState& state, unsigned rounds) {
    if (rounds > 12) throw std::invalid_argument("invalid round count");
    inverse_rounds<11>(state, rounds);
}

NlmState nlm512_init(std::span<const std::uint8_t, 32> h0,
                     std::span<const std::uint8_t, 32> rk0) {
    auto encoded = frame({text("PQFOLD_V2_NLM_INIT"), h0, rk0});
    pi_labyrinth::detail::WipeGuard encoded_guard(encoded);
    auto hash = sha3_512(encoded);
    pi_labyrinth::detail::WipeGuard hash_guard(hash);
    NlmState result{};
    for (unsigned i = 0; i < 8; ++i)
        result[i] = load_be(Bytes(hash).subspan(i * 8, 8));
    return result;
}

std::array<std::uint8_t, 32> nlm512_step(
    NlmState& state, std::span<const std::uint8_t, 32> h0, std::uint32_t generation,
    Bytes ciphertexts, Bytes public_keys, const NlmDeep* deep) {
    const std::array<std::uint8_t, 4> g{static_cast<std::uint8_t>(generation >> 24),
        static_cast<std::uint8_t>(generation >> 16), static_cast<std::uint8_t>(generation >> 8),
        static_cast<std::uint8_t>(generation)};
    std::vector<std::uint8_t> encoded;
    if (deep) {
        const auto id = deep->id;
        const std::array<std::uint8_t, 4> d{static_cast<std::uint8_t>(id >> 24),
            static_cast<std::uint8_t>(id >> 16), static_cast<std::uint8_t>(id >> 8),
            static_cast<std::uint8_t>(id)};
        encoded = frame({text("PQFOLD_V2_NLM_STEP"), h0, g, ciphertexts,
                         public_keys, d, deep->public_key, deep->ciphertext});
    } else {
        encoded = frame({text("PQFOLD_V2_NLM_STEP"), h0, g, ciphertexts, public_keys});
    }
    auto hash = sha3_512(encoded);
    pi_labyrinth::detail::WipeGuard hash_guard(hash);
    for (unsigned block = 0; block < 2; ++block) {
        for (unsigned i = 0; i < 4; ++i)
            state[i] ^= load_be(Bytes(hash).subspan(block * 32 + i * 8, 8));
        nlm512_permute(state);
    }
    std::array<std::uint8_t, 32> result{};
    for (unsigned i = 0; i < 4; ++i)
        for (unsigned j = 0; j < 8; ++j)
            result[8 * i + j] = static_cast<std::uint8_t>(state[i] >> (56 - 8 * j));
    nlm512_permute(state);
    return result;
}

void nlm512_clear(NlmState& state) noexcept {
    secure_zero(state.data(), sizeof(state));
}
}
