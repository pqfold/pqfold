// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-PI-LABYRINTH-Commercial
#include "pi_labyrinth/sha3.hpp"
#include "secure_wipe.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <stdexcept>

namespace pi_labyrinth::detail {
namespace {

constexpr std::array<std::uint64_t, 24> round_constants{
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

} // namespace

KeccakSponge::KeccakSponge(std::size_t rate, std::uint8_t suffix)
    : rate_(rate), suffix_(suffix) {
    if (rate == 0 || rate >= 200 || (suffix != 0x06 && suffix != 0x1f)) {
        throw std::invalid_argument("invalid Keccak sponge parameters");
    }
}

KeccakSponge::~KeccakSponge() {
    secure_wipe(state_.data(), sizeof(state_));
}

void KeccakSponge::permute() noexcept {
    auto a00 = state_[0], a10 = state_[1], a20 = state_[2], a30 = state_[3], a40 = state_[4];
    auto a01 = state_[5], a11 = state_[6], a21 = state_[7], a31 = state_[8], a41 = state_[9];
    auto a02 = state_[10], a12 = state_[11], a22 = state_[12], a32 = state_[13], a42 = state_[14];
    auto a03 = state_[15], a13 = state_[16], a23 = state_[17], a33 = state_[18], a43 = state_[19];
    auto a04 = state_[20], a14 = state_[21], a24 = state_[22], a34 = state_[23], a44 = state_[24];
    for (const auto rc : round_constants) {
        const auto c0 = a00 ^ a01 ^ a02 ^ a03 ^ a04;
        const auto c1 = a10 ^ a11 ^ a12 ^ a13 ^ a14;
        const auto c2 = a20 ^ a21 ^ a22 ^ a23 ^ a24;
        const auto c3 = a30 ^ a31 ^ a32 ^ a33 ^ a34;
        const auto c4 = a40 ^ a41 ^ a42 ^ a43 ^ a44;
        const auto d0 = c4 ^ std::rotl(c1, 1);
        const auto d1 = c0 ^ std::rotl(c2, 1);
        const auto d2 = c1 ^ std::rotl(c3, 1);
        const auto d3 = c2 ^ std::rotl(c4, 1);
        const auto d4 = c3 ^ std::rotl(c0, 1);
        const auto b00 = a00 ^ d0;
        const auto b02 = std::rotl(a10 ^ d1, 1);
        const auto b04 = std::rotl(a20 ^ d2, 62);
        const auto b01 = std::rotl(a30 ^ d3, 28);
        const auto b03 = std::rotl(a40 ^ d4, 27);
        const auto b13 = std::rotl(a01 ^ d0, 36);
        const auto b10 = std::rotl(a11 ^ d1, 44);
        const auto b12 = std::rotl(a21 ^ d2, 6);
        const auto b14 = std::rotl(a31 ^ d3, 55);
        const auto b11 = std::rotl(a41 ^ d4, 20);
        const auto b21 = std::rotl(a02 ^ d0, 3);
        const auto b23 = std::rotl(a12 ^ d1, 10);
        const auto b20 = std::rotl(a22 ^ d2, 43);
        const auto b22 = std::rotl(a32 ^ d3, 25);
        const auto b24 = std::rotl(a42 ^ d4, 39);
        const auto b34 = std::rotl(a03 ^ d0, 41);
        const auto b31 = std::rotl(a13 ^ d1, 45);
        const auto b33 = std::rotl(a23 ^ d2, 15);
        const auto b30 = std::rotl(a33 ^ d3, 21);
        const auto b32 = std::rotl(a43 ^ d4, 8);
        const auto b42 = std::rotl(a04 ^ d0, 18);
        const auto b44 = std::rotl(a14 ^ d1, 2);
        const auto b41 = std::rotl(a24 ^ d2, 61);
        const auto b43 = std::rotl(a34 ^ d3, 56);
        const auto b40 = std::rotl(a44 ^ d4, 14);
        a00 = (b00 ^ ((~b10) & b20)) ^ rc;
        a10 = b10 ^ ((~b20) & b30);
        a20 = b20 ^ ((~b30) & b40);
        a30 = b30 ^ ((~b40) & b00);
        a40 = b40 ^ ((~b00) & b10);
        a01 = b01 ^ ((~b11) & b21);
        a11 = b11 ^ ((~b21) & b31);
        a21 = b21 ^ ((~b31) & b41);
        a31 = b31 ^ ((~b41) & b01);
        a41 = b41 ^ ((~b01) & b11);
        a02 = b02 ^ ((~b12) & b22);
        a12 = b12 ^ ((~b22) & b32);
        a22 = b22 ^ ((~b32) & b42);
        a32 = b32 ^ ((~b42) & b02);
        a42 = b42 ^ ((~b02) & b12);
        a03 = b03 ^ ((~b13) & b23);
        a13 = b13 ^ ((~b23) & b33);
        a23 = b23 ^ ((~b33) & b43);
        a33 = b33 ^ ((~b43) & b03);
        a43 = b43 ^ ((~b03) & b13);
        a04 = b04 ^ ((~b14) & b24);
        a14 = b14 ^ ((~b24) & b34);
        a24 = b24 ^ ((~b34) & b44);
        a34 = b34 ^ ((~b44) & b04);
        a44 = b44 ^ ((~b04) & b14);
    }
    state_ = {a00, a10, a20, a30, a40, a01, a11, a21, a31, a41,
              a02, a12, a22, a32, a42, a03, a13, a23, a33, a43,
              a04, a14, a24, a34, a44};
}

void KeccakSponge::update(std::span<const std::uint8_t> data) {
    if (squeezing_) throw std::logic_error("Keccak absorb after finalization");
    for (const auto byte : data) {
        state_[position_ / 8] ^= static_cast<std::uint64_t>(byte) << (8U * (position_ % 8));
        if (++position_ == rate_) {
            permute();
            position_ = 0;
        }
    }
}

void KeccakSponge::squeeze(std::span<std::uint8_t> output) {
    if (!squeezing_) {
        state_[position_ / 8] ^= static_cast<std::uint64_t>(suffix_) << (8U * (position_ % 8));
        state_[(rate_ - 1) / 8] ^= std::uint64_t{0x80} << (8U * ((rate_ - 1) % 8));
        permute();
        position_ = 0;
        squeezing_ = true;
    }
    for (auto& byte : output) {
        if (position_ == rate_) {
            permute();
            position_ = 0;
        }
        byte = static_cast<std::uint8_t>(state_[position_ / 8] >> (8U * (position_ % 8)));
        ++position_;
    }
}

} // namespace pi_labyrinth::detail

namespace pi_labyrinth {

Digest256 Sha3_256::finish() {
    if (finished_) throw std::logic_error("SHA3-256 already finalized");
    Digest256 result{};
    sponge_.squeeze(result);
    finished_ = true;
    return result;
}

Digest512 Sha3_512::finish() {
    if (finished_) throw std::logic_error("SHA3-512 already finalized");
    Digest512 result{};
    sponge_.squeeze(result);
    finished_ = true;
    return result;
}

Digest256 sha3_256(std::span<const std::uint8_t> data) {
    Sha3_256 state;
    state.update(data);
    return state.finish();
}

Digest512 sha3_512(std::span<const std::uint8_t> data) {
    Sha3_512 state;
    state.update(data);
    return state.finish();
}

void shake128(std::span<const std::uint8_t> data, std::span<std::uint8_t> output) {
    Shake128 state;
    state.update(data);
    state.squeeze(output);
}

void shake256(std::span<const std::uint8_t> data, std::span<std::uint8_t> output) {
    Shake256 state;
    state.update(data);
    state.squeeze(output);
}

HmacSha3_512::HmacSha3_512(std::span<const std::uint8_t> key) {
    std::array<std::uint8_t, 72> inner{};
    detail::WipeGuard inner_guard(inner);
    if (key.size() > inner.size()) {
        auto hashed = sha3_512(key);
        detail::WipeGuard hashed_guard(hashed);
        std::copy(hashed.begin(), hashed.end(), inner.begin());
    } else if (!key.empty()) {
        std::copy(key.begin(), key.end(), inner.begin());
    }
    outer_ = inner;
    for (auto& byte : inner) byte ^= 0x36;
    for (auto& byte : outer_) byte ^= 0x5c;
    inner_.update(inner);
}

HmacSha3_512::~HmacSha3_512() { detail::secure_wipe(outer_.data(), outer_.size()); }

void HmacSha3_512::update(std::span<const std::uint8_t> data) {
    if (finished_) throw std::logic_error("HMAC already finalized");
    inner_.update(data);
}

Digest512 HmacSha3_512::finish() {
    if (finished_) throw std::logic_error("HMAC already finalized");
    finished_ = true;
    auto digest = inner_.finish();
    detail::WipeGuard digest_guard(digest);
    Sha3_512 out;
    out.update(outer_);
    out.update(digest);
    return out.finish();
}

Digest512 hmac_sha3_512(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
    HmacSha3_512 mac(key);
    mac.update(data);
    return mac.finish();
}

} // namespace pi_labyrinth
