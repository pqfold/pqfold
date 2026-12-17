// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-PI-LABYRINTH-Commercial
#include "pi_labyrinth/sha256.hpp"
#include "secure_wipe.hpp"

#include <algorithm>
#include <bit>
#include <limits>
#include <stdexcept>

namespace pi_labyrinth {
namespace {

constexpr std::array<std::uint32_t, 64> constants{
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

class Sha256State {
public:
    ~Sha256State() { detail::secure_wipe(this, sizeof(*this)); }
    void update(std::span<const std::uint8_t> data) {
        if (data.size() > (std::numeric_limits<std::uint64_t>::max() / 8) - length_) {
            throw std::length_error("SHA-256 input too large");
        }
        length_ += static_cast<std::uint64_t>(data.size());
        for (const auto byte : data) {
            block_[used_++] = byte;
            if (used_ == block_.size()) { compress(); used_ = 0; }
        }
    }
    Digest256 finish() {
        const auto bits = length_ * 8;
        block_[used_++] = 0x80;
        if (used_ > 56) {
            std::fill(block_.begin() + static_cast<std::ptrdiff_t>(used_), block_.end(), std::uint8_t{0});
            compress();
            used_ = 0;
        }
        std::fill(block_.begin() + static_cast<std::ptrdiff_t>(used_), block_.begin() + 56, std::uint8_t{0});
        for (std::size_t i = 0; i < 8; ++i) block_[63 - i] = static_cast<std::uint8_t>(bits >> (8 * i));
        compress();
        Digest256 result{};
        for (std::size_t i = 0; i < state_.size(); ++i) {
            for (std::size_t j = 0; j < 4; ++j) {
                result[i * 4 + j] = static_cast<std::uint8_t>(state_[i] >> (24 - 8 * j));
            }
        }
        return result;
    }
private:
    void compress() {
        std::array<std::uint32_t, 64> w{};
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(block_[4 * i]) << 24U) |
                   (static_cast<std::uint32_t>(block_[4 * i + 1]) << 16U) |
                   (static_cast<std::uint32_t>(block_[4 * i + 2]) << 8U) |
                   block_[4 * i + 3];
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const auto s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3U);
            const auto s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10U);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        auto a=state_[0], b=state_[1], c=state_[2], d=state_[3];
        auto e=state_[4], f=state_[5], g=state_[6], h=state_[7];
        for (std::size_t i = 0; i < 64; ++i) {
            const auto s1 = std::rotr(e,6) ^ std::rotr(e,11) ^ std::rotr(e,25);
            const auto t1 = h + s1 + ((e & f) ^ (~e & g)) + constants[i] + w[i];
            const auto s0 = std::rotr(a,2) ^ std::rotr(a,13) ^ std::rotr(a,22);
            const auto t2 = s0 + ((a & b) ^ (a & c) ^ (b & c));
            h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        state_[0]+=a; state_[1]+=b; state_[2]+=c; state_[3]+=d;
        state_[4]+=e; state_[5]+=f; state_[6]+=g; state_[7]+=h;
        detail::secure_wipe(w.data(), sizeof(w));
    }
    std::array<std::uint32_t,8> state_{0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                                       0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    std::array<std::uint8_t,64> block_{};
    std::uint64_t length_ = 0;
    std::size_t used_ = 0;
};

} // namespace

struct HmacSha256::Impl {
    Sha256State inner;
    std::array<std::uint8_t, 64> outer{};
    bool finished = false;
    ~Impl() { detail::secure_wipe(outer.data(), outer.size()); }
};

HmacSha256::HmacSha256(std::span<const std::uint8_t> key) : impl_(std::make_unique<Impl>()) {
    std::array<std::uint8_t, 64> inner{};
    detail::WipeGuard guard(inner);
    if (key.size() > inner.size()) {
        auto digest = sha256(key);
        detail::WipeGuard digest_guard(digest);
        std::copy(digest.begin(), digest.end(), inner.begin());
    } else {
        std::copy(key.begin(), key.end(), inner.begin());
    }
    impl_->outer = inner;
    for (auto& byte : inner) byte ^= 0x36;
    for (auto& byte : impl_->outer) byte ^= 0x5c;
    impl_->inner.update(inner);
}

HmacSha256::~HmacSha256() = default;

void HmacSha256::update(std::span<const std::uint8_t> data) {
    if (impl_->finished) throw std::logic_error("HMAC already finalized");
    impl_->inner.update(data);
}

Digest256 HmacSha256::finish() {
    if (impl_->finished) throw std::logic_error("HMAC already finalized");
    impl_->finished = true;
    auto digest = impl_->inner.finish();
    detail::WipeGuard guard(digest);
    Sha256State outer;
    outer.update(impl_->outer);
    outer.update(digest);
    return outer.finish();
}

Digest256 sha256(std::span<const std::uint8_t> data) {
    Sha256State state;
    state.update(data);
    return state.finish();
}

Digest256 hmac_sha256(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
    std::array<std::uint8_t, 64> inner{}, outer{};
    detail::WipeGuard inner_guard(inner);
    detail::WipeGuard outer_guard(outer);
    if (key.size() > inner.size()) {
        auto digest = sha256(key);
        detail::WipeGuard digest_guard(digest);
        std::copy(digest.begin(), digest.end(), inner.begin());
    } else std::copy(key.begin(), key.end(), inner.begin());
    outer = inner;
    for (auto& b : inner) b ^= 0x36;
    for (auto& b : outer) b ^= 0x5c;
    Sha256State in;
    in.update(inner);
    in.update(data);
    auto mid = in.finish();
    detail::WipeGuard mid_guard(mid);
    Sha256State out;
    out.update(outer);
    out.update(mid);
    auto result = out.finish();
    return result;
}

std::vector<std::uint8_t> hkdf_sha256(std::span<const std::uint8_t> ikm,
                                      std::span<const std::uint8_t> salt,
                                      std::span<const std::uint8_t> info,
                                      std::size_t length) {
    if (length > 255 * 32) throw std::invalid_argument("HKDF output exceeds RFC 5869 limit");
    const std::array<std::uint8_t, 32> zero{};
    auto prk = hmac_sha256(salt.empty() ? std::span<const std::uint8_t>(zero) : salt, ikm);
    detail::WipeGuard prk_guard(prk);
    std::vector<std::uint8_t> output;
    output.reserve(length);
    Digest256 previous{};
    detail::WipeGuard previous_guard(previous);
    std::size_t previous_size = 0;
    for (unsigned counter = 1; output.size() < length; ++counter) {
        std::vector<std::uint8_t> input;
        detail::WipeGuard input_guard(input);
        if (info.size() > input.max_size() - 33) throw std::length_error("HKDF info too large");
        input.reserve(previous_size + info.size() + 1);
        input.insert(input.end(), previous.begin(), previous.begin() + static_cast<std::ptrdiff_t>(previous_size));
        input.insert(input.end(), info.begin(), info.end());
        input.push_back(static_cast<std::uint8_t>(counter));
        previous = hmac_sha256(prk, input);
        previous_size = previous.size();
        const auto count = std::min(previous.size(), length - output.size());
        output.insert(output.end(), previous.begin(), previous.begin() + static_cast<std::ptrdiff_t>(count));
    }
    return output;
}

bool constant_time_equal(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) noexcept {
    if (a.size() != b.size()) return false;
    std::uint8_t difference = 0;
    for (std::size_t i = 0; i < a.size(); ++i) difference |= static_cast<std::uint8_t>(a[i] ^ b[i]);
    return difference == 0;
}

} // namespace pi_labyrinth
