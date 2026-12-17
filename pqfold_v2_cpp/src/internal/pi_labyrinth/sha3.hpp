// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-PI-LABYRINTH-Commercial
#pragma once

#include "pi_labyrinth/sha256.hpp"
#include "pi_labyrinth/sha512.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace pi_labyrinth {
namespace detail {

class KeccakSponge {
public:
    KeccakSponge(std::size_t rate, std::uint8_t suffix);
    ~KeccakSponge();
    KeccakSponge(const KeccakSponge&) = delete;
    KeccakSponge& operator=(const KeccakSponge&) = delete;
    void update(std::span<const std::uint8_t> data);
    void squeeze(std::span<std::uint8_t> output);

private:
    void permute() noexcept;
    std::array<std::uint64_t, 25> state_{};
    std::size_t rate_;
    std::size_t position_ = 0;
    std::uint8_t suffix_;
    bool squeezing_ = false;
};

} // namespace detail

class Sha3_256 {
public:
    void update(std::span<const std::uint8_t> data) { sponge_.update(data); }
    [[nodiscard]] Digest256 finish();
private:
    detail::KeccakSponge sponge_{136, 0x06};
    bool finished_ = false;
};

class Sha3_512 {
public:
    void update(std::span<const std::uint8_t> data) { sponge_.update(data); }
    [[nodiscard]] Digest512 finish();
private:
    detail::KeccakSponge sponge_{72, 0x06};
    bool finished_ = false;
};

class Shake128 {
public:
    void update(std::span<const std::uint8_t> data) { sponge_.update(data); }
    void squeeze(std::span<std::uint8_t> output) { sponge_.squeeze(output); }
private:
    detail::KeccakSponge sponge_{168, 0x1f};
};

class Shake256 {
public:
    void update(std::span<const std::uint8_t> data) { sponge_.update(data); }
    void squeeze(std::span<std::uint8_t> output) { sponge_.squeeze(output); }
private:
    detail::KeccakSponge sponge_{136, 0x1f};
};

class HmacSha3_512 {
public:
    explicit HmacSha3_512(std::span<const std::uint8_t> key);
    ~HmacSha3_512();
    HmacSha3_512(const HmacSha3_512&) = delete;
    HmacSha3_512& operator=(const HmacSha3_512&) = delete;
    void update(std::span<const std::uint8_t> data);
    [[nodiscard]] Digest512 finish();
private:
    Sha3_512 inner_;
    std::array<std::uint8_t, 72> outer_{};
    bool finished_ = false;
};

[[nodiscard]] Digest256 sha3_256(std::span<const std::uint8_t> data);
[[nodiscard]] Digest512 sha3_512(std::span<const std::uint8_t> data);
void shake128(std::span<const std::uint8_t> data, std::span<std::uint8_t> output);
void shake256(std::span<const std::uint8_t> data, std::span<std::uint8_t> output);
[[nodiscard]] Digest512 hmac_sha3_512(std::span<const std::uint8_t> key,
                                      std::span<const std::uint8_t> data);

} // namespace pi_labyrinth
