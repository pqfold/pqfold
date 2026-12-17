// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-PI-LABYRINTH-Commercial
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace pi_labyrinth {

using Digest256 = std::array<std::uint8_t, 32>;

class HmacSha256 {
public:
    explicit HmacSha256(std::span<const std::uint8_t> key);
    ~HmacSha256();
    HmacSha256(const HmacSha256&) = delete;
    HmacSha256& operator=(const HmacSha256&) = delete;
    void update(std::span<const std::uint8_t> data);
    [[nodiscard]] Digest256 finish();
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

[[nodiscard]] Digest256 sha256(std::span<const std::uint8_t> data);
[[nodiscard]] Digest256 hmac_sha256(std::span<const std::uint8_t> key,
                                    std::span<const std::uint8_t> data);
[[nodiscard]] std::vector<std::uint8_t> hkdf_sha256(std::span<const std::uint8_t> ikm,
                                                   std::span<const std::uint8_t> salt,
                                                   std::span<const std::uint8_t> info,
                                                   std::size_t length);
[[nodiscard]] bool constant_time_equal(std::span<const std::uint8_t> a,
                                       std::span<const std::uint8_t> b) noexcept;

} // namespace pi_labyrinth
