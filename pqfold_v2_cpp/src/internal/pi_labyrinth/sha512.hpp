// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-PI-LABYRINTH-Commercial
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace pi_labyrinth {

using Digest512 = std::array<std::uint8_t, 64>;
[[nodiscard]] Digest512 sha512(std::span<const std::uint8_t> data);
[[nodiscard]] Digest512 hmac_sha512(std::span<const std::uint8_t> key,
                                    std::span<const std::uint8_t> data);
[[nodiscard]] std::vector<std::uint8_t> hkdf_sha512(std::span<const std::uint8_t> ikm,
    std::span<const std::uint8_t> salt, std::span<const std::uint8_t> info, std::size_t length);

} // namespace pi_labyrinth
