#pragma once

#include "hash_kdf.hpp"

#include <array>
#include <optional>
#include <string_view>

namespace pqfold_v2 {
using Key32 = std::array<std::uint8_t, 32>;
using HandshakeKeys = std::array<Key32, 4>;

void validate_ids(Bytes sender, Bytes receiver);
Key32 rk_pre0(Bytes ss_init, Bytes h_init2);
HandshakeKeys handshake_keys(Bytes rk_pre, Bytes h_init2);
Key32 rk0(Bytes rk_pre, Bytes h0);
Key32 cell_key(Bytes rk, Bytes h0, std::uint32_t generation, Bytes sender, Bytes receiver);
Key32 hedge_key(Bytes rk, Bytes h0, std::uint32_t generation, Bytes node_id);
Key32 epoch_key(Bytes rk, Bytes h0, std::uint32_t generation, Bytes ss_fold,
                std::optional<Bytes> nlm_squeeze = std::nullopt);
void init_rng_derive(Bytes entropy, std::string_view purpose, std::optional<Bytes> extra_entropy,
                     std::span<std::uint8_t> output);
void active_hedge_derive(Bytes entropy, Bytes key, Bytes chain, std::uint32_t generation,
                         std::string_view purpose, std::optional<Bytes> extra_entropy,
                         std::span<std::uint8_t> output);
}
