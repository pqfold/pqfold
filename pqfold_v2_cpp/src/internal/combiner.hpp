#pragma once

#include "hash_kdf.hpp"

#include <array>
#include <span>
#include <string_view>

namespace pqfold_v2 {
enum class CombinerDomain { init, epoch_2, epoch_3 };
struct KemComponent { Bytes ciphertext; Bytes secret; };
std::string_view combiner_domain(CombinerDomain domain);
std::array<std::uint8_t, 32> combine_draft_sha3(
    std::span<const KemComponent> components, Bytes fixed_info);

using CanonicalPublicKeys = std::array<std::uint8_t, 3224>;
using FastKemComponents = std::array<KemComponent, 4>;

std::array<std::uint8_t, 32> normalize_x25519(Bytes dh, Bytes ciphertext, Bytes public_key);
CanonicalPublicKeys canonical_public_keys(Bytes x_a, Bytes m_a, Bytes x_b, Bytes m_b);
std::array<std::uint8_t, 32> combine_init(
    Bytes ct_x, Bytes ss_x, Bytes ct_m, Bytes ss_m, Bytes h_init2, Bytes epk_x, Bytes epk_m);
std::array<std::uint8_t, 32> combine_epoch_2(
    Bytes h0, std::uint32_t generation, Bytes epk_all_canon, const FastKemComponents& components);
std::array<std::uint8_t, 32> combine_epoch_3(
    Bytes h0, std::uint32_t generation, std::uint32_t deep_id, Bytes epk_hqc,
    Bytes epk_all_canon, Bytes ct_hqc, Bytes ss_hqc, const FastKemComponents& components);
}
