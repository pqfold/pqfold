#include "combiner.hpp"
#include "common.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace pqfold_v2 {
namespace {
Bytes text(std::string_view value) {
    return {reinterpret_cast<const std::uint8_t*>(value.data()), value.size()};
}
void size_is(Bytes value, std::size_t n) {
    if (value.size() != n) throw std::invalid_argument("invalid combiner field length");
}
std::array<std::uint8_t, 4> be32(std::uint32_t n) {
    return {static_cast<std::uint8_t>(n >> 24), static_cast<std::uint8_t>(n >> 16),
            static_cast<std::uint8_t>(n >> 8), static_cast<std::uint8_t>(n)};
}
template<std::size_t N>
class FrameWriter {
public:
    ~FrameWriter() { secure_zero(data_.data(), data_.size()); }
    void add(Bytes value) {
        if (value.size() > std::numeric_limits<std::uint32_t>::max() ||
            value.size() > data_.size() - used_ || data_.size() - used_ - value.size() < 4)
            throw std::length_error("combiner frame too large");
        const auto length = be32(static_cast<std::uint32_t>(value.size()));
        std::copy(length.begin(), length.end(), data_.begin() + used_);
        used_ += length.size();
        std::copy(value.begin(), value.end(), data_.begin() + used_);
        used_ += value.size();
    }
    Bytes bytes() const { return {data_.data(), used_}; }
private:
    std::array<std::uint8_t, N> data_{};
    std::size_t used_ = 0;
};
void update_variable(pi_labyrinth::Sha3_256& hash, Bytes value) {
    hash.update(value);
    auto n = value.size();
    unsigned width = 1;
    for (auto v = n; v > 255; v >>= 8) ++width;
    std::array<std::uint8_t, sizeof(std::size_t) + 1> encoded{};
    for (unsigned i = 0; i < width; ++i)
        encoded[i] = static_cast<std::uint8_t>(n >> (8 * (width - 1 - i)));
    encoded[width] = static_cast<std::uint8_t>(width);
    hash.update({encoded.data(), width + 1});
}
void validate_fast(Bytes keys, const FastKemComponents& components) {
    size_is(keys, 3224);
    const auto a_len = be32(1608);
    const auto x_len = be32(32);
    const auto m_len = be32(1568);
    for (const std::size_t offset : {std::size_t{0}, std::size_t{1612}}) {
        if (!std::equal(a_len.begin(), a_len.end(), keys.begin() + offset) ||
            !std::equal(x_len.begin(), x_len.end(), keys.begin() + offset + 4) ||
            !std::equal(m_len.begin(), m_len.end(), keys.begin() + offset + 40))
            throw std::invalid_argument("invalid canonical public keys");
    }
    for (std::size_t i = 0; i < components.size(); ++i) {
        size_is(components[i].ciphertext, i % 2 == 0 ? 32 : 1568);
        size_is(components[i].secret, 32);
    }
}
}

std::string_view combiner_domain(CombinerDomain domain) {
    switch (domain) {
        case CombinerDomain::init: return "PQFOLD_V2_COMB_INIT";
        case CombinerDomain::epoch_2: return "PQFOLD_V2_COMB_2";
        case CombinerDomain::epoch_3: return "PQFOLD_V2_COMB_3";
    }
    throw std::invalid_argument("invalid combiner domain");
}

std::array<std::uint8_t, 32> combine_draft_sha3(
    std::span<const KemComponent> components, Bytes fixed_info) {
    if (components.size() < 2) throw std::invalid_argument("at least two KEM components required");
    pi_labyrinth::Sha3_256 hash;
    constexpr std::array<std::uint8_t, 4> counter{0, 0, 0, 1};
    hash.update(counter);
    for (const auto& component : components) {
        if (component.secret.empty()) throw std::invalid_argument("empty KEM secret");
        update_variable(hash, component.ciphertext);
        update_variable(hash, component.secret);
    }
    update_variable(hash, fixed_info);
    return hash.finish();
}

std::array<std::uint8_t, 32> normalize_x25519(Bytes dh, Bytes ciphertext, Bytes public_key) {
    size_is(dh, 32);
    size_is(ciphertext, 32);
    size_is(public_key, 32);
    std::uint8_t nonzero = 0;
    for (const auto byte : dh) nonzero |= byte;
    if (nonzero == 0) throw std::invalid_argument("all-zero X25519 result");
    FrameWriter<144> encoded;
    encoded.add(text("PQFOLD_V2_X25519_KEM"));
    encoded.add(dh);
    encoded.add(ciphertext);
    encoded.add(public_key);
    return sha3_256(encoded.bytes());
}

CanonicalPublicKeys canonical_public_keys(Bytes x_a, Bytes m_a, Bytes x_b, Bytes m_b) {
    size_is(x_a, 32); size_is(m_a, 1568); size_is(x_b, 32); size_is(m_b, 1568);
    FrameWriter<1608> a, b;
    a.add(x_a); a.add(m_a);
    b.add(x_b); b.add(m_b);
    FrameWriter<3224> both;
    both.add(a.bytes()); both.add(b.bytes());
    CanonicalPublicKeys output{};
    std::copy(both.bytes().begin(), both.bytes().end(), output.begin());
    return output;
}

std::array<std::uint8_t, 32> combine_init(
    Bytes ct_x, Bytes ss_x, Bytes ct_m, Bytes ss_m, Bytes h_init2, Bytes epk_x, Bytes epk_m) {
    size_is(ct_x, 32); size_is(ss_x, 32); size_is(ct_m, 1568); size_is(ss_m, 32);
    size_is(h_init2, 32); size_is(epk_x, 32); size_is(epk_m, 1568);
    FrameWriter<1700> info;
    info.add(text(combiner_domain(CombinerDomain::init))); info.add(h_init2);
    info.add(epk_x); info.add(epk_m);
    const std::array<KemComponent, 2> pairs{{{ct_x, ss_x}, {ct_m, ss_m}}};
    return combine_draft_sha3(pairs, info.bytes());
}

std::array<std::uint8_t, 32> combine_epoch_2(
    Bytes h0, std::uint32_t generation, Bytes epk_all_canon, const FastKemComponents& components) {
    size_is(h0, 32);
    validate_fast(epk_all_canon, components);
    FrameWriter<3300> info;
    info.add(text(combiner_domain(CombinerDomain::epoch_2))); info.add(h0);
    info.add(be32(generation)); info.add(epk_all_canon);
    return combine_draft_sha3(components, info.bytes());
}

std::array<std::uint8_t, 32> combine_epoch_3(
    Bytes h0, std::uint32_t generation, std::uint32_t deep_id, Bytes epk_hqc,
    Bytes epk_all_canon, Bytes ct_hqc, Bytes ss_hqc, const FastKemComponents& components) {
    size_is(h0, 32); size_is(epk_hqc, 7237); size_is(ct_hqc, 14421); size_is(ss_hqc, 32);
    if (deep_id == 0 || deep_id == 0xffffffffu) throw std::invalid_argument("reserved deep ID");
    validate_fast(epk_all_canon, components);
    FrameWriter<10600> info;
    info.add(text(combiner_domain(CombinerDomain::epoch_3))); info.add(h0);
    info.add(be32(generation)); info.add(be32(deep_id));
    info.add(epk_hqc); info.add(epk_all_canon);
    const std::array<KemComponent, 5> pairs{
        components[0], components[1], components[2], components[3], KemComponent{ct_hqc, ss_hqc}};
    return combine_draft_sha3(pairs, info.bytes());
}
}
