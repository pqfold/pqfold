#include "key_schedule.hpp"
#include "common.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace pqfold_v2 {
namespace {
Bytes text(std::string_view s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}
void size32(Bytes b) {
    if (b.size() != 32) throw std::invalid_argument("key or digest must be 32 bytes");
}
void id_check(Bytes b) {
    if (b.empty() || b.size() > 205) throw std::invalid_argument("invalid peer ID");
}
std::array<std::uint8_t, 4> be32(std::uint32_t n) {
    return {static_cast<std::uint8_t>(n >> 24), static_cast<std::uint8_t>(n >> 16),
            static_cast<std::uint8_t>(n >> 8), static_cast<std::uint8_t>(n)};
}
class FrameBuffer {
public:
    ~FrameBuffer() { secure_zero(data_.data(), data_.size()); }
    void add(Bytes b) {
        if (b.size() > data_.size() - used_ || data_.size() - used_ - b.size() < 4)
            throw std::length_error("key schedule frame too large");
        const auto length = be32(static_cast<std::uint32_t>(b.size()));
        std::copy(length.begin(), length.end(), data_.begin() + used_);
        used_ += 4;
        std::copy(b.begin(), b.end(), data_.begin() + used_);
        used_ += b.size();
    }
    void add_counter() {
        if (used_ == data_.size()) throw std::length_error("key schedule frame too large");
        data_[used_++] = 1;
    }
    Bytes bytes() const { return {data_.data(), used_}; }
private:
    std::array<std::uint8_t, 512> data_{};
    std::size_t used_ = 0;
};
Key32 derive(Bytes salt, Bytes ikm, std::initializer_list<Bytes> info) {
    auto prk = hmac_sha256(salt, ikm);
    pi_labyrinth::detail::WipeGuard guard(prk);
    FrameBuffer framed;
    for (auto part : info) framed.add(part);
    framed.add_counter();
    return hmac_sha256(prk, framed.bytes());
}
void hash_field(pi_labyrinth::Sha3_512& hash, Bytes b) {
    if (b.size() > std::numeric_limits<std::uint32_t>::max())
        throw std::length_error("entropy field too large");
    hash.update(be32(static_cast<std::uint32_t>(b.size())));
    hash.update(b);
}
void purpose_check(std::string_view purpose, std::span<std::uint8_t> output, bool init) {
    if (purpose != "MLKEM_KEYGEN" && purpose != "MLKEM_ENCAP" &&
        purpose != "X25519_KEYGEN" && purpose != "X25519_ENCAP" &&
        !(init && purpose == "INIT_NONCE"))
        throw std::invalid_argument("invalid entropy purpose");
    if (output.size() != (purpose == "MLKEM_KEYGEN" ? 64 : 32))
        throw std::invalid_argument("invalid entropy output length");
}
}

void validate_ids(Bytes sender, Bytes receiver) {
    id_check(sender); id_check(receiver);
    if (std::equal(sender.begin(), sender.end(), receiver.begin(), receiver.end()))
        throw std::invalid_argument("identical peer IDs");
}
Key32 rk_pre0(Bytes ss_init, Bytes h_init2) {
    size32(ss_init); size32(h_init2);
    const Key32 zero{};
    return derive(zero, ss_init, {text("PQFOLD_V2_INIT_RKPRE"), h_init2});
}
HandshakeKeys handshake_keys(Bytes rk_pre, Bytes h_init2) {
    size32(rk_pre); size32(h_init2);
    return {derive(rk_pre, {}, {text("PQFOLD_V2_HS_B2A"), h_init2}),
            derive(rk_pre, {}, {text("PQFOLD_V2_HS_A2B"), h_init2}),
            derive(rk_pre, {}, {text("PQFOLD_V2_MAC_B"), h_init2}),
            derive(rk_pre, {}, {text("PQFOLD_V2_MAC_A"), h_init2})};
}
Key32 rk0(Bytes rk_pre, Bytes h0) {
    size32(rk_pre); size32(h0);
    return derive(rk_pre, h0, {text("PQFOLD_V2_RK0")});
}
Key32 cell_key(Bytes rk, Bytes h0, std::uint32_t generation, Bytes sender, Bytes receiver) {
    size32(rk); size32(h0); validate_ids(sender, receiver);
    return derive(rk, h0, {text("PQFOLD_V2_CELL_KEY"), be32(generation), sender, receiver});
}
Key32 hedge_key(Bytes rk, Bytes h0, std::uint32_t generation, Bytes node_id) {
    size32(rk); size32(h0); id_check(node_id);
    return derive(rk, h0, {text("PQFOLD_V2_HEDGE_KEY"), be32(generation), node_id});
}
Key32 epoch_key(Bytes rk, Bytes h0, std::uint32_t generation, Bytes ss_fold,
                std::optional<Bytes> nlm_squeeze) {
    size32(rk); size32(h0); size32(ss_fold);
    std::array<std::uint8_t, 64> ikm{};
    pi_labyrinth::detail::WipeGuard guard(ikm);
    std::copy(ss_fold.begin(), ss_fold.end(), ikm.begin());
    std::size_t length = 32;
    if (nlm_squeeze) {
        size32(*nlm_squeeze);
        std::copy(nlm_squeeze->begin(), nlm_squeeze->end(), ikm.begin() + 32);
        length = 64;
    }
    return derive(rk, Bytes(ikm).first(length),
                  {text(nlm_squeeze ? "PQFOLD_V2_EPOCH_RK_NLM" : "PQFOLD_V2_EPOCH_RK"),
                   h0, be32(generation)});
}
void init_rng_derive(Bytes entropy, std::string_view purpose, std::optional<Bytes> extra_entropy,
                     std::span<std::uint8_t> output) {
    if (entropy.size() != 64) throw std::invalid_argument("entropy must be 64 bytes");
    purpose_check(purpose, output, true);
    if (!extra_entropy) {
        std::copy_n(entropy.begin(), output.size(), output.begin());
        return;
    }
    pi_labyrinth::Sha3_512 hash;
    hash_field(hash, text("PQFOLD_V2_INIT_RNG")); hash_field(hash, entropy);
    hash_field(hash, *extra_entropy); hash_field(hash, text(purpose));
    auto digest = hash.finish();
    pi_labyrinth::detail::WipeGuard guard(digest);
    std::copy_n(digest.begin(), output.size(), output.begin());
}
void active_hedge_derive(Bytes entropy, Bytes key, Bytes chain, std::uint32_t generation,
                         std::string_view purpose, std::optional<Bytes> extra_entropy,
                         std::span<std::uint8_t> output) {
    if (entropy.size() != 64) throw std::invalid_argument("entropy must be 64 bytes");
    size32(key); size32(chain); purpose_check(purpose, output, false);
    pi_labyrinth::Sha3_512 hash;
    hash_field(hash, text("PQFOLD_V2_HEDGE")); hash_field(hash, entropy);
    hash_field(hash, key); hash_field(hash, chain); hash_field(hash, be32(generation));
    hash_field(hash, text(purpose));
    if (extra_entropy) hash_field(hash, *extra_entropy);
    auto digest = hash.finish();
    pi_labyrinth::detail::WipeGuard guard(digest);
    std::copy_n(digest.begin(), output.size(), output.begin());
}
}
