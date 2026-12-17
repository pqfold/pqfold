#include "transcript.hpp"
#include "common.hpp"
#include "wire_util.hpp"

#include <algorithm>

namespace pqfold_v2 {
namespace {
using wire::text;
void validate(const InitFields& f) {
    validate_ids(f.initiator, f.responder);
    for (auto v : {f.nonce_a, f.nonce_b, f.x0_a, f.ct_x0, f.x1_a, f.x1_b}) wire::size(v, 32);
    for (auto v : {f.m0_a, f.ct_m0, f.m1_a, f.m1_b}) wire::size(v, 1568);
}
template<typename Add>
void fields(const InitFields& f, Add add) {
    for (auto v : {f.initiator, f.responder, f.nonce_a, f.nonce_b, f.x0_a, f.m0_a,
                   f.ct_x0, f.ct_m0, f.x1_a, f.m1_a, f.x1_b, f.m1_b}) add(v);
}
std::size_t signature(Bytes h, const InitFields& f, std::optional<Bytes> digest,
                      std::span<std::uint8_t> out) {
    wire::size(h, 32); validate(f);
    if (digest) wire::size(*digest, 32);
    wire::Writer w(out);
    w.add(text(digest ? "PQFOLD_V2_INITA_SIG" : "PQFOLD_V2_INITB_SIG"));
    w.add(h);
    fields(f, [&](Bytes v) { w.add(v); });
    if (digest) w.add(*digest);
    return w.size();
}
Key32 mac(Bytes key, Bytes sig, std::string_view domain) {
    wire::size(key, 32);
    std::array<std::uint8_t, 7050> buffer{};
    pi_labyrinth::detail::WipeGuard guard(buffer);
    wire::Writer w(buffer);
    w.add(text(domain)); w.add(sig);
    return hmac_sha256(key, w.bytes());
}
}
Key32 compute_h_init2(const InitFields& f) {
    validate(f);
    pi_labyrinth::Sha3_256 hash;
    for (auto label : {"PQFOLD_V2_HINIT2", "PQFOLD_V2", "X25519", "ML-KEM-1024",
                       "HQC-5-161cd4f", "Ed25519", "ML-DSA-87", "AES-256-GCM-SIV",
                       "IR-RS-CAUCHY-64"})
        wire::hash_field(hash, text(label));
    fields(f, [&](Bytes v) { wire::hash_field(hash, v); });
    return hash.finish();
}
Key32 compute_h0(Bytes h, Bytes core, Bytes body, Bytes auth_b, Bytes auth_a) {
    wire::size(h, 32); wire::size(core, 3232);
    pi_labyrinth::Sha3_256 hash;
    for (auto part : {text("PQFOLD_V2_TRANSCRIPT"), h, core, body, auth_b, auth_a})
        wire::hash_field(hash, part);
    return hash.finish();
}
std::array<std::uint8_t, 12> compute_init_b_auth_nonce(Bytes h) {
    wire::size(h, 32);
    std::array<std::uint8_t, 80> buffer{};
    wire::Writer w(buffer);
    w.add(text("PQFOLD_V2_INITB_AUTH_NONCE")); w.add(h);
    const auto hash = sha256(w.bytes());
    std::array<std::uint8_t, 12> result{};
    std::copy_n(hash.begin(), 12, result.begin());
    return result;
}
std::size_t compute_init_b_auth_aad(Bytes h, Bytes responder, Bytes initiator,
                                    std::span<std::uint8_t> out) {
    wire::size(h, 32); validate_ids(responder, initiator);
    wire::Writer w(out);
    for (auto v : {text("PQFOLD_V2_INITB_AUTH_AAD"), h, responder, initiator}) w.add(v);
    return w.size();
}
std::array<std::uint8_t, 20> compute_cookie(Bytes key, std::uint32_t bucket, Bytes addr,
                                            std::uint32_t msg_id, Bytes digest,
                                            std::span<std::uint8_t> scratch) {
    wire::size(key, 32); wire::size(digest, 32);
    std::array<std::uint8_t, 4> b{}, id{};
    wire::put(b, bucket); wire::put(id, msg_id);
    wire::Writer w(scratch);
    for (auto v : {Bytes(b), addr, text("PQFOLD_V2"), Bytes(id), digest}) w.add(v);
    auto tag = hmac_sha256(key, w.bytes());
    pi_labyrinth::detail::WipeGuard guard(tag);
    std::array<std::uint8_t, 20> result{};
    std::copy(b.begin(), b.end(), result.begin());
    std::copy_n(tag.begin(), 16, result.begin() + 4);
    return result;
}
std::size_t compute_sig_input_b(Bytes h, const InitFields& f, std::span<std::uint8_t> out) {
    return signature(h, f, std::nullopt, out);
}
std::size_t compute_sig_input_a(Bytes h, const InitFields& f, Bytes digest, std::span<std::uint8_t> out) {
    return signature(h, f, digest, out);
}
Key32 compute_mac_b(Bytes key, Bytes sig) { return mac(key, sig, "PQFOLD_V2_MAC_B_V2"); }
Key32 compute_mac_a(Bytes key, Bytes sig) { return mac(key, sig, "PQFOLD_V2_MAC_A_V2"); }
std::size_t pack_auth_plain(const AuthPlain& auth, std::span<std::uint8_t> out) {
    if (auth.node_id.empty() || auth.node_id.size() > 205) throw std::invalid_argument("invalid ID");
    wire::size(auth.sig_ed, 64); wire::size(auth.sig_mldsa, 4627); wire::size(auth.mac, 32);
    wire::Writer w(out);
    for (auto v : {auth.node_id, auth.sig_ed, auth.sig_mldsa, auth.mac}) w.add(v);
    return w.size();
}
AuthPlain unpack_auth_plain(Bytes data) {
    std::array<Bytes, 4> result{};
    std::size_t pos = 0;
    for (auto& field : result) {
        if (data.size() - pos < 4) throw std::invalid_argument("truncated auth length");
        const auto n = wire::get(data.subspan(pos, 4)); pos += 4;
        if (n > data.size() - pos) throw std::invalid_argument("truncated auth field");
        field = data.subspan(pos, static_cast<std::size_t>(n)); pos += static_cast<std::size_t>(n);
    }
    if (pos != data.size() || result[0].empty() || result[0].size() > 205)
        throw std::invalid_argument("invalid auth framing");
    wire::size(result[1], 64); wire::size(result[2], 4627); wire::size(result[3], 32);
    return {result[0], result[1], result[2], result[3]};
}
}
