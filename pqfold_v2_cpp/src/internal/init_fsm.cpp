#include "init_fsm.hpp"
#include "aead_siv.hpp"
#include "combiner.hpp"
#include "common.hpp"
#include "ecc_monocypher.hpp"
#include "os_rng.hpp"
#include "transcript.hpp"
#include "wire_util.hpp"
#include "monocypher.h"

#include <algorithm>
#include <limits>

namespace pqfold_v2 {
namespace {
void copy(Bytes in, std::span<std::uint8_t> out) {
    if (in.size() != out.size())
        throw std::invalid_argument("invalid INIT field length");
    std::copy(in.begin(), in.end(), out.begin());
}
bool same(Bytes a, Bytes b) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}
bool equal32(Bytes a, Bytes b) {
    return a.size() == 32 && b.size() == 32 && crypto_verify32(a.data(), b.data()) == 0;
}
void check_next(PqBackend &backend, Bytes x, Bytes m) {
    Key32 pk{}, sk{}, dh{};
    pqfold_v2::detail::WipeGuard guard(dh);
    copy(x, pk);
    if (!x25519_dh(sk, pk, dh) || !backend.mlkem_public_key_check(m))
        throw std::invalid_argument("invalid INIT next key");
}
std::string fec_key(std::uint8_t kind, Bytes addr, std::uint32_t id, Bytes digest = {}) {
    std::string key;
    key.reserve(9 + addr.size() + digest.size());
    key.push_back(static_cast<char>(kind));
    for (int shift = 24; shift >= 0; shift -= 8)
        key.push_back(static_cast<char>(addr.size() >> shift));
    key.append(reinterpret_cast<const char *>(addr.data()), addr.size());
    for (int shift = 24; shift >= 0; shift -= 8)
        key.push_back(static_cast<char>(id >> shift));
    if (!digest.empty())
        key.append(reinterpret_cast<const char *>(digest.data()), digest.size());
    return key;
}
} // namespace
struct InitFSM::State {
    Key32 cookie_key{}, x0_sk{}, x1_sk{}, pre{}, hs_b{}, hs_a{}, mac_a{}, mac_b{}, hinit{};
    std::array<std::uint8_t, 3168> m0_sk{}, m1_sk{};
    std::array<std::uint8_t, 3232> core{}, b_prefix{};
    PqBuffer body, auth_b, auth_a, peer_addr, validated_addr;
    std::array<std::uint8_t, 20> cookie{};
    std::array<std::uint8_t, 52> out_prefix{};
    std::optional<Cell576> retry;
    FecManager fec;
    double alpha;
    std::unique_ptr<FecOutbound> outbound;
    std::unique_ptr<InitReady> result;
    std::map<std::uint64_t, Cell576> nonces;
    std::optional<std::string> validated_init;
    std::uint64_t max_nonce = 0, last_retry = 0, out_start = 0, last_tx_nonce = 0;
    std::uint32_t out_id = 1;
    std::uint8_t out_kind = 0;
    unsigned attempts = 0, cookie_retry_count = 0;
    std::size_t verify_count = 0;
    bool started = false, responder_state = false, locked = false, hs_erased = false, cookie_received = false;
    explicit State(double value) : fec(value), alpha(value) {
    }
    ~State() {
        wipe_early();
        secure_zero(hs_a.data(), hs_a.size());
        secure_zero(x1_sk.data(), x1_sk.size());
        secure_zero(m1_sk.data(), m1_sk.size());
        secure_zero(cookie_key.data(), cookie_key.size());
    }
    void wipe_early() {
        for (auto *key : {&x0_sk, &pre, &hs_b, &mac_a, &mac_b})
            secure_zero(key->data(), key->size());
        secure_zero(m0_sk.data(), m0_sk.size());
    }
    InitFields fields(const Identity &id, Role role) const {
        const Bytes a(core), b(b_prefix);
        return {role == Role::initiator ? Bytes(id.node_id) : Bytes(id.peer_id),
                role == Role::initiator ? Bytes(id.peer_id) : Bytes(id.node_id),
                a.subspan(0, 32),
                b.subspan(0, 32),
                a.subspan(32, 32),
                a.subspan(64, 1568),
                b.subspan(32, 32),
                b.subspan(64, 1568),
                a.subspan(1632, 32),
                a.subspan(1664, 1568),
                b.subspan(1632, 32),
                b.subspan(1664, 1568)};
    }
};
Identity::Identity(Bytes node, Bytes peer, Bytes ed, Bytes mldsa, Bytes peer_ed, Bytes peer_mldsa)
    : node_id(node.begin(), node.end()), peer_id(peer.begin(), peer.end()) {
    validate_ids(node, peer);
    if (ed.size() != ed_seed.size() || mldsa.size() != mldsa_sk.size() ||
        peer_ed.size() != peer_ed_pk.size() || peer_mldsa.size() != peer_mldsa_pk.size())
        throw std::invalid_argument("invalid identity key size");
    copy(peer_ed, peer_ed_pk);
    copy(peer_mldsa, peer_mldsa_pk);
    copy(ed, ed_seed);
    copy(mldsa, mldsa_sk);
}
Identity::~Identity() {
    secure_zero(ed_seed.data(), ed_seed.size());
    secure_zero(mldsa_sk.data(), mldsa_sk.size());
}
InitReady::~InitReady() {
    for (auto *k : {&rk0, &hs_a, &x1_sk})
        secure_zero(k->data(), k->size());
    secure_zero(m1_sk.data(), m1_sk.size());
}
InitFSM::InitFSM(const Identity &id, PqBackend &backend, Role role, Bytes cookie, ExtraEntropyFn extra,
                 void *ctx, double alpha)
    : identity_(id), backend_(backend), role_(role), extra_(extra), extra_ctx_(ctx),
      s_(std::make_unique<State>(alpha)) {
    if (role != Role::initiator && role != Role::responder)
        throw std::invalid_argument("invalid role");
    copy(cookie, s_->cookie_key);
}
InitFSM::~InitFSM() = default;
std::unique_ptr<InitFSM> InitFSM::clone_for_test() const {
    return clone_for_test(identity_);
}
std::unique_ptr<InitFSM> InitFSM::clone_for_test(const Identity &identity) const {
    int secret_difference = crypto_verify32(identity_.ed_seed.data(), identity.ed_seed.data());
    for (std::size_t offset = 0; offset < identity.mldsa_sk.size(); offset += 32)
        secret_difference |=
            crypto_verify32(identity_.mldsa_sk.data() + offset, identity.mldsa_sk.data() + offset);
    if (secret_difference != 0 || !same(identity_.node_id, identity.node_id) ||
        !same(identity_.peer_id, identity.peer_id) || identity_.peer_ed_pk != identity.peer_ed_pk ||
        identity_.peer_mldsa_pk != identity.peer_mldsa_pk)
        throw std::invalid_argument("clone identity mismatch");
    auto result =
        std::make_unique<InitFSM>(identity, backend_, role_, s_->cookie_key, extra_, extra_ctx_, s_->alpha);
    auto &d = *result->s_;
    d.body = s_->body;
    d.auth_b = s_->auth_b;
    d.auth_a = s_->auth_a;
    d.peer_addr = s_->peer_addr;
    d.validated_addr = s_->validated_addr;
    d.cookie = s_->cookie;
    d.out_prefix = s_->out_prefix;
    d.retry = s_->retry;
    d.fec = std::move(*s_->fec.clone_for_test());
    if (s_->outbound)
        d.outbound = s_->outbound->clone_for_test();
    if (s_->result) {
        d.result = std::make_unique<InitReady>();
        d.result->h_init2 = s_->result->h_init2;
        d.result->h0 = s_->result->h0;
        d.result->rk0 = s_->result->rk0;
        d.result->hs_a = s_->result->hs_a;
        d.result->x1_sk = s_->result->x1_sk;
        d.result->m1_sk = s_->result->m1_sk;
        d.result->peer_x1 = s_->result->peer_x1;
        d.result->peer_m1 = s_->result->peer_m1;
    }
    d.nonces = s_->nonces;
    d.validated_init = s_->validated_init;
    d.max_nonce = s_->max_nonce;
    d.last_retry = s_->last_retry;
    d.out_start = s_->out_start;
    d.cookie_retry_count = s_->cookie_retry_count;
    d.last_tx_nonce = s_->last_tx_nonce;
    d.out_id = s_->out_id;
    d.out_kind = s_->out_kind;
    d.attempts = s_->attempts;
    d.verify_count = s_->verify_count;
    d.started = s_->started;
    d.responder_state = s_->responder_state;
    d.locked = s_->locked;
    d.hs_erased = s_->hs_erased;
    d.cookie_received = s_->cookie_received;
    d.x0_sk = s_->x0_sk;
    d.x1_sk = s_->x1_sk;
    d.pre = s_->pre;
    d.hs_b = s_->hs_b;
    d.hs_a = s_->hs_a;
    d.mac_a = s_->mac_a;
    d.mac_b = s_->mac_b;
    d.hinit = s_->hinit;
    d.m0_sk = s_->m0_sk;
    d.m1_sk = s_->m1_sk;
    d.core = s_->core;
    d.b_prefix = s_->b_prefix;
    return result;
}
void InitFSM::random(std::string_view purpose, std::span<std::uint8_t> out) {
    std::array<std::uint8_t, 64> entropy{};
    std::array<std::uint8_t, 4096> additional{};
    pqfold_v2::detail::WipeGuard a(entropy);
    pqfold_v2::detail::WipeGuard b(additional);
    os_random(entropy);
    std::optional<Bytes> extra;
    if (extra_) {
        auto n = additional.size();
        if (!extra_(extra_ctx_, additional.data(), &n) || n == 0 || n > additional.size())
            throw EntropyError("extra entropy callback failed");
        extra = Bytes(additional).first(n);
    }
    init_rng_derive(entropy, purpose, extra, out);
}
void InitFSM::make_init_a() {
    auto core = std::span(s_->core);
    random("INIT_NONCE", core.first(32));
    random("X25519_KEYGEN", s_->x0_sk);
    copy(x25519_public_from_private(s_->x0_sk), core.subspan(32, 32));
    std::array<std::uint8_t, 64> seed{};
    pqfold_v2::detail::WipeGuard guard(seed);
    random("MLKEM_KEYGEN", seed);
    auto m0 = backend_.mlkem_keypair_derand(seed);
    pqfold_v2::detail::WipeGuard m0_guard(m0.second);
    copy(m0.first, core.subspan(64, 1568));
    copy(m0.second, s_->m0_sk);
    random("X25519_KEYGEN", s_->x1_sk);
    copy(x25519_public_from_private(s_->x1_sk), core.subspan(1632, 32));
    random("MLKEM_KEYGEN", seed);
    auto m1 = backend_.mlkem_keypair_derand(seed);
    pqfold_v2::detail::WipeGuard m1_guard(m1.second);
    copy(m1.first, core.subspan(1664, 1568));
    copy(m1.second, s_->m1_sk);
}
void InitFSM::start_outbound(std::uint8_t kind, Bytes data, unsigned k, Bytes prefix, std::uint64_t now) {
    if (prefix.size() != 52 && kind != 4)
        throw std::invalid_argument("invalid FEC prefix");
    auto outbound = std::make_unique<FecOutbound>(data, k, now, s_->fec.loss.p_hat());
    s_->out_prefix.fill(0);
    if (kind != 4)
        copy(prefix, s_->out_prefix);
    s_->outbound = std::move(outbound);
    s_->out_kind = kind;
    s_->out_start = now;
    s_->last_retry = now;
    s_->cookie_retry_count = 0;
}
void InitFSM::connect(Bytes addr, std::uint64_t now) {
    if (role_ != Role::initiator || s_->started || addr.empty())
        throw std::invalid_argument("invalid connect");
    s_->peer_addr.assign(addr.begin(), addr.end());
    make_init_a();
    std::array<std::uint8_t, 52> prefix{};
    const auto digest = sha3_256(s_->core);
    std::copy(digest.begin(), digest.end(), prefix.begin() + 20);
    start_outbound(2, s_->core, 7, prefix, now);
    s_->started = true;
}
namespace {
PqBuffer make_auth(const Identity &id, PqBackend &backend, Bytes sig_input, Bytes mac) {
    const auto ed = ed25519_sign(id.ed_seed, sig_input);
    auto signature = backend.mldsa_sign(sig_input, id.mldsa_sk);
    PqBuffer out(4944);
    const auto len = pack_auth_plain({id.node_id, ed, signature, mac}, out);
    out.resize(len);
    return out;
}
bool verify_auth(const Identity &id, PqBackend &backend, Bytes encoded, Bytes sig_input, Bytes mac,
                 std::size_t &count) {
    AuthPlain auth;
    try {
        auth = unpack_auth_plain(encoded);
    } catch (const std::invalid_argument &) {
        return false;
    }
    if (!same(auth.node_id, id.peer_id) || !ed25519_verify(id.peer_ed_pk, sig_input, auth.sig_ed))
        return false;
    ++count;
    if (!backend.mldsa_verify(sig_input, auth.sig_mldsa, id.peer_mldsa_pk))
        return false;
    return equal32(mac, auth.mac);
}
} // namespace
void InitFSM::make_init_b(Bytes core) {
    copy(core, s_->core);
    auto a = Bytes(s_->core);
    check_next(backend_, a.subspan(1632, 32), a.subspan(1664, 1568));
    auto b = std::span(s_->b_prefix);
    Key32 ephemeral{}, dh{}, seed{};
    std::array<std::uint8_t, 64> long_seed{};
    pqfold_v2::detail::WipeGuard eg(ephemeral), dg(dh), sg(seed);
    pqfold_v2::detail::WipeGuard lg(long_seed);
    random("X25519_ENCAP", ephemeral);
    copy(x25519_public_from_private(ephemeral), b.subspan(32, 32));
    Key32 x0{};
    copy(a.subspan(32, 32), x0);
    if (!x25519_dh(ephemeral, x0, dh))
        throw std::invalid_argument("invalid InitA X25519");
    random("MLKEM_ENCAP", seed);
    auto encaps = backend_.mlkem_encaps_derand(a.subspan(64, 1568), seed);
    pqfold_v2::detail::WipeGuard enc_guard(encaps.second);
    copy(encaps.first, b.subspan(64, 1568));
    random("X25519_KEYGEN", s_->x1_sk);
    copy(x25519_public_from_private(s_->x1_sk), b.subspan(1632, 32));
    random("MLKEM_KEYGEN", long_seed);
    auto pair = backend_.mlkem_keypair_derand(long_seed);
    pqfold_v2::detail::WipeGuard pair_guard(pair.second);
    copy(pair.first, b.subspan(1664, 1568));
    copy(pair.second, s_->m1_sk);
    random("INIT_NONCE", b.first(32));
    const auto fields = s_->fields(identity_, role_);
    s_->hinit = compute_h_init2(fields);
    auto sx = normalize_x25519(dh, fields.ct_x0, fields.x0_a);
    pqfold_v2::detail::WipeGuard sx_guard(sx);
    auto ss =
        combine_init(fields.ct_x0, sx, fields.ct_m0, encaps.second, s_->hinit, fields.x0_a, fields.m0_a);
    pqfold_v2::detail::WipeGuard ss_guard(ss);
    s_->pre = rk_pre0(ss, s_->hinit);
    auto keys = handshake_keys(s_->pre, s_->hinit);
    pqfold_v2::detail::WipeGuard keys_guard(keys);
    s_->hs_b = keys[0];
    s_->hs_a = keys[1];
    s_->mac_b = keys[2];
    s_->mac_a = keys[3];
    auto sig = std::make_unique<std::array<std::uint8_t, 7017>>();
    auto n = compute_sig_input_b(s_->hinit, fields, *sig);
    const auto mac = compute_mac_b(s_->mac_b, Bytes(*sig).first(n));
    s_->auth_b = make_auth(identity_, backend_, Bytes(*sig).first(n), mac);
    const auto nonce = compute_init_b_auth_nonce(s_->hinit);
    std::array<std::uint8_t, 512> aad{};
    auto ad_len = compute_init_b_auth_aad(s_->hinit, identity_.node_id, identity_.peer_id, aad);
    s_->body.resize(3232 + s_->auth_b.size() + 16);
    copy(s_->b_prefix, std::span(s_->body).first(3232));
    if (aes256_gcm_siv_seal(s_->hs_b, nonce, Bytes(aad).first(ad_len), s_->auth_b,
                            std::span(s_->body).subspan(3232)) != AeadStatus::ok)
        throw std::runtime_error("InitB seal failed");
    secure_zero(s_->hs_b.data(), s_->hs_b.size());
    secure_zero(s_->mac_b.data(), s_->mac_b.size());
    s_->responder_state = true;
}
bool InitFSM::consume_init_b(Bytes body) {
    if (body.size() < 7988 || body.size() > 8192)
        return false;
    copy(body.first(3232), s_->b_prefix);
    const auto fields = s_->fields(identity_, role_);
    const auto hinit = compute_h_init2(fields);
    Key32 ct_x{}, dh{};
    pqfold_v2::detail::WipeGuard dg(dh);
    copy(fields.ct_x0, ct_x);
    if (!x25519_dh(s_->x0_sk, ct_x, dh))
        return false;
    auto sm = backend_.mlkem_decaps(fields.ct_m0, s_->m0_sk);
    pqfold_v2::detail::WipeGuard smg(sm);
    auto sx = normalize_x25519(dh, fields.ct_x0, fields.x0_a);
    pqfold_v2::detail::WipeGuard sxg(sx);
    auto ss = combine_init(fields.ct_x0, sx, fields.ct_m0, sm, hinit, fields.x0_a, fields.m0_a);
    pqfold_v2::detail::WipeGuard ssg(ss);
    auto pre = rk_pre0(ss, hinit);
    pqfold_v2::detail::WipeGuard preg(pre);
    auto keys = handshake_keys(pre, hinit);
    pqfold_v2::detail::WipeGuard kg(keys);
    std::array<std::uint8_t, 512> aad{};
    const auto aad_len = compute_init_b_auth_aad(hinit, identity_.peer_id, identity_.node_id, aad);
    auto auth_b = PqBuffer(body.size() - 3232 - 16);
    const auto nonce = compute_init_b_auth_nonce(hinit);
    if (aes256_gcm_siv_open(keys[0], nonce, Bytes(aad).first(aad_len), body.subspan(3232), auth_b) !=
        AeadStatus::ok)
        return false;
    auto sig = std::make_unique<std::array<std::uint8_t, 7017>>();
    auto n = compute_sig_input_b(hinit, fields, *sig);
    auto mac_b = compute_mac_b(keys[2], Bytes(*sig).first(n));
    pqfold_v2::detail::WipeGuard mbg(mac_b);
    if (!verify_auth(identity_, backend_, auth_b, Bytes(*sig).first(n), mac_b, s_->verify_count))
        return false;
    try {
        check_next(backend_, fields.x1_b, fields.m1_b);
    } catch (const std::invalid_argument &) {
        return false;
    }
    n = compute_sig_input_a(hinit, fields, sha3_256(auth_b), *sig);
    auto mac_a = compute_mac_a(keys[3], Bytes(*sig).first(n));
    pqfold_v2::detail::WipeGuard mag(mac_a);
    auto auth_a = make_auth(identity_, backend_, Bytes(*sig).first(n), mac_a);
    auto ready = std::make_unique<InitReady>();
    ready->h_init2 = hinit;
    ready->h0 = compute_h0(hinit, s_->core, body, auth_b, auth_a);
    ready->rk0 = rk0(pre, ready->h0);
    ready->hs_a = keys[1];
    ready->x1_sk = s_->x1_sk;
    ready->m1_sk = s_->m1_sk;
    copy(fields.x1_b, ready->peer_x1);
    copy(fields.m1_b, ready->peer_m1);
    s_->hinit = hinit;
    s_->auth_a = std::move(auth_a);
    s_->result = std::move(ready);
    s_->wipe_early();
    secure_zero(s_->x1_sk.data(), s_->x1_sk.size());
    secure_zero(s_->m1_sk.data(), s_->m1_sk.size());
    return true;
}
bool InitFSM::consume_confirm(Bytes auth) {
    const auto fields = s_->fields(identity_, role_);
    auto sig = std::make_unique<std::array<std::uint8_t, 7017>>();
    const auto n = compute_sig_input_a(s_->hinit, fields, sha3_256(s_->auth_b), *sig);
    auto mac = compute_mac_a(s_->mac_a, Bytes(*sig).first(n));
    pqfold_v2::detail::WipeGuard mg(mac);
    if (!verify_auth(identity_, backend_, auth, Bytes(*sig).first(n), mac, s_->verify_count))
        return false;
    auto ready = std::make_unique<InitReady>();
    ready->h_init2 = s_->hinit;
    ready->h0 = compute_h0(s_->hinit, s_->core, s_->body, s_->auth_b, auth);
    ready->rk0 = rk0(s_->pre, ready->h0);
    ready->hs_a = s_->hs_a;
    ready->x1_sk = s_->x1_sk;
    ready->m1_sk = s_->m1_sk;
    copy(fields.x1_a, ready->peer_x1);
    copy(fields.m1_a, ready->peer_m1);
    s_->result = std::move(ready);
    s_->wipe_early();
    secure_zero(s_->hs_a.data(), s_->hs_a.size());
    secure_zero(s_->x1_sk.data(), s_->x1_sk.size());
    secure_zero(s_->m1_sk.data(), s_->m1_sk.size());
    return true;
}
std::optional<Cell576> InitFSM::poll(std::uint64_t now, NextNonceFn nonce, void *ctx) {
    if (s_->retry) {
        auto result = s_->retry;
        s_->retry.reset();
        return result;
    }
    if (!s_->outbound)
        return {};
    if (now < s_->out_start || now < s_->last_retry)
        throw std::invalid_argument("invalid INIT time");
    if (now - s_->out_start >= 10000)
        throw FecTimeout("INIT delivery deadline exceeded");
    const bool awaiting_cookie = s_->out_kind == 2 && !s_->cookie_received;
    constexpr std::array<unsigned, 4> cookie_retry_ms{50, 75, 110, 160};
    const auto retry_ms =
        awaiting_cookie
            ? cookie_retry_ms[std::min<std::size_t>(s_->cookie_retry_count, cookie_retry_ms.size() - 1)]
            : 40u;
    if (!s_->outbound->pending() && now - s_->last_retry >= retry_ms) {
        s_->outbound->request(awaiting_cookie ? 1 : 3, now, now);
        s_->last_retry = now;
        if (awaiting_cookie && s_->cookie_retry_count < cookie_retry_ms.size() - 1)
            ++s_->cookie_retry_count;
    }
    if (s_->out_kind == 4 && (!nonce || !s_->result || s_->hs_erased))
        throw std::invalid_argument("missing INIT nonce generator or handshake key");
    std::array<std::uint8_t, 512> shard{};
    const auto index = s_->outbound->next_shard(now, shard);
    if (!index)
        return {};
    if (s_->out_kind == 2 || s_->out_kind == 3) {
        FormatA a{};
        a.direction = s_->out_kind == 2 ? 1 : 2;
        a.kind = s_->out_kind;
        a.msg_id = s_->out_id;
        a.index = static_cast<std::uint8_t>(*index);
        a.k = static_cast<std::uint8_t>(s_->outbound->k());
        a.orig_len = static_cast<std::uint32_t>(s_->outbound->orig_len());
        a.prefix = s_->out_prefix;
        a.shard = shard;
        return pack_format_a(a);
    }
    auto inner = pack_fec(4, s_->out_id, static_cast<std::uint8_t>(*index), 10,
                          static_cast<std::uint32_t>(s_->outbound->orig_len()), shard);
    pqfold_v2::detail::WipeGuard guard(inner);
    const auto value = nonce(ctx);
    if (!value || value <= s_->last_tx_nonce)
        throw std::invalid_argument("reused INIT nonce");
    s_->last_tx_nonce = value;
    return seal_cell(s_->result->hs_a, 0x21, 1, 0, value, s_->hinit, identity_.node_id, identity_.peer_id,
                     inner);
}
InitStatus InitFSM::receive_open(std::span<const std::uint8_t, 576> cell, Bytes addr, std::uint64_t now) {
    if (s_->locked)
        return InitStatus::fork_locked;
    if (addr.empty())
        throw std::invalid_argument("empty INIT address");
    const auto info = unpack_format_a(cell);
    if (role_ == Role::initiator && !same(addr, s_->peer_addr))
        throw std::invalid_argument("unexpected INIT address");
    if (info.kind == 1) {
        if (role_ != Role::initiator || !s_->started || info.msg_id != s_->out_id || !s_->outbound)
            throw std::invalid_argument("unexpected HelloRetry");
        const auto supplied = Bytes(info.prefix).first(20);
        if (s_->cookie_received) {
            if (wire::get(Bytes(s_->cookie).first(4)) != wire::get(supplied.first(4)) ||
                crypto_verify16(s_->cookie.data() + 4, supplied.data() + 4) != 0)
                throw std::invalid_argument("conflicting HelloRetry");
            return InitStatus::duplicate;
        }
        copy(supplied, s_->cookie);
        s_->cookie_received = true;
        std::array<std::uint8_t, 52> prefix{};
        copy(s_->cookie, std::span(prefix).first(20));
        copy(sha3_256(s_->core), std::span(prefix).subspan(20));
        const auto started = s_->out_start;
        start_outbound(2, s_->core, 7, prefix, now);
        s_->out_start = started;
        return InitStatus::retry;
    }
    Bytes digest;
    if (info.kind == 2) {
        if (role_ != Role::responder)
            throw std::invalid_argument("unexpected InitA");
        digest = Bytes(info.prefix).subspan(20, 32);
        const auto bucket64 = now / 60000;
        if (bucket64 > std::numeric_limits<std::uint32_t>::max())
            throw std::overflow_error("cookie bucket exhausted");
        const auto bucket = static_cast<std::uint32_t>(bucket64);
        const auto supplied = static_cast<std::uint32_t>(wire::get(Bytes(info.prefix).first(4)));
        PqBuffer scratch(addr.size() + 128);
        bool valid = false;
        if (supplied == bucket || (bucket && supplied == bucket - 1)) {
            auto expected = compute_cookie(s_->cookie_key, supplied, addr, info.msg_id, digest, scratch);
            valid = crypto_verify16(expected.data() + 4, info.prefix.data() + 4) == 0;
        }
        if (!valid) {
            FormatA retry{};
            retry.direction = 2;
            retry.kind = 1;
            retry.msg_id = info.msg_id;
            auto value = compute_cookie(s_->cookie_key, bucket, addr, info.msg_id, digest, scratch);
            std::copy(value.begin(), value.end(), retry.prefix.begin());
            s_->retry = pack_format_a(retry);
            return InitStatus::retry;
        }
        auto key = fec_key(2, addr, info.msg_id, digest);
        if (s_->validated_init && *s_->validated_init != key)
            throw std::invalid_argument("conflicting cookie-validated InitA");
        if (s_->responder_state || s_->result)
            return InitStatus::duplicate;
        s_->validated_init = key;
        s_->validated_addr.assign(addr.begin(), addr.end());
    } else {
        if (role_ != Role::initiator || !s_->started)
            throw std::invalid_argument("unexpected InitB");
        if (s_->result)
            return InitStatus::duplicate;
        digest = Bytes(info.prefix).first(32);
    }
    const auto key = fec_key(info.kind, addr, info.msg_id, digest);
    auto &entry = s_->fec.open(key, info.k, info.orig_len, now, true);
    struct Context {
        InitFSM *self;
        Bytes digest;
        std::uint8_t kind;
    } context{this, digest, info.kind};
    auto validate = [](Bytes payload, void *raw) {
        auto &c = *static_cast<Context *>(raw);
        if (!equal32(sha3_256(payload), c.digest))
            return false;
        return c.kind == 2 || c.self->consume_init_b(payload);
    };
    auto data = entry.add(info.index, info.shard, now, validate, &context);
    s_->attempts = entry.attempts();
    const auto exhausted = entry.exhausted();
    if (data || exhausted)
        s_->fec.finish(key, now, data.has_value());
    if (!data) {
        if (exhausted)
            throw std::invalid_argument("INIT FEC validation attempts exhausted");
        return InitStatus::pending;
    }
    if (info.kind == 2) {
        make_init_b(*data);
        std::array<std::uint8_t, 52> prefix{};
        copy(sha3_256(s_->body), std::span(prefix).first(32));
        start_outbound(3, s_->body, 16, prefix, now);
        s_->started = true;
        return InitStatus::init_a;
    }
    ++s_->out_id;
    start_outbound(4, s_->auth_a, 10, {}, now);
    return InitStatus::provisional;
}
InitStatus InitFSM::receive_confirm(std::span<const std::uint8_t, 576> cell, Bytes addr, std::uint64_t now) {
    if (s_->locked)
        return InitStatus::fork_locked;
    if (role_ != Role::responder || (!s_->responder_state && !s_->result) || s_->hs_erased ||
        !same(addr, s_->validated_addr) || cell[0] != 0x21)
        throw std::invalid_argument("unexpected InitConfirmA");
    const auto &key = s_->result ? s_->result->hs_a : s_->hs_a;
    auto inner = open_cell(key, cell, s_->hinit, identity_.peer_id, identity_.node_id);
    pqfold_v2::detail::WipeGuard guard(inner.raw);
    const auto nonce = wire::get(cell.subspan(6, 8));
    const auto found = s_->nonces.find(nonce);
    if (found != s_->nonces.end()) {
        if (!std::equal(cell.begin(), cell.end(), found->second.begin())) {
            s_->locked = true;
            return InitStatus::fork_locked;
        }
        return InitStatus::duplicate;
    }
    if (s_->max_nonce > nonce && s_->max_nonce - nonce > 255)
        return InitStatus::too_old;
    s_->nonces.emplace(nonce, Cell576{});
    std::copy(cell.begin(), cell.end(), s_->nonces.at(nonce).begin());
    s_->max_nonce = std::max(s_->max_nonce, nonce);
    while (!s_->nonces.empty() && s_->max_nonce - s_->nonces.begin()->first > 255)
        s_->nonces.erase(s_->nonces.begin());
    if (s_->result)
        return InitStatus::duplicate;
    const auto fec_id = fec_key(4, addr, inner.msg_id());
    auto &entry = s_->fec.open(fec_id, inner.k(), inner.orig_len(), now, true);
    auto validate = [](Bytes payload, void *raw) {
        return static_cast<InitFSM *>(raw)->consume_confirm(payload);
    };
    const auto shard = inner.shard();
    auto data = entry.add(inner.shard_idx(), std::span<const std::uint8_t, 512>(shard.data(), 512), now,
                          validate, this);
    s_->attempts = entry.attempts();
    const auto exhausted = entry.exhausted();
    if (data || exhausted)
        s_->fec.finish(fec_id, now, data.has_value());
    if (!data) {
        if (exhausted)
            throw std::invalid_argument("INIT FEC validation attempts exhausted");
        return InitStatus::pending;
    }
    s_->responder_state = false;
    s_->outbound.reset();
    return InitStatus::ready;
}
void InitFSM::stop_confirm() {
    if (s_->out_kind == 4)
        s_->outbound.reset();
}
void InitFSM::erase_handshake_key() {
    if (!s_->result && !s_->responder_state)
        throw std::invalid_argument("handshake key not established");
    stop_confirm();
    secure_zero(s_->hs_a.data(), s_->hs_a.size());
    if (s_->result)
        secure_zero(s_->result->hs_a.data(), s_->result->hs_a.size());
    s_->hs_erased = true;
}
const InitReady *InitFSM::ready() const {
    return s_->result.get();
}
std::size_t InitFSM::active_fec() const {
    return s_->fec.active();
}
unsigned InitFSM::last_attempts() const {
    return s_->attempts;
}
std::size_t InitFSM::mldsa_verify_count() const {
    return s_->verify_count;
}
bool InitFSM::fork_locked() const {
    return s_->locked;
}
bool InitFSM::is_validated_addr(Bytes addr) const {
    return role_ == Role::responder && s_->validated_init && same(addr, s_->validated_addr);
}
bool InitFSM::hs_a_cached() const {
    return !s_->hs_erased && (s_->result || s_->responder_state);
}
double InitFSM::p_hat() const {
    return s_->fec.loss.p_hat();
}
bool InitFSM::has_outbound_or_retry() const {
    return s_->outbound || s_->retry.has_value();
}
bool InitFSM::has_retry() const {
    return s_->retry.has_value();
}
void InitFSM::discard_retry() {
    s_->retry.reset();
}
bool InitFSM::responder_active() const {
    return role_ == Role::responder && s_->responder_state;
}
std::uint64_t InitFSM::responder_started_ms() const {
    if (!responder_active())
        throw std::invalid_argument("responder handshake not active");
    return s_->out_start;
}
void InitFSM::abort_responder() {
    if (!responder_active())
        throw std::invalid_argument("responder handshake not active");
    s_->outbound.reset();
    s_->retry.reset();
    s_->fec = FecManager(s_->alpha);
    s_->wipe_early();
    secure_zero(s_->hs_a.data(), s_->hs_a.size());
    secure_zero(s_->x1_sk.data(), s_->x1_sk.size());
    secure_zero(s_->m1_sk.data(), s_->m1_sk.size());
    s_->responder_state = false;
    s_->hs_erased = true;
    s_->validated_init.reset();
    s_->validated_addr.clear();
    s_->body.clear();
    s_->auth_b.clear();
}
std::uint64_t InitFSM::max_hs_nonce() const {
    return s_->max_nonce;
}
std::vector<Cell576> InitFSM::handshake_nonce_cells() const {
    std::vector<Cell576> cells;
    cells.reserve(s_->nonces.size());
    for (const auto &[nonce, cell] : s_->nonces) {
        (void)nonce;
        cells.push_back(cell);
    }
    return cells;
}
} // namespace pqfold_v2
